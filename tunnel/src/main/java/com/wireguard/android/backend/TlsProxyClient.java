/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.net.VpnService;
import android.util.Base64;
import android.util.Log;

import com.wireguard.android.tunnel.BuildConfig;
import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetAddresses;
import com.wireguard.config.ParseException;
import com.wireguard.util.NonNullForAll;

import java.io.Closeable;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SocketChannel;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.annotation.Nullable;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Relays WireGuard UDP datagrams to a TCP TLS proxy ("wireguard-proxy" style) and back.
 * <p>
 * The TLS side is a {@link TlsProxyTransport} — a raw {@code SSLEngine} over a {@code SocketChannel}
 * using direct buffers — chosen over {@code SSLSocket} so Conscrypt's zero-copy direct-buffer fast
 * paths apply; see that class for the details. The UDP sides are {@link DatagramChannel}s so a
 * datagram travels between the kernel and a direct plaintext buffer without an intermediate
 * {@code byte[]} on either leg.
 */
@NonNullForAll
public final class TlsProxyClient implements Closeable {
    private static final String TAG = "WireGuard/TlsProxy";
    /**
     * Whether per-packet trace logging (lengths and SHA-1 hashes) is compiled in on the normal
     * relay paths. Driven by the {@code wireguardTraceLogging} Gradle property at build time;
     * when false (the default), javac constant-folds the guarded branches away, so neither the
     * string building nor the per-packet hashing costs anything. Error-path logging is not
     * gated by this and stays compiled in.
     */
    private static final boolean TRACE_LOGGING = BuildConfig.TRACE_LOGGING;
    private static final int MAX_FRAME_SIZE = TlsProxyTransport.MAX_FRAME_SIZE;
    // Send/receive buffer size for the UDP relay and direct sockets, mirroring wireguard-go's
    // socketBufferSize of 7 MiB (chosen there as the largest value a stock configuration accepts).
    // The kernel silently clamps the request to net.core.rmem_max/wmem_max doubling what it stores,
    // so this is a best-effort upper bound, not a guarantee. wireguard-go additionally uses the
    // SO_RCVBUFFORCE/SO_SNDBUFFORCE variants to exceed those limits, but those need CAP_NET_ADMIN,
    // which an Android app never holds, so the plain options are the effective ceiling here.
    private static final int SOCKET_BUFFER_SIZE = 7 << 20;
    private static final int CONNECT_TIMEOUT_MILLIS = 10000;
    private static final byte WG_TYPE_HANDSHAKE_INITIATION = 1;
    private static final byte WG_TYPE_HANDSHAKE_RESPONSE = 2;
    private final VpnService vpnService;
    private final InetEndpoint server;
    @Nullable private final String tlsHostname;
    @Nullable private final String pinnedPubkeys;
    // Null when "Try UDP first" is disabled; otherwise the peer's resolved direct endpoint.
    @Nullable private final InetSocketAddress directAddress;
    private final SSLContext sslContext;

    private final DatagramChannel udpChannel;
    // The established TLS connection: the transport plus the channel it owns, published through a
    // single volatile field so the relay threads treat the whole connection as one unit.
    @Nullable private volatile TlsConnection tlsConnection;
    private volatile Thread tlsToUdpThread;
    // The TLS connection currently being established; closed to abort it when UDP wins the race.
    @Nullable private volatile SocketChannel connectingSocket;
    private final AtomicBoolean closed = new AtomicBoolean();
    // Written exactly once — by the relay thread when the first datagram arrives — and only read
    // afterwards, so a volatile field needs no locking on the per-datagram paths.
    @Nullable private volatile InetSocketAddress peer;
    @Nullable private Runnable failureCallback;

    /** Which path most recently answered a handshake; {@code NONE} until the first response. */
    public enum ActivePath { NONE, UDP, TLS }

    private volatile ActivePath activePath = ActivePath.NONE;
    // True from the moment a handshake goes out over both paths until the first response arrives.
    private final AtomicBoolean raceOpen = new AtomicBoolean();

    @Nullable private volatile DatagramChannel directChannel;

    // The SHA-256 SPKI pin of the server certificate seen on the most recent successful TLS
    // handshake, or null until the proxy has been connected to. Kept across reconnects so the UI
    // can show (and the user can copy) the pin even when no pinned key is configured.
    @Nullable private volatile String serverPin;

    /**
     * Creates a new wireguard-proxy client: binds the local UDP relay. The TLS connection to
     * the proxy server is established lazily on the first WireGuard UDP packet and will be
     * reconnected on demand if the transport fails.
     * <p>
     * When {@code directEndpoint} is non-null, "Try UDP first" is enabled for this peer: every
     * handshake is sent both directly to the peer (which never blocks) and through the proxy, and
     * the first path to answer wins. If direct UDP answers before TLS, the TLS connection is
     * disconnected and packets flow directly over UDP; the race is re-run on each new handshake,
     * so a blocked direct path falls back to TLS and a recovered one is picked up again.
     *
     * @param vpnService      the active {@link VpnService}, used to protect the sockets
     * @param server          the resolved {@code host:port} of the TLS proxy server
     * @param tlsHostname     the TLS SNI hostname, or {@code null} to derive it from the server
     * @param pinnedPubkeys   a semicolon-separated list of {@code sha256//...} pinned server
     *                        public keys, or {@code null} to accept any server certificate
     * @param directEndpoint  the peer's resolved endpoint for direct UDP sends, or {@code null}
     *                        to always use the TLS proxy
     * @throws IOException              if the UDP relay socket cannot be bound, or the TLS context
     *                                  cannot be initialised
     */
    public TlsProxyClient(final VpnService vpnService, final InetEndpoint server,
                          @Nullable final String tlsHostname, @Nullable final String pinnedPubkeys,
                          @Nullable final InetEndpoint directEndpoint) throws IOException {
        this.vpnService = vpnService;
        this.server = server;
        this.tlsHostname = tlsHostname;
        this.pinnedPubkeys = pinnedPubkeys;
        try {
            sslContext = newInsecureSslContext();
        } catch (final GeneralSecurityException e) {
            throw new IOException("Could not initialise the TLS context", e);
        }
        directAddress = directEndpoint == null ? null
                : new InetSocketAddress(parseAddress(directEndpoint.getHost()), directEndpoint.getPort());

        // Bind the relay to the IPv4 loopback: the endpoint handed to WireGuard is 127.0.0.1, and an
        // IPv6-only socket would never receive datagrams addressed there, so the channel family is
        // forced to INET rather than inferred from the bound address.
        udpChannel = DatagramChannel.open(StandardProtocolFamily.INET);
        try {
            setSocketBuffers(udpChannel);
            udpChannel.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0));
        } catch (final IOException e) {
            throw new IOException("Could not bind the UDP relay socket", e);
        }
        if (!vpnService.protect(udpChannel.socket()))
            Log.w(TAG, "VpnService.protect() refused the UDP relay socket; its traffic may be routed through the VPN tunnel");
        Log.i(TAG, "UDP relay listening on " + udpChannel.getLocalAddress()
                + "; WireGuard peer endpoint must point here");

        new Thread(this::relayUdpToTls, "wireguard-proxy-udp-to-tls").start();
        Log.i(TAG, "UDP->TLS relay thread started; TLS will connect on first WireGuard packet");
        if (directAddress != null) {
            new Thread(this::relayDirectToWg, "wireguard-proxy-direct-to-wg").start();
            Log.i(TAG, "Try UDP first: handshakes are also sent directly to " + directAddress
                    + "; the first path to answer wins");
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true))
            return;
        Log.i(TAG, "Closing relay");
        closeTlsInternal();
        closeDirectChannel();
        closeQuietly(udpChannel);
    }

    private void closeTlsInternal() {
        final TlsConnection connection = tlsConnection;
        tlsConnection = null;
        final SocketChannel connecting = connectingSocket;
        connectingSocket = null;
        if (connection != null)
            connection.close();
        // An in-flight connection is normally a distinct channel; compare against the established
        // one so the same channel is never closed twice.
        if (connecting != null && (connection == null || connecting != connection.channel))
            closeQuietly(connecting);
        tlsToUdpThread = null;
    }

    /**
     * Returns the local UDP port that the WireGuard peer's endpoint should be pointed at.
     *
     * @return the relay's loopback UDP port
     */
    public int getUdpPort() {
        return localRelayAddress().getPort();
    }

    /**
     * Returns the exact endpoint the WireGuard peer must send its packets to, derived from the
     * socket's own bound address so that the address family can never drift from the listener.
     *
     * @return the relay's bound loopback endpoint
     * @throws ParseException if the bound address cannot be represented as an endpoint
     */
    public InetEndpoint getRelayEndpoint() throws ParseException {
        final InetSocketAddress local = localRelayAddress();
        final String host = local.getAddress().getHostAddress();
        final String formattedHost = host.indexOf(':') >= 0 ? '[' + host + ']' : host;
        return InetEndpoint.parse(formattedHost + ':' + local.getPort());
    }

    private InetSocketAddress localRelayAddress() {
        final SocketAddress local;
        try {
            local = udpChannel.getLocalAddress();
        } catch (final IOException e) {
            throw new IllegalStateException("UDP relay socket is closed", e);
        }
        return (InetSocketAddress) local;
    }

    /**
     * Returns whether "Try UDP first" is enabled for this peer, i.e. handshakes are raced over
     * both the direct UDP path and the TLS proxy.
     *
     * @return {@code true} if a direct endpoint was supplied and the race is active
     */
    public boolean hasDirectPath() {
        return directAddress != null;
    }

    /**
     * Returns which path most recently answered a handshake race; {@link ActivePath#NONE} until
     * the first response arrives. Only meaningful when {@link #hasDirectPath()} is {@code true}.
     *
     * @return the path that most recently won a handshake race
     */
    public ActivePath getActivePath() {
        return activePath;
    }

    /**
     * Returns the {@code sha256//...} pin of the certificate presented by the proxy server on the
     * most recent successful TLS handshake. Remains available across reconnects, so it can be
     * shown (and copied) even when no pinned key is configured.
     *
     * @return the observed server certificate pin, or {@code null} if the proxy has not been
     *         connected to yet
     */
    @Nullable
    public String getServerPin() {
        return serverPin;
    }

    /**
     * Registers a callback to run when the connection to the proxy server fails or the relay
     * otherwise stops unexpectedly. The callback should be run on the main thread.
     *
     * @param callback the callback, or {@code null} to unregister
     */
    public void setFailureCallback(@Nullable final Runnable callback) {
        failureCallback = callback;
    }

    // Only ever called from the relay thread, so no locking is needed here; the state it touches
    // (tlsConnection, connectingSocket, closed) is volatile and shared with the reader/abort threads.
    @Nullable
    private TlsConnection ensureConnected() throws IOException {
        if (closed.get())
            throw new IOException("relay closed");
        final TlsConnection existing = tlsConnection;
        if (existing != null && !existing.isClosed())
            return existing;
        Log.i(TAG, "Connecting to TLS proxy " + server
                + (tlsHostname != null && !tlsHostname.trim().isEmpty() ? " (SNI " + tlsHostname.trim() + ')' : ""));
        final SocketChannel channel = SocketChannel.open();
        try {
            // The channel allocates its file descriptor at open(), so VpnService.protect() has a
            // valid descriptor to work with before the connection is made.
            channel.configureBlocking(true);
            if (!vpnService.protect(channel.socket()))
                throw new IOException("VpnService.protect() refused the relay TCP socket; the TLS connection would be routed through the VPN tunnel");
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            // Track the in-flight channel so a direct UDP response winning a handshake race can
            // abort this connection by closing it.
            connectingSocket = channel;
            // SocketAdaptor.connect implements the timeout by briefly switching to non-blocking; the
            // channel is blocking again by the time it returns.
            channel.socket().connect(new InetSocketAddress(parseAddress(server.getHost()), server.getPort()),
                    CONNECT_TIMEOUT_MILLIS);
            final String sniHostname = deriveSniHostname(server, tlsHostname);
            final TlsProxyTransport transport =
                    new TlsProxyTransport(sslContext, channel, server.getHost(), server.getPort(), sniHostname);
            final SSLSession session = transport.handshake();
            Log.i(TAG, "TLS handshake complete with " + server + ": " + session.getProtocol()
                    + ' ' + session.getCipherSuite() + " (SNI " + (sniHostname != null ? sniHostname : "<disabled>") + ')');
            verifyPinnedPubkeys(session, pinnedPubkeys);
            connectingSocket = null;
            // A direct UDP response may have won a handshake race and closed this channel while the
            // connection was in flight; discard the TLS connection in that case.
            if (!channel.isOpen()) {
                Log.i(TAG, "Discarding TLS connection to " + server + "; direct UDP answered first");
                return null;
            }
            final TlsConnection connection = new TlsConnection(transport);
            tlsConnection = connection;
            startTlsToUdpThread();
            return connection;
        } catch (final Exception e) {
            Log.e(TAG, "Failed to connect to TLS proxy " + server + ": " + e);
            connectingSocket = null;
            closeQuietly(channel);
            tlsConnection = null;
            if (e instanceof IOException)
                throw (IOException) e;
            throw new IOException(e);
        }
    }

    private void startTlsToUdpThread() {
        final Thread t = new Thread(this::relayTlsToUdp, "wireguard-proxy-tls-to-udp");
        tlsToUdpThread = t;
        t.start();
    }

    private void relayUdpToTls() {
        // One direct frame buffer per relay thread, laid out like wireguard-proxy's 2050-byte
        // scratch buffer: datagrams are received into [2..] so the 2-byte length prefix can be
        // written in front of the payload and the whole frame handed to the TLS transport in a
        // single wrap. Being direct keeps both the UDP receive and the TLS wrap copy-free.
        final ByteBuffer frame = ByteBuffer.allocateDirect(2 + MAX_FRAME_SIZE);
        while (!closed.get()) {
            frame.clear();
            frame.position(2);
            final SocketAddress source;
            try {
                source = udpChannel.receive(frame);
            } catch (final IOException e) {
                if (!closed.get())
                    notifyFailure("UDP receive failed: " + e);
                break;
            }
            if (source == null)
                continue;
            final int length = frame.position() - 2;
            final InetSocketAddress locked = peer;
            if (locked == null) {
                peer = (InetSocketAddress) source;
                Log.i(TAG, "Locked onto WireGuard peer " + peer + " (only this UDP source is relayed)");
            } else if (!locked.equals(source)) {
                Log.d(TAG, "Dropping UDP datagram from non-locked source " + source);
                continue;
            }
            if (directAddress != null) {
                routeOutgoing(frame, length);
            } else {
                sendOverTls(frame, length);
                if (TRACE_LOGGING) {
                    Log.d(TAG, "UDP -> TLS: " + length + " B from " + peer
                            + " (" + wgMessageType(frame, 2) + ") sha1="
                            + sha1Base64(frame, 2, length));
                }
            }
        }
        Log.i(TAG, "UDP -> TLS thread exited");
    }

    private void relayTlsToUdp() {
        // The transport hands back a direct view of each decrypted payload, which is forwarded to
        // WireGuard straight from that view — no per-frame copy and no per-frame allocation.
        final TlsConnection current = tlsConnection;
        if (current == null || current.isClosed())
            return;
        try {
            while (!closed.get() && current == tlsConnection && !current.isClosed()) {
                final ByteBuffer payload = current.transport.receive();
                if (payload == null) {
                    if (!closed.get())
                        Log.w(TAG, "TLS proxy closed the connection (EOF at frame header)");
                    break;
                }
                final int start = payload.position();
                final int length = payload.remaining();
                final byte type = length > 0 ? payload.get(start) : 0;
                final InetSocketAddress target = peer;
                if (target == null) {
                    Log.d(TAG, "Dropping " + length + " B from proxy: no WireGuard peer locked yet"
                            + " sha1=" + sha1Base64(payload, start, length));
                    payload.position(payload.limit());
                    continue;
                }
                try {
                    udpChannel.send(payload, target);
                } catch (final IOException e) {
                    Log.w(TAG, "Failed to forward datagram to WireGuard at " + target + ": " + e);
                } finally {
                    // The transport requires the payload view to be fully consumed before the next
                    // receive(), so normalise the position even if the send failed part-way.
                    if (payload.hasRemaining())
                        payload.position(payload.limit());
                }
                // Only a handshake response can decide the race; ordinary transport data (the bulk
                // of the traffic) must not pay for an atomic read-modify-write on every packet.
                if (type == WG_TYPE_HANDSHAKE_RESPONSE)
                    onTlsResponse();
                if (TRACE_LOGGING) {
                    Log.d(TAG, "TLS -> WireGuard: " + length + " B ("
                            + typeName(type) + ") sha1=" + sha1Base64(payload, start, length));
                }
            }
        } catch (final IOException e) {
            if (!closed.get())
                Log.w(TAG, "TLS read failed: " + e);
        }
        if (!closed.get() && current == tlsConnection) {
            Log.i(TAG, "TLS connection lost; will reconnect on next UDP packet");
            closeTlsInternal();
        }
        Log.i(TAG, "TLS -> UDP thread exited");
    }

    /**
     * Routes an outgoing datagram when "Try UDP first" is enabled: the datagram is always sent
     * directly to the peer first, since that send never blocks, and handshakes are additionally
     * sent through the TLS proxy. The first path to answer a handshake wins the race; until the
     * next handshake, packets follow whichever path won. The datagram payload sits at
     * {@code frame[2..]}, leaving the first two bytes for the length prefix written by
     * {@link #writeFrame}.
     */
    private void routeOutgoing(final ByteBuffer frame, final int length) {
        final boolean isInitiation = length > 0 && frame.get(2) == WG_TYPE_HANDSHAKE_INITIATION;
        if (isInitiation)
            raceOpen.set(true);
        final TlsConnection tls = tlsConnection;
        // Direct UDP leg first: it does not block, so nothing queues behind a TLS setup. While
        // TLS is the winning path, data packets skip the direct send; if the TLS connection died,
        // they go direct too and reconnect TLS below.
        if (isInitiation || activePath != ActivePath.TLS || tls == null)
            sendDirect(frame, length);
        if (tls != null) {
            try {
                writeFrame(tls, frame, length);
                if (TRACE_LOGGING) {
                    Log.d(TAG, "WireGuard -> TLS: " + length + " B to " + server
                            + " (" + wgMessageType(frame, 2) + ") sha1=" + sha1Base64(frame, 2, length));
                }
            } catch (final IOException e) {
                if (!closed.get()) {
                    Log.w(TAG, "TLS write failed: " + e);
                    closeTlsInternal();
                }
            }
        } else if (isInitiation || activePath == ActivePath.TLS) {
            // Handshakes always race over TLS as well. When TLS is the winning path, data
            // packets reconnect it too; the connect blocks the relay loop, which is fine, as
            // WireGuard packets simply queue in the relay socket in the meantime.
            sendOverTls(frame, length);
        }
    }

    /** Sends a datagram over TLS, connecting first if needed; failures are logged and dropped. */
    private void sendOverTls(final ByteBuffer frame, final int length) {
        final TlsConnection connection;
        try {
            connection = ensureConnected();
        } catch (final IOException e) {
            if (!closed.get())
                Log.w(TAG, "TLS connect failed: " + e);
            return;
        }
        if (connection == null)
            return;
        try {
            writeFrame(connection, frame, length);
        } catch (final IOException e) {
            if (!closed.get()) {
                Log.w(TAG, "TLS write failed: " + e);
                closeTlsInternal();
            }
        }
    }

    /**
     * Sends a datagram to the peer's direct endpoint straight out of the caller's direct frame
     * buffer, so the hot path performs no allocation and no copy; failures are logged and the
     * packet dropped.
     */
    private void sendDirect(final ByteBuffer frame, final int length) {
        final DatagramChannel channel;
        try {
            channel = ensureDirectChannel();
        } catch (final IOException e) {
            Log.w(TAG, "Cannot send directly to " + directAddress + ": " + e);
            return;
        }
        try {
            // The payload starts at frame[2]; the length prefix slots (if already written) are not
            // part of the datagram.
            frame.position(2);
            frame.limit(2 + length);
            channel.send(frame, directAddress);
            if (TRACE_LOGGING) {
                Log.d(TAG, "WireGuard -> UDP (direct): " + length + " B to " + directAddress
                        + " (" + wgMessageType(frame, 2) + ") sha1=" + sha1Base64(frame, 2, length));
            }
        } catch (final IOException e) {
            // Transient failures (no network at the moment, an ICMP unreachable reported back)
            // only cost this packet: WireGuard retransmits, and the same socket keeps working
            // once a network is available again, since nothing is pinned to a dead interface.
            Log.w(TAG, "Direct UDP send to " + directAddress + " failed; dropping: " + e);
        }
    }

    /**
     * Grows a UDP channel's send and receive buffers, mirroring wireguard-go's 7 MiB socket buffer
     * sizing. Must be called before {@link DatagramChannel#bind} so the kernel applies it while the
     * socket is still unbound; a failure only costs extra drops under burst, never correctness, so
     * it is logged and ignored.
     */
    private static void setSocketBuffers(final DatagramChannel channel) {
        try {
            channel.setOption(StandardSocketOptions.SO_RCVBUF, SOCKET_BUFFER_SIZE);
            channel.setOption(StandardSocketOptions.SO_SNDBUF, SOCKET_BUFFER_SIZE);
        } catch (final IOException e) {
            Log.w(TAG, "Could not enlarge UDP socket buffers to " + SOCKET_BUFFER_SIZE + " bytes: " + e);
        }
    }

    /**
     * Returns the direct-UDP channel, creating it on first use. In practice this means "created
     * once at tunnel up": the direct reader thread calls this immediately and then just blocks
     * in receive, and the same socket then lives until the relay closes.
     * <p>
     * The channel is deliberately left <em>unconnected</em>, so every datagram is sent with an
     * explicit destination address. On Linux a connected UDP socket takes the cached-destination
     * send path: once connected, both Android's {@code DatagramSocket} and NIO's
     * {@code DatagramChannel} hand the kernel a NULL destination, and {@code udp_sendmsg} then
     * reuses the route it resolved at connect time ({@code sk_dst_check}). If the default network
     * changes underneath that socket the cached route can keep pointing at the old network,
     * black-holing the direct path until something else happens to force a re-resolve. Sending on
     * an unconnected socket goes through a full {@code ip_route_output_flow} lookup every time, so
     * it always follows the current network — the same reason WireGuard's own UDP socket is
     * created once, protected once, and never recreated.
     */
    private DatagramChannel ensureDirectChannel() throws IOException {
        // Fast path for the hot threads: only read the existing channel. The lock is taken only
        // when a channel must actually be created (and by closeDirectChannel on shutdown).
        final DatagramChannel existing = directChannel;
        if (existing != null)
            return existing;
        synchronized (this) {
            if (closed.get())
                throw new IOException("relay closed");
            if (directChannel != null)
                return directChannel;
            final InetAddress address = directAddress.getAddress();
            final DatagramChannel channel = DatagramChannel.open(protocolFamily(address));
            // Bind to the wildcard address of the endpoint's address family, mirroring the explicit
            // family of the relay socket so the source address can never drift between families.
            final byte[] wildcard = address instanceof Inet4Address ? new byte[4] : new byte[16];
            setSocketBuffers(channel);
            channel.bind(new InetSocketAddress(InetAddress.getByAddress(wildcard), 0));
            if (!vpnService.protect(channel.socket()))
                Log.w(TAG, "VpnService.protect() refused the direct UDP socket; its traffic may be routed through the VPN tunnel");
            directChannel = channel;
            Log.i(TAG, "Direct UDP socket bound to " + channel.getLocalAddress()
                    + ", sending to " + directAddress);
            return channel;
        }
    }

    private synchronized void closeDirectChannel() {
        // Shutdown path only (from close()); the channel is never torn down on transient errors.
        final DatagramChannel channel = directChannel;
        directChannel = null;
        if (channel != null)
            closeQuietly(channel);
    }

    /** Relays datagrams received directly from the peer back to WireGuard and races the paths. */
    private void relayDirectToWg() {
        final ByteBuffer buffer = ByteBuffer.allocateDirect(MAX_FRAME_SIZE);
        // Cached once acquired: the channel is created once and only torn down at shutdown, so the
        // per-datagram path must not re-read the volatile field every iteration. Retry while it is
        // still null so a transient creation failure does not permanently kill the direct path.
        DatagramChannel channel = null;
        while (!closed.get()) {
            if (channel == null) {
                try {
                    channel = ensureDirectChannel();
                } catch (final IOException e) {
                    if (closed.get())
                        break;
                    Log.w(TAG, "Cannot open direct UDP socket: " + e);
                    continue;
                }
            }
            buffer.clear();
            final SocketAddress source;
            try {
                source = channel.receive(buffer);
            } catch (final IOException e) {
                if (closed.get())
                    break;
                // The only expected failure is a transient one (e.g. a transient error while a
                // network change is settling); it is consumed here and the loop carries on with
                // the same channel, which blocks again unless the relay is shutting down.
                Log.w(TAG, "Direct UDP receive failed: " + e);
                continue;
            }
            if (source == null)
                continue;
            // The direct socket is unconnected (see ensureDirectChannel), so it also receives
            // anything else that happens to address its port; forward only the peer's datagrams,
            // exactly as the connected socket this replaced filtered in the kernel.
            if (!directAddress.equals(source)) {
                if (TRACE_LOGGING)
                    Log.d(TAG, "Dropping direct datagram from unexpected source " + source);
                continue;
            }
            final int length = buffer.position();
            buffer.flip();
            final InetSocketAddress target = peer;
            if (target == null) {
                Log.d(TAG, "Dropping " + length + " B from " + directAddress
                        + ": no WireGuard peer locked yet sha1=" + sha1Base64(buffer, 0, length));
                continue;
            }
            final byte type = length > 0 ? buffer.get(0) : 0;
            try {
                udpChannel.send(buffer, target);
            } catch (final IOException e) {
                Log.w(TAG, "Failed to forward datagram to WireGuard at " + target + ": " + e);
                continue;
            }
            if (type == WG_TYPE_HANDSHAKE_RESPONSE)
                onUdpResponse();
            if (TRACE_LOGGING) {
                Log.d(TAG, "Direct UDP -> WireGuard: " + length + " B from " + directAddress
                        + " (" + wgMessageType(buffer, 0) + ") sha1=" + sha1Base64(buffer, 0, length));
            }
        }
        Log.i(TAG, "Direct UDP -> WireGuard thread exited");
    }

    /**
     * Records that a handshake response arrived over direct UDP: the direct path wins the race,
     * so the TLS connection — including any connection still being established — is disconnected
     * and packets flow directly over UDP until the next handshake is raced again.
     */
    private void onUdpResponse() {
        if (!raceOpen.compareAndSet(true, false))
            return;
        activePath = ActivePath.UDP;
        Log.i(TAG, "Direct UDP answered the handshake first; disconnecting TLS and using UDP until the next handshake");
        closeTlsInternal();
    }

    /**
     * Records that a handshake response arrived over TLS: the proxy wins the race, and no new
     * UDP attempt is made until the next handshake is raced over both paths.
     */
    private void onTlsResponse() {
        if (!raceOpen.compareAndSet(true, false))
            return;
        activePath = ActivePath.TLS;
        Log.i(TAG, "TLS answered the handshake first; using the proxy until the next handshake is raced over both paths");
    }

    private void writeFrame(final TlsConnection connection, final ByteBuffer frame, final int length)
            throws IOException {
        if (length == 0 || length > MAX_FRAME_SIZE) {
            Log.w(TAG, "Not sending frame of invalid length " + length + " to proxy"
                    + " sha1=" + sha1Base64(frame, 2, length));
            return;
        }
        // The payload sits at frame[2..] with the first two bytes reserved for the length prefix,
        // so the whole frame goes out in a single wrap instead of three separate writes.
        frame.put(0, (byte) (length >>> 8 & 0xff));
        frame.put(1, (byte) (length & 0xff));
        frame.position(0);
        frame.limit(2 + length);
        connection.transport.send(frame);
    }

    /**
     * An established TLS connection to the proxy: the transport together with the channel it owns.
     * The instance is immutable and is published through a single volatile field, so the relay
     * threads treat the whole connection as one unit — a connection is only ever swapped wholesale,
     * never mutated in place.
     */
    private static final class TlsConnection {
        final TlsProxyTransport transport;
        final SocketChannel channel;

        TlsConnection(final TlsProxyTransport transport) {
            this.transport = transport;
            this.channel = transport.channel();
        }

        boolean isClosed() {
            return !channel.isOpen();
        }

        void close() {
            transport.close();
        }
    }

    /** Names the WireGuard message type identified by the first byte of a datagram or frame. */
    private static String wgMessageType(final ByteBuffer data, final int offset) {
        if (data.limit() <= offset)
            return "empty";
        return typeName(data.get(offset));
    }

    /** Names a WireGuard message type by its first byte. */
    private static String typeName(final byte type) {
        switch (type) {
            case 1:
                return "handshake initiation";
            case 2:
                return "handshake response";
            case 3:
                return "cookie reply";
            case 4:
                return "transport data";
            default:
                return "unknown type " + (type & 0xff);
        }
    }

    /**
     * Base64-encoded SHA-1 of a datagram payload, so packets can be matched between the client and
     * the proxy server logs to prove the relay does not corrupt them. Reads straight out of the
     * buffer, since the relay paths no longer hold a {@code byte[]}.
     */
    private static String sha1Base64(final ByteBuffer data, final int offset, final int length) {
        if (offset < 0 || length < 0 || offset + length > data.limit())
            return "<out-of-range>";
        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA-1");
            final ByteBuffer view = data.duplicate();
            view.position(offset);
            view.limit(offset + length);
            digest.update(view);
            return Base64.encodeToString(digest.digest(), Base64.NO_WRAP);
        } catch (final GeneralSecurityException e) {
            return "<unavailable>";
        }
    }

    private static SSLContext newInsecureSslContext() throws GeneralSecurityException {
        final TrustManager[] trustAll = {new X509TrustManager() {
            @Override
            public void checkClientTrusted(final X509Certificate[] chain, final String authType) {
            }

            @Override
            public void checkServerTrusted(final X509Certificate[] chain, final String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustAll, new SecureRandom());
        return context;
    }

    /**
     * Derives the SNI hostname: the explicitly configured TLS hostname, or if that is absent the
     * hostname part of the proxy server endpoint. IP literals disable SNI, as they are not valid
     * SNI server names.
     */
    @Nullable
    private static String deriveSniHostname(final InetEndpoint server, @Nullable final String tlsHostname) {
        final String candidate = tlsHostname != null && !tlsHostname.trim().isEmpty()
                ? tlsHostname.trim() : server.getHost();
        try {
            InetAddresses.parse(candidate);
            return null;
        } catch (final ParseException ignored) {
            return candidate;
        }
    }

    /**
     * Checks the proxy's certificate against the configured {@code sha256//...} pins and records its
     * pin for the UI. An empty pin list accepts any certificate (the transport is deliberately built
     * on a trust-all context); a non-empty list is enforced here.
     */
    private void verifyPinnedPubkeys(final SSLSession session, @Nullable final String pinnedPubkeys)
            throws IOException {
        final List<String> pins = new ArrayList<>();
        if (pinnedPubkeys != null)
            for (final String pin : pinnedPubkeys.split(";"))
                if (!pin.trim().isEmpty())
                    pins.add(pin.trim());
        final Certificate[] certificates;
        try {
            certificates = session.getPeerCertificates();
        } catch (final SSLPeerUnverifiedException e) {
            throw new IOException("TLS proxy did not present a verifiable certificate", e);
        }
        if (certificates.length == 0)
            throw new IOException("TLS proxy presented no certificate");
        final String actualPin;
        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA-256");
            actualPin = "sha256//" + Base64.encodeToString(
                    digest.digest(certificates[0].getPublicKey().getEncoded()), Base64.NO_WRAP);
        } catch (final GeneralSecurityException e) {
            throw new IOException("Could not compute the certificate pin", e);
        }
        serverPin = actualPin;
        if (pins.isEmpty()) {
            Log.i(TAG, "Pinning disabled; accepting certificate with pin " + actualPin);
            return;
        }
        Log.d(TAG, "Server certificate pin is " + actualPin + "; expecting " + pins);
        if (pins.contains(actualPin))
            Log.i(TAG, "Server certificate matched a pinned key");
        else
            throw new IOException("TLS proxy certificate public key does not match any pinned key");
    }

    private static InetAddress parseAddress(final String host) throws IOException {
        try {
            return InetAddresses.parse(host);
        } catch (final ParseException e) {
            throw new IOException("Could not parse address " + host, e);
        }
    }

    private static StandardProtocolFamily protocolFamily(final InetAddress address) {
        return address instanceof Inet4Address ? StandardProtocolFamily.INET : StandardProtocolFamily.INET6;
    }

    private static void closeQuietly(final Closeable closeable) {
        try {
            closeable.close();
        } catch (final IOException ignored) {
        }
    }

    private void notifyFailure(final String message) {
        Log.e(TAG, message);
        final Runnable callback = failureCallback;
        if (callback != null)
            callback.run();
    }
}
