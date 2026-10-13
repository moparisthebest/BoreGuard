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
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.annotation.Nullable;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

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
    private static final int MAX_FRAME_SIZE = 2048;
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

    private final DatagramSocket udpSocket;
    // The established TLS connection: the socket plus its once-resolved, cached streams, published
    // as a single immutable object. Holding them together means the relay hot paths read one
    // volatile and use a ready stream, instead of re-reading the socket and calling its
    // synchronized getInputStream()/getOutputStream() on every packet.
    @Nullable private volatile TlsConnection tlsConnection;
    private volatile Thread tlsToUdpThread;
    // The TLS connection currently being established; closed to abort it when UDP wins the race.
    @Nullable private volatile Socket connectingSocket;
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

    @Nullable private volatile DatagramSocket directSocket;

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
     * @throws IOException              if the UDP relay socket cannot be bound or protected
     */
    public TlsProxyClient(final VpnService vpnService, final InetEndpoint server,
                          @Nullable final String tlsHostname, @Nullable final String pinnedPubkeys,
                          @Nullable final InetEndpoint directEndpoint) throws IOException {
        this.vpnService = vpnService;
        this.server = server;
        this.tlsHostname = tlsHostname;
        this.pinnedPubkeys = pinnedPubkeys;
        this.tlsConnection = null;
        this.tlsToUdpThread = null;
        if (directEndpoint == null) {
            directAddress = null;
        } else {
            try {
                directAddress = new InetSocketAddress(InetAddresses.parse(directEndpoint.getHost()),
                        directEndpoint.getPort());
            } catch (final ParseException e) {
                throw new IOException("Cannot parse direct endpoint " + directEndpoint, e);
            }
        }

        // Bind to the IPv4 loopback explicitly: Android's InetAddress.getLoopbackAddress() returns
        // the IPv6 ::1, but the relay endpoint handed to WireGuard is the IPv4 127.0.0.1, and an
        // IPv6-only socket never receives datagrams addressed to 127.0.0.1.
        udpSocket = new DatagramSocket(null);
        setSocketBuffers(udpSocket);
        udpSocket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0));
        if (!vpnService.protect(udpSocket))
            Log.w(TAG, "VpnService.protect() refused the UDP relay socket; its traffic may be routed through the VPN tunnel");
        Log.i(TAG, "UDP relay listening on " + udpSocket.getLocalSocketAddress()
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
        closeDirectSocket();
        udpSocket.close();
    }

    private void closeTlsInternal() {
        final TlsConnection connection = tlsConnection;
        tlsConnection = null;
        final Socket connecting = connectingSocket;
        connectingSocket = null;
        if (connection != null)
            connection.close();
        // An in-flight connection is normally a distinct socket; compare against the established
        // one so the same socket is never closed twice.
        if (connecting != null && (connection == null || connecting != connection.socket)) {
            try {
                connecting.close();
            } catch (final IOException ignored) {
            }
        }
        tlsToUdpThread = null;
    }

    /**
     * Returns the local UDP port that the WireGuard peer's endpoint should be pointed at.
     *
     * @return the relay's loopback UDP port
     */
    public int getUdpPort() {
        return udpSocket.getLocalPort();
    }

    /**
     * Returns the exact endpoint the WireGuard peer must send its packets to, derived from the
     * socket's own bound address so that the address family can never drift from the listener.
     *
     * @return the relay's bound loopback endpoint
     * @throws ParseException if the bound address cannot be represented as an endpoint
     */
    public InetEndpoint getRelayEndpoint() throws ParseException {
        final InetSocketAddress local = (InetSocketAddress) udpSocket.getLocalSocketAddress();
        final String host = local.getAddress().getHostAddress();
        final String formattedHost = host.indexOf(':') >= 0 ? '[' + host + ']' : host;
        return InetEndpoint.parse(formattedHost + ':' + local.getPort());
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
        final Socket rawSocket = new Socket();
        try {
            // Bind to any address first: this allocates the socket file descriptor, which
            // VpnService.protect() requires. A freshly constructed, unconnected Socket has no fd
            // yet, so protecting it beforehand silently fails.
            rawSocket.bind(new InetSocketAddress(0));
            if (!vpnService.protect(rawSocket))
                throw new IOException("VpnService.protect() refused the relay TCP socket; the TLS connection would be routed through the VPN tunnel");
            rawSocket.setTcpNoDelay(true);
            // Track the in-flight socket so a direct UDP response winning a handshake race can
            // abort this connection by closing it.
            connectingSocket = rawSocket;
            rawSocket.connect(new InetSocketAddress(server.getHost(), server.getPort()),
                    CONNECT_TIMEOUT_MILLIS);
            final SSLSocket secureSocket = (SSLSocket) newInsecureSocketFactory().createSocket(
                    rawSocket, server.getHost(), server.getPort(), true);
            final String sniHostname = deriveSniHostname(server, tlsHostname);
            boolean sniApplied = false;
            if (sniHostname != null) {
                final SSLParameters parameters = secureSocket.getSSLParameters();
                try {
                    parameters.setServerNames(Collections.singletonList(new SNIHostName(sniHostname)));
                    secureSocket.setSSLParameters(parameters);
                    sniApplied = true;
                } catch (final IllegalArgumentException ignored) {
                    // Invalid hostname for SNI; proceed without SNI.
                }
            }
            connectingSocket = secureSocket;
            secureSocket.startHandshake();
            final SSLSession session = secureSocket.getSession();
            Log.i(TAG, "TLS handshake complete with " + server + ": " + session.getProtocol()
                    + ' ' + session.getCipherSuite() + " (SNI " + (sniApplied ? sniHostname : "<disabled>") + ')');
            verifyPinnedPubkeys(secureSocket, pinnedPubkeys);
            connectingSocket = null;
            // A direct UDP response may have won a handshake race and closed this socket while
            // the connection was in flight; discard the TLS connection in that case.
            if (secureSocket.isClosed()) {
                Log.i(TAG, "Discarding TLS connection to " + server + "; direct UDP answered first");
                return null;
            }
            // Resolve and cache the socket's streams here, on the connect path: the relay hot paths
            // then never call SSLSocket.getInputStream()/getOutputStream(), which are synchronized
            // in the platform implementation.
            final TlsConnection connection = new TlsConnection(secureSocket);
            tlsConnection = connection;
            startTlsToUdpThread();
            return connection;
        } catch (final Exception e) {
            Log.e(TAG, "Failed to connect to TLS proxy " + server + ": " + e);
            connectingSocket = null;
            try {
                rawSocket.close();
            } catch (final IOException ignored) {
            }
            tlsConnection = null;
            if (e instanceof IOException)
                throw (IOException) e;
            if (e instanceof GeneralSecurityException)
                throw new IOException(e);
            throw new IOException(e);
        }
    }

    private void startTlsToUdpThread() {
        final Thread t = new Thread(this::relayTlsToUdp, "wireguard-proxy-tls-to-udp");
        tlsToUdpThread = t;
        t.start();
    }

    private void relayUdpToTls() {
        // One frame buffer per relay thread, laid out like wireguard-proxy's 2050-byte scratch
        // buffer: datagrams are received into frame[2..] so the 2-byte length prefix can be
        // written in front of the payload and the whole frame handed to the TLS socket in a
        // single write. No per-packet allocations.
        final byte[] frame = new byte[2 + MAX_FRAME_SIZE];
        final DatagramPacket packet = new DatagramPacket(frame, 2, MAX_FRAME_SIZE);
        // Reused for every direct-UDP send so the hot path allocates nothing per datagram. Only
        // reachable when "Try UDP first" is enabled, mirroring where sendDirect is called.
        final DatagramPacket directPacket = directAddress == null ? null
                : new DatagramPacket(frame, 2, 0, directAddress);
        while (!closed.get()) {
            packet.setLength(MAX_FRAME_SIZE);
            try {
                udpSocket.receive(packet);
            } catch (final IOException e) {
                if (!closed.get())
                    notifyFailure("UDP receive failed: " + e);
                break;
            }
            final InetSocketAddress locked = peer;
            if (locked == null) {
                peer = (InetSocketAddress) packet.getSocketAddress();
                Log.i(TAG, "Locked onto WireGuard peer " + peer + " (only this UDP source is relayed)");
            } else if (!locked.getAddress().equals(packet.getAddress())
                    || locked.getPort() != packet.getPort()) {
                // Compare address and port directly: DatagramPacket.getSocketAddress() allocates a
                // fresh InetSocketAddress on every call, which is exactly what the hot path must not do.
                Log.d(TAG, "Dropping UDP datagram from non-locked source " + packet.getSocketAddress());
                continue;
            }
            final int length = packet.getLength();
            if (directAddress != null) {
                routeOutgoing(frame, length, directPacket);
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
        // Mirrors the outgoing layout: the frame length is read into frame[0..2] and the payload
        // into frame[2..], so each received frame is forwarded straight out of the buffer with
        // no per-frame allocation.
        final byte[] frame = new byte[2 + MAX_FRAME_SIZE];
        // Reused for every datagram forwarded to WireGuard, so the receive path allocates nothing.
        final DatagramPacket forwardPacket = new DatagramPacket(frame, 2, 0);
        final TlsConnection current = tlsConnection;
        if (current == null || current.isClosed())
            return;
        try {
            final InputStream input = current.in;
            while (!closed.get() && current == tlsConnection && !current.isClosed()) {
                if (!readFully(input, frame, 0, 2)) {
                    if (!closed.get())
                        Log.w(TAG, "TLS proxy closed the connection (EOF at frame header)");
                    break;
                }
                final int length = (frame[0] & 0xff) << 8 | (frame[1] & 0xff);
                if (length == 0 || length > MAX_FRAME_SIZE) {
                    Log.w(TAG, "Received invalid datagram length " + length + " from proxy; dropping TLS");
                    break;
                }
                if (!readFully(input, frame, 2, length)) {
                    if (!closed.get())
                        Log.w(TAG, "TLS proxy closed the connection mid-frame");
                    break;
                }
                if (!forwardToWg(forwardPacket, length)) {
                    Log.d(TAG, "Dropping " + length + " B from proxy: no WireGuard peer locked yet"
                            + " sha1=" + sha1Base64(frame, 2, length));
                    continue;
                }
                // Only a handshake response can decide the race; ordinary transport data (the bulk
                // of the traffic) must not pay for an atomic read-modify-write on every packet.
                if (frame[2] == WG_TYPE_HANDSHAKE_RESPONSE)
                    onTlsResponse();
                if (TRACE_LOGGING) {
                    Log.d(TAG, "TLS -> WireGuard: " + length + " B ("
                            + wgMessageType(frame, 2) + ") sha1=" + sha1Base64(frame, 2, length));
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
    private void routeOutgoing(final byte[] frame, final int length, final DatagramPacket directPacket) {
        final boolean isInitiation = length > 0 && frame[2] == WG_TYPE_HANDSHAKE_INITIATION;
        if (isInitiation)
            raceOpen.set(true);
        final TlsConnection tls = tlsConnection;
        // Direct UDP leg first: it does not block, so nothing queues behind a TLS setup. While
        // TLS is the winning path, data packets skip the direct send; if the TLS connection died,
        // they go direct too and reconnect TLS below.
        if (isInitiation || activePath != ActivePath.TLS || tls == null)
            sendDirect(directPacket, length);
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
    private void sendOverTls(final byte[] frame, final int length) {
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
     * Sends a datagram to the peer's direct endpoint, reusing the caller's {@link DatagramPacket}
     * so the hot path performs no allocation; failures are logged and the packet dropped.
     */
    private void sendDirect(final DatagramPacket packet, final int length) {
        final DatagramSocket socket;
        try {
            socket = ensureDirectSocket();
        } catch (final IOException e) {
            Log.w(TAG, "Cannot send directly to " + directAddress + ": " + e);
            return;
        }
        try {
            // The payload starts at frame[2]; the length prefix slots (if already written) are
            // not part of the datagram. The packet's buffer and offset are fixed for the life of
            // the relay, so only the length changes per send.
            packet.setLength(length);
            socket.send(packet);
            if (TRACE_LOGGING) {
                final byte[] data = packet.getData();
                final int offset = packet.getOffset();
                Log.d(TAG, "WireGuard -> UDP (direct): " + length + " B to " + directAddress
                        + " (" + wgMessageType(data, offset) + ") sha1="
                        + sha1Base64(data, offset, length));
            }
        } catch (final IOException e) {
            // Transient failures (no network at the moment, an ICMP unreachable reported back)
            // only cost this packet: WireGuard retransmits, and the same socket keeps working
            // once a network is available again, since nothing is pinned to a dead interface.
            Log.w(TAG, "Direct UDP send to " + directAddress + " failed; dropping: " + e);
        }
    }

    /**
     * Returns the direct-UDP socket, creating it on first use. In practice this means "created
     * once at tunnel up": the direct reader thread calls this immediately and then just blocks
     * in receive, and the same socket then lives until the relay closes. It is bound to the
     * wildcard address and only marked to bypass the VPN — never to a particular network — so
     * the kernel re-resolves its route on each send and it keeps working across network
     * changes, which is the same reason WireGuard's own UDP socket is created once, protected
     * once, and never recreated.
     */
    /**
     * Grows a UDP socket's send and receive buffers, mirroring wireguard-go's 7 MiB socket buffer
     * sizing. Must be called after construction but before {@link DatagramSocket#bind} so the
     * kernel applies it while the socket is still unbound; a failure only costs extra drops under
     * burst, never correctness, so it is logged and ignored.
     */
    private static void setSocketBuffers(final DatagramSocket socket) {
        try {
            socket.setReceiveBufferSize(SOCKET_BUFFER_SIZE);
            socket.setSendBufferSize(SOCKET_BUFFER_SIZE);
        } catch (final SocketException e) {
            Log.w(TAG, "Could not enlarge UDP socket buffers to " + SOCKET_BUFFER_SIZE + " bytes: " + e);
        }
    }

    private DatagramSocket ensureDirectSocket() throws IOException {
        // Fast path for the hot threads: only read the existing socket. The lock is taken only
        // when a socket must actually be created (and by closeDirectSocket on shutdown).
        final DatagramSocket existing = directSocket;
        if (existing != null)
            return existing;
        synchronized (this) {
            if (closed.get())
                throw new IOException("relay closed");
            if (directSocket != null)
                return directSocket;
            final DatagramSocket socket = new DatagramSocket(null);
            setSocketBuffers(socket);
            // Bind to the wildcard address of the endpoint's address family, mirroring the explicit
            // family of the relay socket so the source address can never drift between families.
            final byte[] wildcard = directAddress.getAddress() instanceof Inet4Address ? new byte[4] : new byte[16];
            socket.bind(new InetSocketAddress(InetAddress.getByAddress(wildcard), 0));
            if (!vpnService.protect(socket))
                Log.w(TAG, "VpnService.protect() refused the direct UDP socket; its traffic may be routed through the VPN tunnel");
            socket.connect(directAddress);
            directSocket = socket;
            Log.i(TAG, "Direct UDP socket connected to " + directAddress);
            return socket;
        }
    }

    private synchronized void closeDirectSocket() {
        // Shutdown path only (from close()); the socket is never torn down on transient errors.
        final DatagramSocket socket = directSocket;
        directSocket = null;
        if (socket != null)
            socket.close();
    }

    /** Relays datagrams received directly from the peer back to WireGuard and races the paths. */
    private void relayDirectToWg() {
        final byte[] buffer = new byte[MAX_FRAME_SIZE];
        final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        // Reused for every datagram forwarded to WireGuard, so the receive path allocates nothing.
        final DatagramPacket forwardPacket = new DatagramPacket(buffer, 0, 0);
        // Cached once acquired: the socket is created once and only torn down at shutdown, so the
        // per-datagram path must not re-read the volatile field every iteration. Retry while it is
        // still null so a transient creation failure does not permanently kill the direct path.
        DatagramSocket socket = null;
        while (!closed.get()) {
            packet.setLength(buffer.length);
            if (socket == null) {
                try {
                    socket = ensureDirectSocket();
                } catch (final IOException e) {
                    if (closed.get())
                        break;
                    Log.w(TAG, "Cannot open direct UDP socket: " + e);
                    continue;
                }
            }
            try {
                socket.receive(packet);
            } catch (final IOException e) {
                if (closed.get())
                    break;
                // The only expected failure is a transient one (e.g. an ICMP unreachable
                // reported by the kernel); it is consumed here and the loop carries on with
                // the same socket, which blocks again unless the relay is shutting down.
                Log.w(TAG, "Direct UDP receive failed: " + e);
                continue;
            }
            final int length = packet.getLength();
            if (!forwardToWg(forwardPacket, length)) {
                Log.d(TAG, "Dropping " + length + " B from " + directAddress
                        + ": no WireGuard peer locked yet sha1="
                        + sha1Base64(buffer, 0, length));
                continue;
            }
            // Only a handshake response can decide the race; ordinary transport data (the bulk of
            // the traffic) must not pay for an atomic read-modify-write on every packet.
            if (length > 0 && buffer[0] == WG_TYPE_HANDSHAKE_RESPONSE)
                onUdpResponse();
            if (TRACE_LOGGING) {
                Log.d(TAG, "UDP (direct) -> WireGuard: " + length + " B ("
                        + wgMessageType(buffer, 0) + ") sha1="
                        + sha1Base64(buffer, 0, length));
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

    /**
     * Forwards a datagram to WireGuard, reusing the caller's {@link DatagramPacket} so the hot
     * path performs no allocation; returns false when no peer source is locked yet. The packet
     * already carries its own buffer and offset, so only its length changes per datagram.
     */
    private boolean forwardToWg(final DatagramPacket out, final int length) {
        final InetSocketAddress target = peer;
        if (target == null)
            return false;
        out.setLength(length);
        out.setSocketAddress(target);
        try {
            udpSocket.send(out);
        } catch (final IOException e) {
            Log.w(TAG, "Failed to forward datagram to WireGuard at " + target + ": " + e);
        }
        return true;
    }

    private static boolean readFully(final InputStream input, final byte[] buffer, final int offset,
                                     final int length) throws IOException {
        final int end = offset + length;
        int off = offset;
        while (off < end) {
            final int count = input.read(buffer, off, end - off);
            if (count < 0)
                return false;
            off += count;
        }
        return true;
    }

    private void writeFrame(final TlsConnection connection, final byte[] frame, final int length)
            throws IOException {
        if (length == 0 || length > MAX_FRAME_SIZE) {
            Log.w(TAG, "Not sending frame of invalid length " + length + " to proxy"
                    + " sha1=" + sha1Base64(frame, 2, length));
            return;
        }
        // The payload sits at frame[2..] with the first two bytes reserved for the length prefix,
        // so the whole frame goes out in a single write instead of three separate ones. The stream
        // is cached on the connection, so no per-packet getOutputStream() is needed.
        frame[0] = (byte) (length >>> 8 & 0xff);
        frame[1] = (byte) (length & 0xff);
        final OutputStream output = connection.out;
        output.write(frame, 0, length + 2);
        output.flush();
    }

    /**
     * An established TLS connection to the proxy: the socket together with its input and output
     * streams, resolved once when the connection is established. The instance is immutable and is
     * published through a single volatile field, so the relay threads treat the whole connection as
     * one unit — they never observe a socket whose streams are still being resolved, and a
     * connection is only ever swapped wholesale, never mutated in place. It also keeps the
     * synchronized {@code getInputStream()}/{@code getOutputStream()} calls off the hot paths.
     */
    private static final class TlsConnection {
        final SSLSocket socket;
        final InputStream in;
        final OutputStream out;

        TlsConnection(final SSLSocket socket) throws IOException {
            this.socket = socket;
            this.in = socket.getInputStream();
            this.out = socket.getOutputStream();
        }

        boolean isClosed() {
            return socket.isClosed();
        }

        void close() {
            try {
                socket.close();
            } catch (final IOException ignored) {
            }
        }
    }

    /** Names the WireGuard message type identified by the first byte of a datagram. */
    private static String wgMessageType(final byte[] data, final int offset) {
        if (data.length <= offset)
            return "empty";
        switch (data[offset]) {
            case 1:
                return "handshake initiation";
            case 2:
                return "handshake response";
            case 3:
                return "cookie reply";
            case 4:
                return "transport data";
            default:
                return "unknown type " + (data[offset] & 0xff);
        }
    }

    /**
     * Base64-encoded SHA-1 of a datagram payload, so packets can be matched between the client and
     * the proxy server logs to prove the relay does not corrupt them.
     */
    private static String sha1Base64(final byte[] data, final int offset, final int length) {
        if (offset < 0 || length < 0 || offset + length > data.length)
            return "<out-of-range>";
        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA-1");
            digest.update(data, offset, length);
            return Base64.encodeToString(digest.digest(), Base64.NO_WRAP);
        } catch (final GeneralSecurityException e) {
            return "<unavailable>";
        }
    }

    private static SSLSocketFactory newInsecureSocketFactory() throws GeneralSecurityException {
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
        return context.getSocketFactory();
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

    private void verifyPinnedPubkeys(final SSLSocket secureSocket, @Nullable final String pinnedPubkeys)
            throws GeneralSecurityException, IOException {
        final List<String> pins = new ArrayList<>();
        if (pinnedPubkeys != null)
            for (final String pin : pinnedPubkeys.split(";"))
                if (!pin.trim().isEmpty())
                    pins.add(pin.trim());
        final Certificate[] certificates = secureSocket.getSession().getPeerCertificates();
        if (certificates.length == 0)
            throw new GeneralSecurityException("TLS proxy presented no certificate");
        final byte[] spki = ((X509Certificate) certificates[0]).getPublicKey().getEncoded();
        final byte[] digest = MessageDigest.getInstance("SHA-256").digest(spki);
        final String actualPin = "sha256//" + Base64.encodeToString(digest, Base64.NO_WRAP);
        serverPin = actualPin;
        if (pins.isEmpty()) {
            Log.i(TAG, "Pinning disabled; accepting certificate with pin " + actualPin);
            return;
        }
        Log.d(TAG, "Server certificate pin is " + actualPin + "; expecting " + pins);
        if (pins.contains(actualPin))
            Log.i(TAG, "Server certificate matched a pinned key");
        else
            throw new GeneralSecurityException(
                    "TLS proxy certificate public key does not match any pinned key");
    }

    private void notifyFailure(final String message) {
        Log.e(TAG, message);
        final Runnable callback = failureCallback;
        if (callback != null)
            callback.run();
    }
}