/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.net.VpnService;
import android.util.Base64;
import android.util.Log;

import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetAddresses;
import com.wireguard.config.ParseException;
import com.wireguard.util.NonNullForAll;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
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
    private static final int MAX_FRAME_SIZE = 2048;
    private static final int CONNECT_TIMEOUT_MILLIS = 10000;
    private static final long RECONNECT_BACKOFF_MS = 2000;

    private final VpnService vpnService;
    private final InetEndpoint server;
    @Nullable private final String tlsHostname;
    @Nullable private final String pinnedPubkeys;

    private final DatagramSocket udpSocket;
    private volatile Socket tlsSocket;
    private volatile Thread tlsToUdpThread;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final AtomicBoolean connecting = new AtomicBoolean();
    private final Object peerLock = new Object();
    private long lastReconnectMs;
    @Nullable private InetSocketAddress peer;
    @Nullable private Runnable failureCallback;

    /**
     * Creates a new wireguard-proxy client: binds the local UDP relay. The TLS connection to
     * the proxy server is established lazily on the first WireGuard UDP packet and will be
     * reconnected on demand if the transport fails.
     *
     * @param vpnService    the active {@link VpnService}, used to protect the sockets
     * @param server        the resolved {@code host:port} of the TLS proxy server
     * @param tlsHostname   the TLS SNI hostname, or {@code null} to derive it from the server
     * @param pinnedPubkeys a semicolon-separated list of {@code sha256//...} pinned server public
     *                      keys, or {@code null} to accept any server certificate
     * @throws IOException              if the UDP relay socket cannot be bound or protected
     */
    public TlsProxyClient(final VpnService vpnService, final InetEndpoint server,
                          @Nullable final String tlsHostname, @Nullable final String pinnedPubkeys) throws IOException {
        this.vpnService = vpnService;
        this.server = server;
        this.tlsHostname = tlsHostname;
        this.pinnedPubkeys = pinnedPubkeys;
        this.tlsSocket = null;
        this.tlsToUdpThread = null;
        this.lastReconnectMs = 0;

        // Bind to the IPv4 loopback explicitly: Android's InetAddress.getLoopbackAddress() returns
        // the IPv6 ::1, but the relay endpoint handed to WireGuard is the IPv4 127.0.0.1, and an
        // IPv6-only socket never receives datagrams addressed to 127.0.0.1.
        udpSocket = new DatagramSocket(null);
        udpSocket.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0));
        if (!vpnService.protect(udpSocket))
            Log.w(TAG, "VpnService.protect() refused the UDP relay socket; its traffic may be routed through the VPN tunnel");
        Log.i(TAG, "UDP relay listening on " + udpSocket.getLocalSocketAddress()
                + "; WireGuard peer endpoint must point here");

        new Thread(this::relayUdpToTls, "wireguard-proxy-udp-to-tls").start();
        Log.i(TAG, "UDP->TLS relay thread started; TLS will connect on first WireGuard packet");
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true))
            return;
        Log.i(TAG, "Closing relay");
        closeTlsInternal();
        udpSocket.close();
    }

    private void closeTlsInternal() {
        final Socket s = tlsSocket;
        tlsSocket = null;
        if (s != null) {
            try {
                s.close();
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
     * Registers a callback to run when the connection to the proxy server fails or the relay
     * otherwise stops unexpectedly. The callback should be run on the main thread.
     *
     * @param callback the callback, or {@code null} to unregister
     */
    public void setFailureCallback(@Nullable final Runnable callback) {
        failureCallback = callback;
    }

    private synchronized void ensureConnected() throws IOException {
        if (closed.get())
            throw new IOException("relay closed");
        final Socket existing = tlsSocket;
        if (existing != null && !existing.isClosed())
            return;
        if (connecting.get())
            return; // another thread is connecting
        final long now = System.currentTimeMillis();
        if (now - lastReconnectMs < RECONNECT_BACKOFF_MS)
            return; // backoff to avoid tight reconnect loop
        connecting.set(true);
        try {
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
                secureSocket.startHandshake();
                final SSLSession session = secureSocket.getSession();
                Log.i(TAG, "TLS handshake complete with " + server + ": " + session.getProtocol()
                        + ' ' + session.getCipherSuite() + " (SNI " + (sniApplied ? sniHostname : "<disabled>") + ')');
                verifyPinnedPubkeys(secureSocket, pinnedPubkeys);
                tlsSocket = secureSocket;
                lastReconnectMs = now;
                startTlsToUdpThread();
            } catch (final Exception e) {
                Log.e(TAG, "Failed to connect to TLS proxy " + server + ": " + e);
                lastReconnectMs = now;
                try {
                    rawSocket.close();
                } catch (final IOException ignored) {
                }
                tlsSocket = null;
                if (e instanceof IOException)
                    throw (IOException) e;
                if (e instanceof GeneralSecurityException)
                    throw new IOException(e);
                throw new IOException(e);
            }
        } finally {
            connecting.set(false);
        }
    }

    private void startTlsToUdpThread() {
        final Thread t = new Thread(this::relayTlsToUdp, "wireguard-proxy-tls-to-udp");
        tlsToUdpThread = t;
        t.start();
    }

    private void relayUdpToTls() {
        final byte[] buffer = new byte[MAX_FRAME_SIZE];
        while (!closed.get()) {
            final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                udpSocket.receive(packet);
            } catch (final IOException e) {
                if (!closed.get())
                    notifyFailure("UDP receive failed: " + e);
                break;
            }
            final boolean first;
            final boolean locked;
            synchronized (peerLock) {
                first = peer == null;
                if (first) {
                    peer = (InetSocketAddress) packet.getSocketAddress();
                    locked = true;
                } else {
                    locked = peer.equals(packet.getSocketAddress());
                }
            }
            if (first)
                Log.i(TAG, "Locked onto WireGuard peer " + peer + " (only this UDP source is relayed)");
            if (!locked) {
                Log.d(TAG, "Dropping UDP datagram from non-locked source " + packet.getSocketAddress());
                continue;
            }
            try {
                ensureConnected();
            } catch (final IOException e) {
                Log.w(TAG, "TLS connect failed: " + e);
                continue;
            }
            try {
                writeFrame(packet.getData(), packet.getOffset(), packet.getLength());
            } catch (final IOException e) {
                if (!closed.get()) {
                    Log.w(TAG, "TLS write failed: " + e);
                    closeTlsInternal();
                } else {
                    break;
                }
                continue;
            }
            Log.d(TAG, "UDP -> TLS: " + packet.getLength() + " B from " + peer
                    + " (" + wgMessageType(packet.getData(), packet.getOffset()) + ") sha1="
                    + sha1Base64(packet.getData(), packet.getOffset(), packet.getLength()));
        }
        Log.i(TAG, "UDP -> TLS thread exited");
    }

    private void relayTlsToUdp() {
        final byte[] header = new byte[2];
        Socket current = tlsSocket;
        if (current == null || current.isClosed())
            return;
        try {
            final DataInputStream input = new DataInputStream(current.getInputStream());
            while (!closed.get() && current == tlsSocket && !current.isClosed()) {
                if (!readFully(input, header, header.length)) {
                    if (!closed.get())
                        Log.w(TAG, "TLS proxy closed the connection (EOF at frame header)");
                    break;
                }
                final int length = (header[0] & 0xff) << 8 | (header[1] & 0xff);
                if (length == 0 || length > MAX_FRAME_SIZE) {
                    Log.w(TAG, "Received invalid datagram length " + length + " from proxy; dropping TLS");
                    break;
                }
                final byte[] payload = new byte[length];
                if (!readFully(input, payload, payload.length)) {
                    if (!closed.get())
                        Log.w(TAG, "TLS proxy closed the connection mid-frame");
                    break;
                }
                final InetSocketAddress target;
                synchronized (peerLock) {
                    target = peer;
                }
                if (target == null) {
                    Log.d(TAG, "Dropping " + length + " B from proxy: no WireGuard peer locked yet"
                            + " sha1=" + sha1Base64(payload, 0, payload.length));
                    continue;
                }
                udpSocket.send(new DatagramPacket(payload, payload.length, target));
                Log.d(TAG, "TLS -> UDP: " + length + " B to " + target
                        + " (" + wgMessageType(payload, 0) + ") sha1=" + sha1Base64(payload, 0, length));
            }
        } catch (final IOException e) {
            if (!closed.get())
                Log.w(TAG, "TLS read failed: " + e);
        }
        if (!closed.get() && current == tlsSocket) {
            Log.i(TAG, "TLS connection lost; will reconnect on next UDP packet");
            closeTlsInternal();
        }
        Log.i(TAG, "TLS -> UDP thread exited");
    }

    private static boolean readFully(final InputStream input, final byte[] buffer, final int length) throws IOException {
        int offset = 0;
        while (offset < length) {
            final int count = input.read(buffer, offset, length - offset);
            if (count < 0)
                return false;
            offset += count;
        }
        return true;
    }

    private void writeFrame(final byte[] data, final int offset, final int length) throws IOException {
        if (length == 0 || length > MAX_FRAME_SIZE) {
            Log.w(TAG, "Not sending frame of invalid length " + length + " to proxy"
                    + " sha1=" + sha1Base64(data, offset, length));
            return;
        }
        final Socket s = tlsSocket;
        if (s == null || s.isClosed())
            throw new IOException("TLS not connected");
        final OutputStream output = s.getOutputStream();
        output.write(length >>> 8 & 0xff);
        output.write(length & 0xff);
        output.write(data, offset, length);
        output.flush();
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

    private static void verifyPinnedPubkeys(final SSLSocket secureSocket, @Nullable final String pinnedPubkeys)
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