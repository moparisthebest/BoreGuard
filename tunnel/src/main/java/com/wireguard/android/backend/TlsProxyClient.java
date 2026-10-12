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

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import androidx.annotation.Nullable;

/**
 * A client for the wireguard-proxy tunnel protocol. It exposes a UDP listener on
 * {@code 127.0.0.1:<port>} that the WireGuard peer is pointed at, and relays every datagram
 * received from that peer over a single TLS connection to a remote proxy server, and vice versa.
 * Datagrams are framed as a 16-bit big-endian length followed by the payload, and the client locks
 * onto the first UDP peer that sends it a datagram, exactly as described in the wireguard-proxy
 * client protocol.
 * <p>
 * Both the UDP socket and the underlying TCP socket are protected with {@link
 * VpnService#protect(Socket)}/{@link VpnService#protect(DatagramSocket)} so that their traffic
 * bypasses the VPN tunnel itself.
 */
@NonNullForAll
public final class TlsProxyClient implements Closeable {
    private static final String TAG = "WireGuard/TlsProxy";
    private static final int MAX_FRAME_SIZE = 2048;
    private static final int CONNECT_TIMEOUT_MILLIS = 10000;

    private final DatagramSocket udpSocket;
    private final Socket tlsSocket;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Object peerLock = new Object();
    @Nullable private InetSocketAddress peer;
    @Nullable private Runnable failureCallback;

    /**
     * Creates a new wireguard-proxy client: binds the local UDP relay, connects to the proxy
     * server over TLS, verifies the pinned server key (if any), and starts relaying.
     *
     * @param vpnService    the active {@link VpnService}, used to protect the sockets
     * @param server        the resolved {@code host:port} of the TLS proxy server
     * @param tlsHostname   the TLS SNI hostname, or {@code null} to derive it from the server
     * @param pinnedPubkeys a semicolon-separated list of {@code sha256//...} pinned server public
     *                      keys, or {@code null} to accept any server certificate
     * @throws IOException              if the connection to the proxy server fails
     * @throws GeneralSecurityException if no trusted algorithm is available or the server's
     *                                  certificate does not match the pinned public keys
     */
    public TlsProxyClient(final VpnService vpnService, final InetEndpoint server,
                          @Nullable final String tlsHostname, @Nullable final String pinnedPubkeys)
            throws IOException, GeneralSecurityException {
        udpSocket = new DatagramSocket(null);
        udpSocket.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        vpnService.protect(udpSocket);

        final Socket rawSocket = new Socket();
        try {
            vpnService.protect(rawSocket);
            rawSocket.setTcpNoDelay(true);
            rawSocket.connect(new InetSocketAddress(server.getHost(), server.getPort()),
                    CONNECT_TIMEOUT_MILLIS);
            final SSLSocket secureSocket = (SSLSocket) newInsecureSocketFactory().createSocket(
                    rawSocket, server.getHost(), server.getPort(), true);
            final String sniHostname = deriveSniHostname(server, tlsHostname);
            if (sniHostname != null) {
                final SSLParameters parameters = secureSocket.getSSLParameters();
                try {
                    parameters.setServerNames(Collections.singletonList(new SNIHostName(sniHostname)));
                    secureSocket.setSSLParameters(parameters);
                } catch (final IllegalArgumentException ignored) {
                    // Invalid hostname for SNI; proceed without SNI.
                }
            }
            secureSocket.startHandshake();
            verifyPinnedPubkeys(secureSocket, pinnedPubkeys);
            tlsSocket = secureSocket;
        } catch (final IOException | GeneralSecurityException e) {
            try {
                rawSocket.close();
            } catch (final IOException ignored) {
            }
            udpSocket.close();
            throw e;
        }
        new Thread(this::relayUdpToTls, "wireguard-proxy-udp-to-tls").start();
        new Thread(this::relayTlsToUdp, "wireguard-proxy-tls-to-udp").start();
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true))
            return;
        try {
            tlsSocket.close();
        } catch (final IOException ignored) {
        }
        udpSocket.close();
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
     * Registers a callback to run when the connection to the proxy server fails or the relay
     * otherwise stops unexpectedly. The callback should be run on the main thread.
     *
     * @param callback the callback, or {@code null} to unregister
     */
    public void setFailureCallback(@Nullable final Runnable callback) {
        failureCallback = callback;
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
            final boolean locked;
            synchronized (peerLock) {
                if (peer == null) {
                    peer = (InetSocketAddress) packet.getSocketAddress();
                    locked = true;
                } else {
                    locked = peer.equals(packet.getSocketAddress());
                }
            }
            if (!locked)
                continue;
            try {
                writeFrame(packet.getData(), packet.getOffset(), packet.getLength());
            } catch (final IOException e) {
                if (!closed.get())
                    notifyFailure("TLS write failed: " + e);
                break;
            }
        }
    }

    private void relayTlsToUdp() {
        final byte[] header = new byte[2];
        while (!closed.get()) {
            try {
                final DataInputStream input = new DataInputStream(tlsSocket.getInputStream());
                if (!readFully(input, header, header.length))
                    break;
                final int length = (header[0] & 0xff) << 8 | header[1] & 0xff;
                if (length == 0 || length > MAX_FRAME_SIZE) {
                    notifyFailure("Received invalid datagram length " + length + " from proxy");
                    break;
                }
                final byte[] payload = new byte[length];
                if (!readFully(input, payload, payload.length))
                    break;
                final InetSocketAddress target;
                synchronized (peerLock) {
                    target = peer;
                }
                if (target != null)
                    udpSocket.send(new DatagramPacket(payload, payload.length, target));
            } catch (final IOException e) {
                if (!closed.get())
                    notifyFailure("TLS read failed: " + e);
                break;
            }
        }
    }

    private static boolean readFully(final InputStream input, final byte[] buffer, final int length)
            throws IOException {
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
        if (length == 0 || length > MAX_FRAME_SIZE)
            return;
        final OutputStream output = tlsSocket.getOutputStream();
        output.write(length >>> 8 & 0xff);
        output.write(length & 0xff);
        output.write(data, offset, length);
        output.flush();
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
        if (pinnedPubkeys == null)
            return;
        final List<String> pins = new ArrayList<>();
        for (final String pin : pinnedPubkeys.split(";"))
            if (!pin.trim().isEmpty())
                pins.add(pin.trim());
        if (pins.isEmpty())
            return;
        final Certificate[] certificates = secureSocket.getSession().getPeerCertificates();
        if (certificates.length == 0)
            throw new GeneralSecurityException("TLS proxy presented no certificate");
        final byte[] spki = ((X509Certificate) certificates[0]).getPublicKey().getEncoded();
        final byte[] digest = MessageDigest.getInstance("SHA-256").digest(spki);
        final String actualPin = "sha256//" + Base64.encodeToString(digest, Base64.NO_WRAP);
        for (final String pin : pins)
            if (pin.equalsIgnoreCase(actualPin))
                return;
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