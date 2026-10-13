/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * End-to-end tests for {@link TlsProxyTransport} against a real, loopback TLS server. These run on
 * the host JVM, so the {@link javax.net.ssl.SSLEngine} under test is the JDK provider rather than
 * Conscrypt; that is fine, because what is being verified is the transport's own handshake driving,
 * record/frame reassembly, buffer handling, and thread discipline, all of which follow the
 * provider-independent {@code SSLEngine} contract. Conscrypt's only relevant difference is that it
 * additionally takes the direct-buffer fast paths this transport feeds it.
 * <p>
 * The server uses a throwaway self-signed ECDSA certificate (embedded below) so the test needs no
 * external fixtures or keytool invocation.
 */
public final class TlsProxyTransportTest {
    private static final String CERTIFICATE_PEM = ""
            + "-----BEGIN CERTIFICATE-----\n"
            + "MIIBmzCCAUGgAwIBAgIUWjJqUKA6u5fW/xXoc+zHlLGbCKwwCgYIKoZIzj0EAwIw\n"
            + "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTAxMzA1NTgwNloYDzIxMjYwOTE5\n"
            + "MDU1ODA2WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
            + "PQMBBwNCAASFvkvpcW2onBHA0tQOAyLD+9jkCg5XFUULFc88EV1WjYv+YUI7a5ke\n"
            + "39ZlB2Qn5JHp/SRKN4vZ1ndatqJrk4uMo28wbTAdBgNVHQ4EFgQUPwVrOPrya/fT\n"
            + "ickQBAnUokbP9qswHwYDVR0jBBgwFoAUPwVrOPrya/fTickQBAnUokbP9qswDwYD\n"
            + "VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI\n"
            + "zj0EAwIDSAAwRQIhAK4H2fnQ7+f0drCW/TRCj1mB/Iioj+T/dnS/uXc6H89MAiAW\n"
            + "Xd0MtfaezTLpFOoaW4ceC8cSCEy3L2kgZrP49IzOLQ==\n"
            + "-----END CERTIFICATE-----\n";
    private static final String PRIVATE_KEY_PEM = ""
            + "-----BEGIN PRIVATE KEY-----\n"
            + "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgL05tX5cFORmrOmkf\n"
            + "yo7BCFUVsnPjh0iStCFLkHXAE3ahRANCAASFvkvpcW2onBHA0tQOAyLD+9jkCg5X\n"
            + "FUULFc88EV1WjYv+YUI7a5ke39ZlB2Qn5JHp/SRKN4vZ1ndatqJrk4uM\n"
            + "-----END PRIVATE KEY-----\n";

    @FunctionalInterface
    private interface SocketHandler {
        void handle(SSLSocket socket) throws Exception;
    }

    private SSLServerSocket serverSocket;
    private Thread serverThread;
    private final AtomicReference<Throwable> serverFailure = new AtomicReference<>();

    @After
    public void tearDown() throws Exception {
        if (serverSocket != null)
            serverSocket.close();
        if (serverThread != null) {
            serverThread.join(TimeUnit.SECONDS.toMillis(10));
            assertTrue("test TLS server did not stop", !serverThread.isAlive());
        }
        final Throwable failure = serverFailure.get();
        if (failure != null)
            throw new AssertionError("test TLS server failed", failure);
    }

    @Test
    public void relaysSingleFrameInBothDirections() throws Exception {
        final byte[] request = "hello from client".getBytes(StandardCharsets.UTF_8);
        final byte[] response = "hello from server".getBytes(StandardCharsets.UTF_8);
        final int port = startServer(socket -> {
            assertArrayEquals(request, readFrame(socket.getInputStream()));
            writeFrame(socket.getOutputStream(), response);
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            transport.send(frame(request));
            final ByteBuffer received = transport.receive();
            assertNotNull(received);
            assertArrayEquals(response, readPayload(received));
        }
    }

    @Test
    public void reassemblesFrameSplitAcrossRecords() throws Exception {
        final byte[] response = "split across two TLS records".getBytes(StandardCharsets.UTF_8);
        final int port = startServer(socket -> {
            final OutputStream out = socket.getOutputStream();
            // Flush the length prefix on its own so it lands in a separate TLS record from the
            // payload; the transport must stitch the two back together.
            out.write(response.length >>> 8);
            out.write(response.length & 0xff);
            out.flush();
            Thread.sleep(50);
            out.write(response);
            out.flush();
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            final ByteBuffer received = transport.receive();
            assertNotNull(received);
            assertArrayEquals(response, readPayload(received));
        }
    }

    @Test
    public void reassemblesMultipleFramesCoalescedIntoOneWrite() throws Exception {
        final byte[] first = "first frame".getBytes(StandardCharsets.UTF_8);
        final byte[] second = "second frame".getBytes(StandardCharsets.UTF_8);
        final int port = startServer(socket -> {
            final OutputStream out = socket.getOutputStream();
            out.write(first.length >>> 8);
            out.write(first.length & 0xff);
            out.write(first);
            out.write(second.length >>> 8);
            out.write(second.length & 0xff);
            out.write(second);
            out.flush();
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            final ByteBuffer firstFrame = transport.receive();
            assertNotNull(firstFrame);
            assertArrayEquals(first, readPayload(firstFrame));
            final ByteBuffer secondFrame = transport.receive();
            assertNotNull(secondFrame);
            assertArrayEquals(second, readPayload(secondFrame));
        }
    }

    @Test
    public void rejectsZeroLengthFrame() throws Exception {
        final int port = startServer(socket -> {
            final OutputStream out = socket.getOutputStream();
            out.write(0);
            out.write(0);
            out.flush();
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            try {
                transport.receive();
                fail("expected an IOException for a zero-length frame");
            } catch (final IOException expected) {
                assertTrue(expected.getMessage(), expected.getMessage().contains("invalid datagram length"));
            }
        }
    }

    @Test
    public void rejectsOversizedFrame() throws Exception {
        final int length = TlsProxyTransport.MAX_FRAME_SIZE + 1;
        final int port = startServer(socket -> {
            final OutputStream out = socket.getOutputStream();
            out.write(length >>> 8);
            out.write(length & 0xff);
            out.flush();
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            try {
                transport.receive();
                fail("expected an IOException for an oversized frame");
            } catch (final IOException expected) {
                assertTrue(expected.getMessage(), expected.getMessage().contains("invalid datagram length"));
            }
        }
    }

    @Test
    public void returnsNullWhenPeerClosesCleanly() throws Exception {
        final int port = startServer(socket -> {
            // The handler returns immediately; the server's try-with-resources then closes the
            // socket, sending a TLS close_notify with no data.
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            assertNull(transport.receive());
            assertNull("EOF must be sticky", transport.receive());
        }
    }

    @Test
    public void relaysMaximumSizedFrame() throws Exception {
        final byte[] payload = new byte[TlsProxyTransport.MAX_FRAME_SIZE];
        for (int i = 0; i < payload.length; i++)
            payload[i] = (byte) (i * 31 + 7);
        final int port = startServer(socket -> {
            assertArrayEquals(payload, readFrame(socket.getInputStream()));
            writeFrame(socket.getOutputStream(), payload);
        });
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            transport.send(frame(payload));
            final ByteBuffer received = transport.receive();
            assertNotNull(received);
            assertArrayEquals(payload, readPayload(received));
        }
    }

    @Test
    public void relaysConcurrentlyInBothDirections() throws Exception {
        // Echo every frame straight back until the client closes; this exercises the transport's
        // one-reader/one-writer discipline (concurrent wrap/unwrap over a shared channel).
        final int port = startServer(socket -> {
            final InputStream in = socket.getInputStream();
            final OutputStream out = socket.getOutputStream();
            for (;;) {
                final byte[] payload;
                try {
                    payload = readFrame(in);
                } catch (final EOFException e) {
                    return;
                }
                writeFrame(out, payload);
            }
        });
        final int frameCount = 200;
        final int payloadSize = 1000;
        try (TlsProxyTransport transport = connect(port)) {
            transport.handshake();
            final CountDownLatch received = new CountDownLatch(1);
            final AtomicReference<Throwable> receiveFailure = new AtomicReference<>();
            final Thread reader = new Thread(() -> {
                try {
                    for (int i = 0; i < frameCount; i++) {
                        final ByteBuffer payload = transport.receive();
                        if (payload == null) {
                            fail("unexpected EOF at frame " + i);
                            return;
                        }
                        assertArrayEquals(expectedPayload(i, payloadSize), readPayload(payload));
                    }
                } catch (final Throwable t) {
                    receiveFailure.set(t);
                } finally {
                    received.countDown();
                }
            }, "test-transport-reader");
            reader.start();
            for (int i = 0; i < frameCount; i++)
                transport.send(frame(expectedPayload(i, payloadSize)));
            assertTrue("reader did not finish", received.await(30, TimeUnit.SECONDS));
            reader.join(TimeUnit.SECONDS.toMillis(10));
            if (receiveFailure.get() != null)
                throw new AssertionError("concurrent receiver failed", receiveFailure.get());
        }
    }

    // --- Fixtures and helpers ------------------------------------------------------------------

    private static byte[] expectedPayload(final int sequence, final int size) {
        final byte[] payload = new byte[size];
        payload[0] = (byte) (sequence >>> 24);
        payload[1] = (byte) (sequence >>> 16);
        payload[2] = (byte) (sequence >>> 8);
        payload[3] = (byte) sequence;
        for (int i = 4; i < size; i++)
            payload[i] = (byte) (sequence + i);
        return payload;
    }

    private int startServer(final SocketHandler handler) throws Exception {
        serverSocket = (SSLServerSocket) serverContext().getServerSocketFactory()
                .createServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
        serverThread = new Thread(() -> {
            try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
                socket.startHandshake();
                handler.handle(socket);
            } catch (final Throwable t) {
                // A close() from tearDown is expected to surface here as an IOException.
                if (!serverSocket.isClosed())
                    serverFailure.compareAndSet(null, t);
            }
        }, "test-tls-server");
        serverThread.start();
        return serverSocket.getLocalPort();
    }

    private static TlsProxyTransport connect(final int port) throws Exception {
        final SocketChannel channel = SocketChannel.open();
        channel.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port));
        return new TlsProxyTransport(clientContext(), channel, "127.0.0.1", port, "localhost");
    }

    private static ByteBuffer frame(final byte[] payload) {
        final ByteBuffer buffer = ByteBuffer.allocateDirect(2 + payload.length);
        buffer.put((byte) (payload.length >>> 8));
        buffer.put((byte) payload.length);
        buffer.put(payload);
        buffer.flip();
        return buffer;
    }

    private static byte[] readPayload(final ByteBuffer payload) {
        final byte[] out = new byte[payload.remaining()];
        payload.get(out);
        return out;
    }

    private static byte[] readFrame(final InputStream in) throws IOException {
        final int high = in.read();
        final int low = in.read();
        if (high < 0 || low < 0)
            throw new EOFException();
        final int length = (high << 8) | low;
        final byte[] payload = new byte[length];
        int offset = 0;
        while (offset < length) {
            final int n = in.read(payload, offset, length - offset);
            if (n < 0)
                throw new EOFException();
            offset += n;
        }
        return payload;
    }

    private static void writeFrame(final OutputStream out, final byte[] payload) throws IOException {
        out.write(payload.length >>> 8);
        out.write(payload.length & 0xff);
        out.write(payload);
        out.flush();
    }

    private static SSLContext serverContext() throws Exception {
        final CertificateFactory certificates = CertificateFactory.getInstance("X.509");
        final Certificate certificate = certificates.generateCertificate(
                new ByteArrayInputStream(CERTIFICATE_PEM.getBytes(StandardCharsets.US_ASCII)));
        final PrivateKey privateKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(pemToDer(PRIVATE_KEY_PEM)));
        final KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("test", privateKey, new char[0], new Certificate[]{certificate});
        final KeyManagerFactory keyManagers =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keyStore, new char[0]);
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers.getKeyManagers(), null, new SecureRandom());
        return context;
    }

    private static SSLContext clientContext() throws Exception {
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

    private static byte[] pemToDer(final String pem) {
        final String body = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}
