/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import com.wireguard.util.NonNullForAll;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.util.Collections;
import java.util.concurrent.locks.ReentrantLock;

import javax.annotation.Nullable;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

/**
 * A TLS client transport for the wireguard-proxy protocol, built directly on an {@link SSLEngine}
 * over a blocking {@link SocketChannel}.
 * <p>
 * This exists instead of {@code SSLSocket} purely to remove userspace copies. Conscrypt's
 * {@code SSLEngine} has zero-copy native fast paths for <em>direct</em> {@link ByteBuffer}s on all
 * four legs (plaintext in/out and ciphertext in/out); its default {@code SSLSocket} implementation
 * ({@code ConscryptEngineSocket}) cannot use them because its streams always hand it heap buffers.
 * Holding every packet in direct buffers here therefore keeps the plaintext, the ciphertext and the
 * socket read/write paths free of {@code memcpy}s, whereas the equivalent {@code SSLSocket} code
 * performs two to three per datagram per direction.
 * <p>
 * The class performs no framing on the write side: the caller hands it a fully-formed plaintext
 * frame (a 2-byte big-endian length prefix followed by the payload) and it encrypts and writes it.
 * On the read side it owns the reassembly, because TLS record boundaries do not align with the
 * protocol's frames; {@link #receive()} returns a view of one complete frame's payload.
 * <p>
 * Instances are safe to use from one sending thread and one receiving thread at a time. That mirrors
 * the way {@code SSLSocket} is used on the relay path, and it is safe because Conscrypt makes each
 * individual {@code wrap}/{@code unwrap} call atomic. Writes are additionally serialized by a lock
 * so a post-handshake message produced on the reader thread can never interleave with a data write.
 */
@NonNullForAll
final class TlsProxyTransport implements Closeable {
    /** Maximum WireGuard datagram size the proxy protocol frames with a 2-byte length prefix. */
    static final int MAX_FRAME_SIZE = 2048;

    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    private final SSLEngine engine;
    private final SocketChannel channel;
    // Direct ciphertext buffers; their size is the engine's own requirement for one TLS record.
    private final ByteBuffer cipherOut;
    private final ByteBuffer cipherIn;
    // Direct plaintext buffer: holds decrypted {@code [2-byte length][payload]} frames until parsed.
    // Sized so that after compacting away consumed frames there is always room for a full record of
    // fresh plaintext without an overflow.
    private final ByteBuffer plainIn;
    // Serializes every (wrap -> write) sequence, including the handshake and any post-handshake
    // message flushed from the reader thread.
    private final ReentrantLock writeLock = new ReentrantLock();

    // Logical end of the decrypted data buffered in plainIn. plainIn itself is left in "read mode"
    // (position = next unparsed byte) between calls, but its limit is briefly narrowed while a frame
    // view is handed to the caller, so the true end is tracked here.
    private int plainEnd;
    private boolean eof;

    /**
     * Creates the transport and configures the client {@link SSLEngine}, including SNI. The channel
     * must already be connected (and, on Android, protected from the VPN).
     *
     * @param context      an {@link SSLContext} (its trust manager decides whether certificates are
     *                     accepted; this class never validates them itself)
     * @param channel      the connected blocking channel carrying the TLS byte stream
     * @param peerHost     host used for session identification and as a default SNI value
     * @param peerPort     port used for session identification
     * @param sniHostname  the SNI hostname to advertise, or {@code null} to send no SNI extension
     */
    TlsProxyTransport(final SSLContext context, final SocketChannel channel,
                      final String peerHost, final int peerPort, @Nullable final String sniHostname) {
        this.channel = channel;
        engine = context.createSSLEngine(peerHost, peerPort);
        engine.setUseClientMode(true);
        if (sniHostname != null) {
            final SSLParameters parameters = engine.getSSLParameters();
            try {
                parameters.setServerNames(Collections.singletonList(new SNIHostName(sniHostname)));
                engine.setSSLParameters(parameters);
            } catch (final IllegalArgumentException ignored) {
                // Not a valid SNI hostname; proceed without SNI, matching the SSLSocket path.
            }
        }
        final SSLSession session = engine.getSession();
        cipherOut = ByteBuffer.allocateDirect(session.getPacketBufferSize());
        cipherIn = ByteBuffer.allocateDirect(session.getPacketBufferSize());
        plainIn = ByteBuffer.allocateDirect(session.getApplicationBufferSize() + MAX_FRAME_SIZE + 2);
        cipherIn.limit(0); // read mode, empty
    }

    /**
     * Drives the TLS handshake to completion, blocking until it finishes.
     *
     * @return the negotiated session, for certificate pinning and logging
     * @throws IOException if the handshake fails or the peer closes the connection
     */
    SSLSession handshake() throws IOException {
        try {
            engine.beginHandshake();
        } catch (final SSLException e) {
            throw new IOException("TLS handshake could not be started", e);
        }
        for (;;) {
            final SSLEngineResult.HandshakeStatus status = engine.getHandshakeStatus();
            if (status == SSLEngineResult.HandshakeStatus.NEED_UNWRAP
                    || "NEED_UNWRAP_AGAIN".equals(status.name())) {
                unwrapHandshake();
            } else if (status == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                wrapHandshake();
            } else if (status == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                runDelegatedTasks();
            } else {
                // FINISHED (or NOT_HANDSHAKING): any plaintext already decrypted alongside the
                // handshake belongs to the caller, so hand it over rather than discarding it.
                plainIn.flip();
                plainEnd = plainIn.limit();
                return engine.getSession();
            }
        }
    }

    /**
     * Encrypts one plaintext frame and writes it to the channel, blocking until every byte is out.
     * The frame's {@code [position, limit)} must be a 2-byte length prefix followed by the payload.
     *
     * @param frame the direct-or-heap frame buffer; its position is advanced to its limit
     * @throws IOException on any transport or TLS failure
     */
    void send(final ByteBuffer frame) throws IOException {
        writeLock.lock();
        try {
            do {
                cipherOut.clear();
                final SSLEngineResult result;
                try {
                    result = engine.wrap(frame, cipherOut);
                } catch (final SSLException e) {
                    throw new IOException("TLS wrap failed", e);
                }
                if (result.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW)
                    throw new IOException("TLS output buffer too small for one record");
                if (result.getStatus() == SSLEngineResult.Status.CLOSED)
                    throw new IOException("TLS connection is closed");
                if (cipherOut.position() > 0) {
                    cipherOut.flip();
                    writeFully(cipherOut);
                }
                if (result.bytesConsumed() == 0 && result.bytesProduced() == 0 && frame.hasRemaining())
                    throw new IOException("TLS engine made no progress while wrapping");
            } while (frame.hasRemaining());
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * Blocks until one complete protocol frame has been decrypted. The returned buffer is a direct
     * view whose {@code [position, limit)} is exactly the frame payload (the length prefix has been
     * stripped); it is valid until the next call, and the caller <em>must</em> advance its position
     * to its limit (for example by sending it) before calling this method again.
     *
     * @return the payload view, or {@code null} once the peer has closed the connection
     * @throws IOException on a transport failure or an invalid frame length
     */
    @Nullable
    ByteBuffer receive() throws IOException {
        for (;;) {
            plainIn.limit(plainEnd);
            if (plainIn.remaining() >= 2) {
                final int start = plainIn.position();
                final int length = (plainIn.get(start) & 0xff) << 8 | (plainIn.get(start + 1) & 0xff);
                if (length == 0 || length > MAX_FRAME_SIZE)
                    throw new IOException("Received invalid datagram length " + length + " from proxy");
                if (plainIn.remaining() >= 2 + length) {
                    plainIn.position(start + 2);
                    plainIn.limit(start + 2 + length);
                    return plainIn;
                }
            }
            if (eof)
                return null;
            decryptMore();
        }
    }

    /** @return whether the underlying channel is still open */
    boolean isOpen() {
        return channel.isOpen();
    }

    /** @return the channel this transport reads and writes, for ownership comparisons */
    SocketChannel channel() {
        return channel;
    }

    @Override
    public void close() {
        try {
            channel.close();
        } catch (final IOException ignored) {
        }
    }

    // --- Internals -----------------------------------------------------------------------------

    private void unwrapHandshake() throws IOException {
        for (;;) {
            if (!cipherIn.hasRemaining())
                fillCipherIn();
            final SSLEngineResult result;
            try {
                result = engine.unwrap(cipherIn, plainIn);
            } catch (final SSLException e) {
                throw new IOException("TLS handshake failed", e);
            }
            switch (result.getStatus()) {
                case OK:
                    if (result.bytesConsumed() > 0 || result.bytesProduced() > 0)
                        return; // Progress made; the caller re-reads the handshake status.
                    // No progress with data still buffered means the engine is stuck.
                    if (cipherIn.hasRemaining())
                        throw new IOException("TLS handshake made no progress");
                    fillCipherIn();
                    break;
                case BUFFER_UNDERFLOW:
                    fillCipherIn();
                    break;
                case BUFFER_OVERFLOW:
                    throw new IOException("TLS handshake produced more data than expected");
                case CLOSED:
                    throw new EOFException("TLS proxy closed the connection during the handshake");
                default:
                    break;
            }
        }
    }

    private void wrapHandshake() throws IOException {
        writeLock.lock();
        try {
            for (;;) {
                cipherOut.clear();
                final SSLEngineResult result;
                try {
                    result = engine.wrap(EMPTY, cipherOut);
                } catch (final SSLException e) {
                    throw new IOException("TLS handshake wrap failed", e);
                }
                if (cipherOut.position() > 0) {
                    cipherOut.flip();
                    writeFully(cipherOut);
                }
                if (result.bytesProduced() == 0)
                    return;
            }
        } finally {
            writeLock.unlock();
        }
    }

    /** Reads and decrypts until at least one byte of plaintext is available (or the peer closes). */
    private void decryptMore() throws IOException {
        plainIn.compact(); // switch to write mode, keeping any partial frame at the front
        for (;;) {
            if (!cipherIn.hasRemaining() && !fillCipherIn()) {
                finishRead();
                return;
            }
            final SSLEngineResult result;
            try {
                result = engine.unwrap(cipherIn, plainIn);
            } catch (final SSLException e) {
                throw new IOException("TLS unwrap failed", e);
            }
            switch (result.getStatus()) {
                case OK:
                    if (result.bytesProduced() > 0) {
                        plainIn.flip();
                        plainEnd = plainIn.limit();
                        return;
                    }
                    handlePostHandshake();
                    // Nothing decrypted. If the engine consumed nothing it needs more ciphertext,
                    // so force a read (which also surfaces a genuinely stuck engine as an error)
                    // rather than re-driving the same bytes forever.
                    if (result.bytesConsumed() == 0 && !fillCipherIn()) {
                        finishRead();
                        return;
                    }
                    break;
                case BUFFER_UNDERFLOW:
                    if (!fillCipherIn()) {
                        finishRead();
                        return;
                    }
                    break;
                case BUFFER_OVERFLOW:
                    plainIn.flip();
                    plainEnd = plainIn.limit();
                    return;
                case CLOSED:
                    finishRead();
                    return;
                default:
                    break;
            }
        }
    }

    private void finishRead() {
        eof = true;
        plainIn.flip();
        plainEnd = plainIn.limit();
    }

    /** Runs any {@code NEED_TASK} work and flushes any {@code NEED_WRAP} output the peer expects. */
    private void handlePostHandshake() throws IOException {
        final SSLEngineResult.HandshakeStatus status = engine.getHandshakeStatus();
        if (status == SSLEngineResult.HandshakeStatus.NEED_TASK)
            runDelegatedTasks();
        else if (status == SSLEngineResult.HandshakeStatus.NEED_WRAP)
            wrapHandshake();
    }

    private void runDelegatedTasks() {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null)
            task.run();
    }

    /**
     * Reads more ciphertext from the channel into {@link #cipherIn}, compacting any trailing partial
     * record to the front first, and leaves the buffer in read mode.
     *
     * @return {@code false} on end of stream
     */
    private boolean fillCipherIn() throws IOException {
        cipherIn.compact();
        if (!cipherIn.hasRemaining())
            throw new IOException("TLS record larger than the receive buffer");
        if (channel.read(cipherIn) < 0) {
            cipherIn.flip();
            return false;
        }
        cipherIn.flip();
        return true;
    }

    private void writeFully(final ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining())
            channel.write(buffer);
    }
}
