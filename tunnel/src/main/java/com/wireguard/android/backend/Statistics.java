/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.os.SystemClock;

import com.wireguard.crypto.Key;
import com.wireguard.util.NonNullForAll;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import androidx.annotation.Nullable;

/**
 * Class representing transfer statistics for a {@link Tunnel} instance.
 */
@NonNullForAll
public class Statistics {
    public record PeerStats(long rxBytes, long txBytes, long latestHandshakeEpochMillis, @Nullable Boolean directUdp, @Nullable String serverPin) { }
    private final Map<Key, PeerStats> stats = new HashMap<>();
    private long lastTouched = SystemClock.elapsedRealtime();

    Statistics() {
    }

    /**
     * Add a peer and its current stats to the internal map.
     *
     * @param key               A WireGuard public key bound to a particular peer
     * @param rxBytes           The received traffic for the {@link com.wireguard.config.Peer} referenced by
     *                          the provided {@link Key}. This value is in bytes
     * @param txBytes           The transmitted traffic for the {@link com.wireguard.config.Peer} referenced by
     *                          the provided {@link Key}. This value is in bytes.
     * @param latestHandshake   The timestamp of the latest handshake for the {@link com.wireguard.config.Peer}
     *                          referenced by the provided {@link Key}. The value is in epoch milliseconds.
     */
    void add(final Key key, final long rxBytes, final long txBytes, final long latestHandshake) {
        stats.put(key, new PeerStats(rxBytes, txBytes, latestHandshake, null, null));
        lastTouched = SystemClock.elapsedRealtime();
    }

    /**
     * Records whether the given peer's traffic currently flows over direct UDP rather than the
     * TLS proxy. Only meaningful for peers relayed by a backend that supports the TLS proxy; a
     * peer with no known transport state keeps a {@code null} flag.
     *
     * @param key       A WireGuard public key bound to a particular peer
     * @param directUdp Whether the peer's packets are currently being sent over direct UDP
     */
    void setDirectUdp(final Key key, final boolean directUdp) {
        final PeerStats existing = stats.get(key);
        if (existing == null)
            stats.put(key, new PeerStats(0L, 0L, 0L, directUdp, null));
        else
            stats.put(key, new PeerStats(existing.rxBytes(), existing.txBytes(),
                    existing.latestHandshakeEpochMillis(), directUdp, existing.serverPin()));
        lastTouched = SystemClock.elapsedRealtime();
    }

    /**
     * Records the SHA-256 SPKI pin observed on the peer's most recent successful TLS proxy
     * handshake. Kept separate from {@link #setDirectUdp} so each can be updated without clearing
     * the other. Only meaningful for peers relayed over a TLS proxy.
     *
     * @param key       A WireGuard public key bound to a particular peer
     * @param serverPin The {@code sha256//...} pin presented by the proxy server
     */
    void setServerPin(final Key key, final String serverPin) {
        final PeerStats existing = stats.get(key);
        if (existing == null)
            stats.put(key, new PeerStats(0L, 0L, 0L, null, serverPin));
        else
            stats.put(key, new PeerStats(existing.rxBytes(), existing.txBytes(),
                    existing.latestHandshakeEpochMillis(), existing.directUdp(), serverPin));
        lastTouched = SystemClock.elapsedRealtime();
    }

    /**
     * Check if the statistics are stale, indicating the need for the {@link Backend} to update them.
     *
     * @return boolean indicating if the current statistics instance has stale values.
     */
    public boolean isStale() {
        return SystemClock.elapsedRealtime() - lastTouched > 900;
    }

    /**
     * Get the statistics for the {@link com.wireguard.config.Peer} referenced by the provided {@link Key}
     *
     * @param peer A {@link Key} representing a {@link com.wireguard.config.Peer}.
     * @return a {@link PeerStats} representing various statistics about this peer.
     */
    @Nullable
    public PeerStats peer(final Key peer) {
        return stats.get(peer);
    }

    /**
     * Get the list of peers being tracked by this instance.
     *
     * @return An array of {@link Key} instances representing WireGuard
     * {@link com.wireguard.config.Peer}s
     */
    public Key[] peers() {
        return stats.keySet().toArray(new Key[0]);
    }

    /**
     * Get the total received traffic by all the peers being tracked by this instance
     *
     * @return a long representing the number of bytes received by the peers being tracked.
     */
    public long totalRx() {
        long rx = 0;
        for (final PeerStats val : stats.values()) {
            rx += val.rxBytes;
        }
        return rx;
    }

    /**
     * Get the total transmitted traffic by all the peers being tracked by this instance
     *
     * @return a long representing the number of bytes transmitted by the peers being tracked.
     */
    public long totalTx() {
        long tx = 0;
        for (final PeerStats val : stats.values()) {
            tx += val.txBytes;
        }
        return tx;
    }
}
