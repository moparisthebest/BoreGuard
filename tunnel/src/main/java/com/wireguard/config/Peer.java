/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.config.BadConfigException.Location;
import com.wireguard.config.BadConfigException.Reason;
import com.wireguard.config.BadConfigException.Section;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.wireguard.util.NonNullForAll;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import androidx.annotation.Nullable;

/**
 * Represents the configuration for a WireGuard peer (a [Peer] block). Peers must have a public key,
 * and may optionally have several other attributes.
 * <p>
 * Instances of this class are immutable.
 */
@NonNullForAll
public final class Peer {
    private final Set<InetNetwork> allowedIps;
    private final Optional<InetEndpoint> endpoint;
    private final Optional<Integer> persistentKeepalive;
    private final Optional<Key> preSharedKey;
    private final Key publicKey;
    private final boolean proxiedTunnel;
    private final boolean tryUdpFirst;
    private final Optional<InetEndpoint> proxyServer;
    private final Optional<String> proxyTlsHostname;
    private final Optional<String> proxyPinnedPubkey;

    private Peer(final Builder builder) {
        // Defensively copy to ensure immutability even if the Builder is reused.
        allowedIps = Collections.unmodifiableSet(new LinkedHashSet<>(builder.allowedIps));
        endpoint = builder.endpoint;
        persistentKeepalive = builder.persistentKeepalive;
        preSharedKey = builder.preSharedKey;
        publicKey = Objects.requireNonNull(builder.publicKey, "Peers must have a public key");
        proxiedTunnel = builder.proxiedTunnel;
        tryUdpFirst = builder.tryUdpFirst;
        proxyServer = builder.proxyServer;
        proxyTlsHostname = builder.proxyTlsHostname;
        proxyPinnedPubkey = builder.proxyPinnedPubkey;
    }

    /**
     * Parses an series of "KEY = VALUE" lines into a {@code Peer}. Throws {@link ParseException} if
     * the input is not well-formed or contains unknown attributes.
     *
     * @param lines an iterable sequence of lines, containing at least a public key attribute
     * @return a {@code Peer} with all of its attributes set from {@code lines}
     */
    public static Peer parse(final Iterable<? extends CharSequence> lines)
            throws BadConfigException {
        final Builder builder = new Builder();
        for (final CharSequence line : lines) {
            final Attribute attribute = Attribute.parse(line).orElseThrow(() ->
                    new BadConfigException(Section.PEER, Location.TOP_LEVEL,
                            Reason.SYNTAX_ERROR, line));
            switch (attribute.getKey().toLowerCase(Locale.ENGLISH)) {
                case "allowedips":
                    builder.parseAllowedIPs(attribute.getValue());
                    break;
                case "endpoint":
                    builder.parseEndpoint(attribute.getValue());
                    break;
                case "persistentkeepalive":
                    builder.parsePersistentKeepalive(attribute.getValue());
                    break;
                case "presharedkey":
                    builder.parsePreSharedKey(attribute.getValue());
                    break;
                case "publickey":
                    builder.parsePublicKey(attribute.getValue());
                    break;
                case "proxiedtunnel":
                    builder.parseProxiedTunnel(attribute.getValue());
                    break;
                case "proxyserver":
                    builder.parseProxyServer(attribute.getValue());
                    break;
                case "proxytlshostname":
                    builder.setProxyTlsHostname(attribute.getValue());
                    break;
                case "proxypinnedpubkey":
                    builder.setProxyPinnedPubkey(attribute.getValue());
                    break;
                case "tryudpfirst":
                    builder.parseTryUdpFirst(attribute.getValue());
                    break;
                default:
                    throw new BadConfigException(Section.PEER, Location.TOP_LEVEL,
                            Reason.UNKNOWN_ATTRIBUTE, attribute.getKey());
            }
        }
        return builder.build();
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof Peer))
            return false;
        final Peer other = (Peer) obj;
        return allowedIps.equals(other.allowedIps)
                && endpoint.equals(other.endpoint)
                && persistentKeepalive.equals(other.persistentKeepalive)
                && preSharedKey.equals(other.preSharedKey)
                && publicKey.equals(other.publicKey)
                && proxiedTunnel == other.proxiedTunnel
                && tryUdpFirst == other.tryUdpFirst
                && proxyServer.equals(other.proxyServer)
                && proxyTlsHostname.equals(other.proxyTlsHostname)
                && proxyPinnedPubkey.equals(other.proxyPinnedPubkey);
    }

    /**
     * Returns the peer's set of allowed IPs.
     *
     * @return the set of allowed IPs
     */
    public Set<InetNetwork> getAllowedIps() {
        // The collection is already immutable.
        return allowedIps;
    }

    /**
     * Returns the peer's endpoint.
     *
     * @return the endpoint, or {@code Optional.empty()} if none is configured
     */
    public Optional<InetEndpoint> getEndpoint() {
        return endpoint;
    }

    /**
     * Returns the peer's persistent keepalive.
     *
     * @return the persistent keepalive, or {@code Optional.empty()} if none is configured
     */
    public Optional<Integer> getPersistentKeepalive() {
        return persistentKeepalive;
    }

    /**
     * Returns the peer's pre-shared key.
     *
     * @return the pre-shared key, or {@code Optional.empty()} if none is configured
     */
    public Optional<Key> getPreSharedKey() {
        return preSharedKey;
    }

    /**
     * Returns the peer's public key.
     *
     * @return the public key
     */
    public Key getPublicKey() {
        return publicKey;
    }

    /**
     * Returns whether this peer's packets should be sent to a TLS proxy server instead of directly
     * over UDP. Only supported by the userspace backend.
     *
     * @return {@code true} if this peer's packets should be proxied over TLS
     */
    public boolean isProxiedTunnel() {
        return proxiedTunnel;
    }

    /**
     * Returns the host:port of the TLS proxy server that this peer's packets will be forwarded to.
     *
     * @return the proxy server endpoint, or {@code Optional.empty()} if none is configured
     */
    public Optional<InetEndpoint> getProxyServer() {
        return proxyServer;
    }

    /**
     * Returns the hostname used for TLS SNI (and pinning defaults) when connecting to the proxy
     * server. If absent, the hostname part of the proxy server endpoint is used when it is not an
     * IP literal.
     *
     * @return the TLS hostname, or {@code Optional.empty()} if none is configured
     */
    public Optional<String> getProxyTlsHostname() {
        return proxyTlsHostname;
    }

    /**
     * Returns whether a proxied peer should also have its handshakes sent out over direct UDP,
     * with the first path to answer a handshake winning: if direct UDP responds before the TLS
     * proxy, the proxy is disconnected and packets flow directly over UDP until the next
     * handshake is raced over both paths again. Has no effect when {@link #isProxiedTunnel()} is
     * {@code false}.
     *
     * @return {@code true} (the default) if UDP should be preferred where possible
     */
    public boolean isTryUdpFirst() {
        return tryUdpFirst;
    }

    /**
     * Returns the semicolon-separated list of {@code sha256//...} pinned public keys. If present
     * and non-empty, the proxy server's certificate public key must match one of them; otherwise
     * any certificate is accepted.
     *
     * @return the pinned server keys, or {@code Optional.empty()} if none are configured
     */
    public Optional<String> getProxyPinnedPubkey() {
        return proxyPinnedPubkey;
    }

    @Override
    public int hashCode() {
        int hash = 1;
        hash = 31 * hash + allowedIps.hashCode();
        hash = 31 * hash + endpoint.hashCode();
        hash = 31 * hash + persistentKeepalive.hashCode();
        hash = 31 * hash + preSharedKey.hashCode();
        hash = 31 * hash + publicKey.hashCode();
        hash = 31 * hash + (proxiedTunnel ? 1231 : 1237);
        hash = 31 * hash + (tryUdpFirst ? 1231 : 1237);
        hash = 31 * hash + proxyServer.hashCode();
        hash = 31 * hash + proxyTlsHostname.hashCode();
        hash = 31 * hash + proxyPinnedPubkey.hashCode();
        return hash;
    }

    /**
     * Converts the {@code Peer} into a string suitable for debugging purposes. The {@code Peer} is
     * identified by its public key and (if known) its endpoint.
     *
     * @return a concise single-line identifier for the {@code Peer}
     */
    @Override
    public String toString() {
        final StringBuilder sb = new StringBuilder("(Peer ");
        sb.append(publicKey.toBase64());
        endpoint.ifPresent(ep -> sb.append(" @").append(ep));
        sb.append(')');
        return sb.toString();
    }

    /**
     * Converts the {@code Peer} into a string suitable for inclusion in a {@code wg-quick}
     * configuration file.
     *
     * @return the {@code Peer} represented as a series of "Key = Value" lines
     */
    public String toWgQuickString() {
        final StringBuilder sb = new StringBuilder();
        if (!allowedIps.isEmpty())
            sb.append("AllowedIPs = ").append(Attribute.join(allowedIps)).append('\n');
        endpoint.ifPresent(ep -> sb.append("Endpoint = ").append(ep).append('\n'));
        persistentKeepalive.ifPresent(pk -> sb.append("PersistentKeepalive = ").append(pk).append('\n'));
        preSharedKey.ifPresent(psk -> sb.append("PreSharedKey = ").append(psk.toBase64()).append('\n'));
        if (proxiedTunnel)
            sb.append("ProxiedTunnel = true\n");
        proxyServer.ifPresent(ep -> sb.append("ProxyServer = ").append(ep).append('\n'));
        proxyTlsHostname.ifPresent(h -> sb.append("ProxyTlsHostname = ").append(h).append('\n'));
        proxyPinnedPubkey.ifPresent(p -> sb.append("ProxyPinnedPubkey = ").append(p).append('\n'));
        if (!tryUdpFirst)
            sb.append("TryUdpFirst = false\n");
        sb.append("PublicKey = ").append(publicKey.toBase64()).append('\n');
        return sb.toString();
    }

    /**
     * Serializes the {@code Peer} for use with the WireGuard cross-platform userspace API. Note
     * that not all attributes are included in this representation.
     *
     * @return the {@code Peer} represented as a series of "key=value" lines
     */
    public String toWgUserspaceString() {
        return toWgUserspaceString(null);
    }

    /**
     * Serializes the {@code Peer} for use with the WireGuard cross-platform userspace API, using a
     * fixed relay endpoint instead of the configured endpoint. Note that not all attributes are
     * included in this representation.
     *
     * @param relayEndpoint the endpoint to use for this peer, or {@code null} to use the configured
     *                      endpoint
     * @return the {@code Peer} represented as a series of "key=value" lines
     */
    public String toWgUserspaceString(@Nullable final InetEndpoint relayEndpoint) {
        final StringBuilder sb = new StringBuilder();
        // The order here is important: public_key signifies the beginning of a new peer.
        sb.append("public_key=").append(publicKey.toHex()).append('\n');
        for (final InetNetwork allowedIp : allowedIps)
            sb.append("allowed_ip=").append(allowedIp).append('\n');
        if (relayEndpoint != null)
            sb.append("endpoint=").append(relayEndpoint).append('\n');
        else
            endpoint.flatMap(InetEndpoint::getResolved).ifPresent(ep -> sb.append("endpoint=").append(ep).append('\n'));
        persistentKeepalive.ifPresent(pk -> sb.append("persistent_keepalive_interval=").append(pk).append('\n'));
        preSharedKey.ifPresent(psk -> sb.append("preshared_key=").append(psk.toHex()).append('\n'));
        return sb.toString();
    }

    @SuppressWarnings("UnusedReturnValue")
    public static final class Builder {
        // See wg(8)
        private static final int MAX_PERSISTENT_KEEPALIVE = 65535;

        // Defaults to an empty set.
        private final Set<InetNetwork> allowedIps = new LinkedHashSet<>();
        // Defaults to not present.
        private Optional<InetEndpoint> endpoint = Optional.empty();
        // Defaults to not present.
        private Optional<Integer> persistentKeepalive = Optional.empty();
        // Defaults to not present.
        private Optional<Key> preSharedKey = Optional.empty();
        // No default; must be provided before building.
        @Nullable private Key publicKey;
        // Defaults to enabled.
        private boolean tryUdpFirst = true;
        // Defaults to not enabled.
        private boolean proxiedTunnel = false;
        // Defaults to not present.
        private Optional<InetEndpoint> proxyServer = Optional.empty();
        // Defaults to not present.
        private Optional<String> proxyTlsHostname = Optional.empty();
        // Defaults to not present.
        private Optional<String> proxyPinnedPubkey = Optional.empty();

        public Builder addAllowedIp(final InetNetwork allowedIp) {
            allowedIps.add(allowedIp);
            return this;
        }

        public Builder addAllowedIps(final Collection<InetNetwork> allowedIps) {
            this.allowedIps.addAll(allowedIps);
            return this;
        }

        public Peer build() throws BadConfigException {
            if (publicKey == null)
                throw new BadConfigException(Section.PEER, Location.PUBLIC_KEY,
                        Reason.MISSING_ATTRIBUTE, null);
            if (proxiedTunnel && proxyServer.isEmpty())
                throw new BadConfigException(Section.PEER, Location.PROXY_SERVER,
                        Reason.MISSING_ATTRIBUTE, null);
            return new Peer(this);
        }

        public Builder parseAllowedIPs(final CharSequence allowedIps) throws BadConfigException {
            try {
                for (final String allowedIp : Attribute.split(allowedIps))
                    addAllowedIp(InetNetwork.parse(allowedIp));
                return this;
            } catch (final ParseException e) {
                throw new BadConfigException(Section.PEER, Location.ALLOWED_IPS, e);
            }
        }

        public Builder parseEndpoint(final String endpoint) throws BadConfigException {
            try {
                return setEndpoint(InetEndpoint.parse(endpoint));
            } catch (final ParseException e) {
                throw new BadConfigException(Section.PEER, Location.ENDPOINT, e);
            }
        }

        public Builder parsePersistentKeepalive(final String persistentKeepalive)
                throws BadConfigException {
            try {
                return setPersistentKeepalive(Integer.parseInt(persistentKeepalive));
            } catch (final NumberFormatException e) {
                throw new BadConfigException(Section.PEER, Location.PERSISTENT_KEEPALIVE,
                        persistentKeepalive, e);
            }
        }

        public Builder parsePreSharedKey(final String preSharedKey) throws BadConfigException {
            try {
                return setPreSharedKey(Key.fromBase64(preSharedKey));
            } catch (final KeyFormatException e) {
                throw new BadConfigException(Section.PEER, Location.PRE_SHARED_KEY, e);
            }
        }

        public Builder parsePublicKey(final String publicKey) throws BadConfigException {
            try {
                return setPublicKey(Key.fromBase64(publicKey));
            } catch (final KeyFormatException e) {
                throw new BadConfigException(Section.PEER, Location.PUBLIC_KEY, e);
            }
        }

        public Builder setProxiedTunnel(final boolean proxiedTunnel) {
            this.proxiedTunnel = proxiedTunnel;
            return this;
        }

        public Builder parseProxiedTunnel(final String proxiedTunnel) throws BadConfigException {
            if ("true".equalsIgnoreCase(proxiedTunnel))
                return setProxiedTunnel(true);
            if ("false".equalsIgnoreCase(proxiedTunnel))
                return setProxiedTunnel(false);
            throw new BadConfigException(Section.PEER, Location.PROXY_SERVER,
                    Reason.INVALID_VALUE, proxiedTunnel);
        }

        public Builder parseProxyServer(final String proxyServer) throws BadConfigException {
            try {
                this.proxyServer = Optional.of(InetEndpoint.parse(proxyServer));
                return this;
            } catch (final ParseException e) {
                throw new BadConfigException(Section.PEER, Location.PROXY_SERVER, e);
            }
        }

        public Builder setProxyTlsHostname(final String hostname) {
            proxyTlsHostname = hostname.isEmpty() ? Optional.empty() : Optional.of(hostname);
            return this;
        }

        public Builder setProxyPinnedPubkey(final String pinnedPubkey) {
            proxyPinnedPubkey = pinnedPubkey.isEmpty() ? Optional.empty() : Optional.of(pinnedPubkey);
            return this;
        }

        public Builder setTryUdpFirst(final boolean tryUdpFirst) {
            this.tryUdpFirst = tryUdpFirst;
            return this;
        }

        public Builder parseTryUdpFirst(final String tryUdpFirst) throws BadConfigException {
            if ("true".equalsIgnoreCase(tryUdpFirst))
                return setTryUdpFirst(true);
            if ("false".equalsIgnoreCase(tryUdpFirst))
                return setTryUdpFirst(false);
            throw new BadConfigException(Section.PEER, Location.TRY_UDP_FIRST,
                    Reason.INVALID_VALUE, tryUdpFirst);
        }

        public Builder setEndpoint(final InetEndpoint endpoint) {
            this.endpoint = Optional.of(endpoint);
            return this;
        }

        public Builder setPersistentKeepalive(final int persistentKeepalive)
                throws BadConfigException {
            if (persistentKeepalive < 0 || persistentKeepalive > MAX_PERSISTENT_KEEPALIVE)
                throw new BadConfigException(Section.PEER, Location.PERSISTENT_KEEPALIVE,
                        Reason.INVALID_VALUE, String.valueOf(persistentKeepalive));
            this.persistentKeepalive = persistentKeepalive == 0 ?
                    Optional.empty() : Optional.of(persistentKeepalive);
            return this;
        }

        public Builder setPreSharedKey(final Key preSharedKey) {
            this.preSharedKey = Optional.of(preSharedKey);
            return this;
        }

        public Builder setPublicKey(final Key publicKey) {
            this.publicKey = publicKey;
            return this;
        }
    }
}
