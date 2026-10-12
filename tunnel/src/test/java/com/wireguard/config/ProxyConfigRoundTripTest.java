/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.crypto.KeyPair;

import org.junit.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ProxyConfigRoundTripTest {

    @Test
    public void proxy_fields_round_trip() throws Exception {
        final Peer peer = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .parseAllowedIPs("10.0.0.0/24")
                .setProxiedTunnel(true)
                .parseProxyServer("proxy.example.com:443")
                .setProxyTlsHostname("sni.example.com")
                .setProxyPinnedPubkey("sha256//abc;sha256//def")
                .build();
        final String text = peer.toWgQuickString();
        System.out.println("SERIALIZED:\n" + text);
        final Peer parsed = Peer.parse(Arrays.asList(text.split("\n")));
        assertTrue("proxiedTunnel should survive", parsed.isProxiedTunnel());
        assertEquals("proxy.example.com:443", parsed.getProxyServer().get().toString());
        assertEquals("sni.example.com", parsed.getProxyTlsHostname().get());
        assertEquals("sha256//abc;sha256//def", parsed.getProxyPinnedPubkey().get());
    }

    /**
     * Unchecking the "send packets over TLS" box must not erase the relay settings from the stored
     * configuration; the values should still round trip with the tunnel disabled.
     */
    @Test
    public void proxy_fields_survive_when_disabled() throws Exception {
        final Peer peer = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .setProxiedTunnel(false)
                .parseProxyServer("proxy.example.com:443")
                .setProxyTlsHostname("sni.example.com")
                .setProxyPinnedPubkey("sha256//abc")
                .build();
        final String text = peer.toWgQuickString();
        System.out.println("SERIALIZED (disabled):\n" + text);
        final Peer parsed = Peer.parse(Arrays.asList(text.split("\n")));
        assertFalse("proxiedTunnel should stay disabled", parsed.isProxiedTunnel());
        assertEquals("proxy.example.com:443", parsed.getProxyServer().get().toString());
        assertEquals("sni.example.com", parsed.getProxyTlsHostname().get());
        assertEquals("sha256//abc", parsed.getProxyPinnedPubkey().get());
    }

    /**
     * Only the peers with a relay entry in the userspace config may have their endpoint overridden;
     * the endpoints of the other peers must be left alone.
     */
    @Test
    public void relay_endpoints_override_only_proxied_peers() throws Exception {
        final KeyPair proxiedPair = new KeyPair();
        final KeyPair directPair = new KeyPair();
        final Config config = new Config.Builder()
                .setInterface(new Interface.Builder()
                        .parsePrivateKey(new KeyPair().getPrivateKey().toBase64())
                        .parseAddresses("10.0.0.2/32")
                        .build())
                .addPeer(new Peer.Builder()
                        .parsePublicKey(proxiedPair.getPublicKey().toBase64())
                        .setProxiedTunnel(true)
                        .parseProxyServer("proxy.example.com:443")
                        .build())
                .addPeer(new Peer.Builder()
                        .parsePublicKey(directPair.getPublicKey().toBase64())
                        .parseEndpoint("192.0.2.1:51820")
                        .build())
                .build();
        final Map<com.wireguard.crypto.Key, InetEndpoint> relayEndpoints = new HashMap<>();
        relayEndpoints.put(proxiedPair.getPublicKey(), InetEndpoint.parse("127.0.0.1:4321"));
        final String text = config.toWgUserspaceString(relayEndpoints);
        System.out.println("USERSPACE:\n" + text);
        assertTrue("proxied peer must point at the relay",
                text.contains("endpoint=127.0.0.1:4321"));
        assertTrue("unproxied peer must keep its own endpoint",
                text.contains("endpoint=192.0.2.1:51820"));
    }

    /**
     * "Try UDP first" defaults to enabled, is not serialized when enabled, and round trips when
     * disabled. Its value also survives when the TLS proxy itself is switched off.
     */
    @Test
    public void try_udp_first_defaults_on_and_round_trips_when_disabled() throws Exception {
        final Peer defaultPeer = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .build();
        assertTrue("tryUdpFirst should default to enabled", defaultPeer.isTryUdpFirst());
        final Peer explicit = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .parseTryUdpFirst("true")
                .build();
        assertTrue(explicit.isTryUdpFirst());
        final Peer disabled = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .setProxiedTunnel(true)
                .parseProxyServer("proxy.example.com:443")
                .setTryUdpFirst(false)
                .build();
        assertFalse(disabled.isTryUdpFirst());
        final String text = disabled.toWgQuickString();
        System.out.println("SERIALIZED (tryUdpFirst=false):\n" + text);
        assertTrue("the disabled flag must be serialized", text.contains("TryUdpFirst = false"));
        final Peer parsed = Peer.parse(Arrays.asList(text.split("\n")));
        assertFalse("tryUdpFirst=false should survive a round trip", parsed.isTryUdpFirst());
        // Disabling the proxy must not erase the TryUdpFirst setting either.
        final Peer disabledProxy = new Peer.Builder()
                .parsePublicKey(new KeyPair().getPublicKey().toBase64())
                .setProxiedTunnel(false)
                .setTryUdpFirst(false)
                .build();
        final Peer parsedDisabledProxy = Peer.parse(
                Arrays.asList(disabledProxy.toWgQuickString().split("\n")));
        assertFalse("tryUdpFirst=false should survive with the proxy disabled",
                parsedDisabledProxy.isTryUdpFirst());
        // An invalid value is rejected with the right location.
        try {
            new Peer.Builder().parseTryUdpFirst("sometimes");
            fail("parseTryUdpFirst(\"sometimes\") must be rejected");
        } catch (final BadConfigException e) {
            assertEquals(BadConfigException.Location.TRY_UDP_FIRST, e.getLocation());
        }
    }

    /**
     * Endpoints that share a hostname but differ in port must share a single DNS resolution.
     */
    @Test
    public void distinct_hostnames_are_resolved_once_and_shared() throws Exception {
        final InetEndpoint first = InetEndpoint.parse("localhost:443");
        final InetEndpoint second = InetEndpoint.parse("localhost:51820");
        final InetEndpoint unresolvable = InetEndpoint.parse("invalid.invalid:443");
        final InetEndpoint numeric = InetEndpoint.parse("192.0.2.7:51820");
        final Set<String> unresolved = InetEndpoint.resolveDistinctHosts(
                Arrays.asList(first, second, unresolvable, numeric));
        assertTrue("localhost must resolve", first.getResolved().isPresent());
        assertEquals("the resolved address must be shared with the same-host endpoint",
                first.getResolved().get().getHost(), second.getResolved().get().getHost());
        assertEquals("each resolved endpoint keeps its own port", 443, first.getResolved().get().getPort());
        assertEquals(51820, second.getResolved().get().getPort());
        assertTrue("numeric endpoints are always resolved", numeric.getResolved().isPresent());
        assertTrue(unresolved.contains("invalid.invalid"));
        assertFalse(unresolved.contains("localhost"));
    }
}
