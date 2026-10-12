/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.crypto.KeyPair;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ProxyConfigRoundTripTest {

    @Test
    public void proxy_fields_round_trip() throws Exception {
        final Interface iface = new Interface.Builder()
                .setKeyPair(new KeyPair())
                .parseAddresses("10.0.0.2/32")
                .setProxiedTunnel(true)
                .parseProxyServer("proxy.example.com:443")
                .setProxyTlsHostname("sni.example.com")
                .setProxyPinnedPubkey("sha256//abc;sha256//def")
                .build();
        final String text = iface.toWgQuickString();
        System.out.println("SERIALIZED:\n" + text);
        final Interface parsed = Interface.parse(Arrays.asList(text.split("\n")));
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
        final Interface iface = new Interface.Builder()
                .setKeyPair(new KeyPair())
                .setProxiedTunnel(false)
                .parseProxyServer("proxy.example.com:443")
                .setProxyTlsHostname("sni.example.com")
                .setProxyPinnedPubkey("sha256//abc")
                .build();
        final String text = iface.toWgQuickString();
        System.out.println("SERIALIZED (disabled):\n" + text);
        final Interface parsed = Interface.parse(Arrays.asList(text.split("\n")));
        assertFalse("proxiedTunnel should stay disabled", parsed.isProxiedTunnel());
        assertEquals("proxy.example.com:443", parsed.getProxyServer().get().toString());
        assertEquals("sni.example.com", parsed.getProxyTlsHostname().get());
        assertEquals("sha256//abc", parsed.getProxyPinnedPubkey().get());
    }
}
