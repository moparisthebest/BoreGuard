/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import com.wireguard.android.backend.BackendException.Reason;
import com.wireguard.android.backend.Tunnel.State;
import com.wireguard.android.util.SharedLibraryLoader;
import com.wireguard.config.Config;
import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetNetwork;
import com.wireguard.config.Peer;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.wireguard.util.NonNullForAll;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import androidx.annotation.Nullable;
import androidx.collection.ArraySet;

/**
 * Implementation of {@link Backend} that uses the BoringTun userspace implementation to provide
 * WireGuard tunnels. It loads the BoringTun-based native library
 * {@code libwg-boringtun.so}.
 */
@NonNullForAll
public final class RustBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "WireGuard/RustBackend";
    private static final String PROXY_SERVER_PINS_PREFS = "proxy_server_pins";
    @Nullable private static AlwaysOnCallback alwaysOnCallback;
    private static CompletableFuture<VpnService> vpnService = new CompletableFuture<>();
    private final Context context;
    @Nullable private Config currentConfig;
    @Nullable private Tunnel currentTunnel;
    private int currentTunnelHandle = -1;
    private final Map<Key, TlsProxy> proxyClients = new HashMap<>();
    // The last SHA-256 SPKI pin observed for each proxied peer, keyed by the peer's public key.
    // Persisted to SharedPreferences and reloaded on construction, so the tunnel details screen can
    // still show (and copy) the pin after the tunnel is brought down or the app is restarted,
    // letting the user pin it in the config.
    private final Map<Key, String> lastServerPins;

    /**
     * Public constructor for RustBackend.
     *
     * @param context An Android {@link Context}
     */
    public RustBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-boringtun");
        this.context = context;
        this.lastServerPins = loadServerPins(context);
    }

    /**
     * Set a {@link AlwaysOnCallback} to be invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     *
     * @param cb Callback to be invoked
     */
    public static void setAlwaysOnCallback(final AlwaysOnCallback cb) {
        alwaysOnCallback = cb;
    }

    @Nullable private static native String wgGetConfig(int handle);

    private static native void wgTurnOff(int handle);

    private static native int wgTurnOn(String ifName, int tunFd, String settings);

    private static native String wgVersion();

    private static native int wgTlsProxyCreate(String serverHost, int serverPort,
            @Nullable String tlsHostname, @Nullable String pinnedPubkeys,
            @Nullable String directHost, int directPort);

    private static native boolean wgTlsProxyStart(int handle);

    @Nullable private static native String wgTlsProxyGetEndpoint(int handle);

    private static native int wgTlsProxyGetActivePath(int handle);

    @Nullable private static native String wgTlsProxyGetServerPin(int handle);

    private static native void wgTlsProxySetFailureCallback(int handle, Runnable callback);

    private static native void wgTlsProxyClose(int handle);

    /**
     * A native "try UDP first" relay client for one proxied peer, created in a stopped state and
     * started with {@link #wgTlsProxyStart(int)}. The app's own package is excluded from the
     * tunnel, so none of the relay's sockets need {@link VpnService#protect(int)}: its traffic is
     * never routed back into the TUN interface.
     */
    private static final class TlsProxy {
        // The path values returned by wgTlsProxyGetActivePath(): which path
        // most recently answered a handshake race.
        private static final int PATH_UDP = 1;
        private static final int PATH_TLS = 2;

        private final int handle;

        TlsProxy(final int handle) {
            this.handle = handle;
        }

        void setFailureCallback(final Runnable callback) {
            wgTlsProxySetFailureCallback(handle, callback);
        }

        int activePath() {
            return wgTlsProxyGetActivePath(handle);
        }

        @Nullable
        String serverPin() {
            return wgTlsProxyGetServerPin(handle);
        }

        void close() {
            wgTlsProxyClose(handle);
        }
    }

    /**
     * Method to get the names of running tunnels.
     *
     * @return A set of string values denoting names of running tunnels.
     */
    @Override
    public Set<String> getRunningTunnelNames() {
        if (currentTunnel != null) {
            final Set<String> runningTunnels = new ArraySet<>();
            runningTunnels.add(currentTunnel.getName());
            return runningTunnels;
        }
        return Collections.emptySet();
    }

    /**
     * Get the associated {@link State} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to examine the state of.
     * @return {@link State} associated with the given tunnel.
     */
    @Override
    public State getState(final Tunnel tunnel) {
        return currentTunnel == tunnel ? State.UP : State.DOWN;
    }

    /**
     * Get the associated {@link Statistics} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to retrieve statistics for.
     * @return {@link Statistics} associated with the given tunnel.
     */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final Statistics stats = new Statistics();
        if (tunnel != currentTunnel || currentTunnelHandle == -1)
            return applyLastServerPins(stats);
        final String config = wgGetConfig(currentTunnelHandle);
        if (config == null)
            return applyLastServerPins(stats);
        Key key = null;
        long rx = 0;
        long tx = 0;
        long latestHandshakeMSec = 0;
        for (final String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                if (key != null)
                    stats.add(key, rx, tx, latestHandshakeMSec);
                rx = 0;
                tx = 0;
                latestHandshakeMSec = 0;
                try {
                    key = Key.fromHex(line.substring(11));
                } catch (final KeyFormatException ignored) {
                    key = null;
                }
            } else if (line.startsWith("rx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    rx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    rx = 0;
                }
            } else if (line.startsWith("tx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    tx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    tx = 0;
                }
            } else if (line.startsWith("last_handshake_time_sec=")) {
                // The uapi "get" output carries the time elapsed since the peer's
                // last handshake, not an epoch timestamp; the value is the display
                // age as-is.
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(24)) * 1000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            } else if (line.startsWith("last_handshake_time_nsec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(25)) / 1000000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            }
        }
        if (key != null)
            stats.add(key, rx, tx, latestHandshakeMSec);
        // Record the live transport state of proxied peers: whether their traffic currently
        // flows over direct UDP or the TLS proxy. Peers with no response yet on either path
        // keep no transport flag at all.
        for (final Map.Entry<Key, TlsProxy> entry : proxyClients.entrySet()) {
            final int path = entry.getValue().activePath();
            if (path == TlsProxy.PATH_UDP)
                stats.setDirectUdp(entry.getKey(), true);
            else if (path == TlsProxy.PATH_TLS)
                stats.setDirectUdp(entry.getKey(), false);
            final String pin = entry.getValue().serverPin();
            if (pin != null && !pin.equals(lastServerPins.put(entry.getKey(), pin)))
                persistServerPin(entry.getKey(), pin);
        }
        return applyLastServerPins(stats);
    }

    /**
     * Copies every remembered pin into the given statistics, including peers whose TLS clients have
     * already been closed, so the details screen can still display (and copy) the last connected
     * pin after the tunnel is brought down or the app is restarted.
     *
     * @param stats the statistics to populate
     * @return the same {@code stats} instance, for convenient {@code return} statements
     */
    private Statistics applyLastServerPins(final Statistics stats) {
        for (final Map.Entry<Key, String> entry : lastServerPins.entrySet())
            stats.setServerPin(entry.getKey(), entry.getValue());
        return stats;
    }

    /**
     * Loads the previously persisted server pins, keyed by each peer's public key in hex form.
     * Entries that are malformed or use a non-string value are ignored.
     *
     * @param context the application context used for storage
     * @return the remembered pins, or an empty map if none have been stored
     */
    private static Map<Key, String> loadServerPins(final Context context) {
        final Map<Key, String> pins = new HashMap<>();
        final SharedPreferences prefs =
                context.getSharedPreferences(PROXY_SERVER_PINS_PREFS, Context.MODE_PRIVATE);
        for (final Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            if (!(entry.getValue() instanceof String))
                continue;
            try {
                pins.put(Key.fromHex(entry.getKey()), (String) entry.getValue());
            } catch (final KeyFormatException ignored) {
                // Ignore anything that is not a well-formed public key.
            }
        }
        return pins;
    }

    /**
     * Stores an observed server pin so it survives the tunnel being torn down and the app being
     * restarted.
     *
     * @param key the peer's public key
     * @param pin the {@code sha256//...} pin observed on the TLS handshake
     */
    private void persistServerPin(final Key key, final String pin) {
        context.getSharedPreferences(PROXY_SERVER_PINS_PREFS, Context.MODE_PRIVATE)
                .edit().putString(key.toHex(), pin).apply();
    }

    /**
     * Get the version of the underlying BoringTun library.
     *
     * @return {@link String} value of the version of the BoringTun library.
     */
    @Override
    public String getVersion() {
        return wgVersion();
    }

    /**
     * Determines if the service is running in always-on VPN mode.
     * @return {@link boolean} whether the service is running in always-on VPN mode.
     */
    @Override
    public boolean isAlwaysOn() throws ExecutionException, InterruptedException, TimeoutException {
        return vpnService.get(0, TimeUnit.NANOSECONDS).isAlwaysOn();
    }

    /**
     * Determines if the service is running in always-on VPN lockdown mode.
     * @return {@link boolean} whether the service is running in always-on VPN lockdown mode.
     */
    @Override
    public boolean isLockdownEnabled() throws ExecutionException, InterruptedException, TimeoutException {
        return vpnService.get(0, TimeUnit.NANOSECONDS).isLockdownEnabled();
    }

    /**
     * Change the state of a given {@link Tunnel}, optionally applying a given {@link Config}.
     *
     * @param tunnel The tunnel to control the state of.
     * @param state  The new state for this tunnel. Must be {@code UP}, {@code DOWN}, or
     *               {@code TOGGLE}.
     * @param config The configuration for this tunnel, may be null if state is {@code DOWN}.
     * @return {@link State} of the tunnel after state changes are applied.
     * @throws Exception Exception raised while changing tunnel state.
     */
    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        final State originalState = getState(tunnel);

        if (state == State.TOGGLE)
            state = originalState == State.UP ? State.DOWN : State.UP;
        if (state == originalState && tunnel == currentTunnel && config == currentConfig)
            return originalState;
        if (state == State.UP) {
            final Config originalConfig = currentConfig;
            final Tunnel originalTunnel = currentTunnel;
            if (currentTunnel != null)
                setStateInternal(currentTunnel, null, State.DOWN);
            try {
                setStateInternal(tunnel, config, state);
            } catch (final Exception e) {
                if (originalTunnel != null)
                    setStateInternal(originalTunnel, originalConfig, State.UP);
                throw e;
            }
        } else if (state == State.DOWN && tunnel == currentTunnel) {
            setStateInternal(tunnel, null, State.DOWN);
        }
        return getState(tunnel);
    }

    private void setStateInternal(final Tunnel tunnel, @Nullable final Config config, final State state)
            throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + ' ' + state);

        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);

            if (VpnService.prepare(context) != null)
                throw new BackendException(Reason.VPN_NOT_AUTHORIZED);

            final VpnService service;
            if (!vpnService.isDone()) {
                Log.d(TAG, "Requesting to start VpnService");
                context.startService(new Intent(context, VpnService.class));
            }

            try {
                service = vpnService.get(2, TimeUnit.SECONDS);
            } catch (final TimeoutException e) {
                final Exception be = new BackendException(Reason.UNABLE_TO_START_VPN);
                be.initCause(e);
                throw be;
            }
            service.setOwner(this);

            if (currentTunnelHandle != -1) {
                Log.w(TAG, "Tunnel already up");
                return;
            }
            closeProxyClients();


            for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
                // Pre-resolve the host of everything the tunnel will contact, so it is cached when
                // building the userspace string and connecting: the proxy server for proxied peers,
                // plus their peer endpoints too when "Try UDP first" is enabled, and the peer
                // endpoint for the rest. Identical hostnames are looked up only once.
                final List<InetEndpoint> endpoints = new ArrayList<>();
                for (final Peer peer : config.getPeers()) {
                    if (peer.isProxiedTunnel()) {
                        final InetEndpoint proxy = peer.getProxyServer().orElse(null);
                        if (proxy != null)
                            endpoints.add(proxy);
                        if (peer.isTryUdpFirst()) {
                            final InetEndpoint endpoint = peer.getEndpoint().orElse(null);
                            if (endpoint != null)
                                endpoints.add(endpoint);
                        }
                    } else {
                        final InetEndpoint endpoint = peer.getEndpoint().orElse(null);
                        if (endpoint != null)
                            endpoints.add(endpoint);
                    }
                }
                final Set<String> unresolved = InetEndpoint.resolveDistinctHosts(endpoints);
                if (unresolved.isEmpty())
                    break;
                if (i < DNS_RESOLUTION_RETRIES - 1) {
                    Log.w(TAG, "DNS hosts failed to resolve; trying again: "
                            + String.join(", ", unresolved));
                    Thread.sleep(1000);
                } else {
                    throw new BackendException(Reason.DNS_RESOLUTION_FAILURE,
                            String.join(", ", unresolved));
                }
            }

            try {
                // Create the vpn tunnel with android API
                final VpnService.Builder builder = service.getBuilder();
                builder.setSession(tunnel.getName());

                // Exclude the VPN app itself from the VPN tunnel. This prevents its own traffic
                // (including the TLS relay) from being routed back into the tunnel. Android does
                // not allow mixing allowed and disallowed application lists.
                if (config.getInterface().getIncludedApplications().isEmpty()) {
                    try {
                        builder.addDisallowedApplication(service.getPackageName());
                    } catch (final Exception ignored) {
                        // If the package isn't resolvable for any reason, ignore.
                    }
                }

                for (final String excludedApplication : config.getInterface().getExcludedApplications())
                    builder.addDisallowedApplication(excludedApplication);

                for (final String includedApplication : config.getInterface().getIncludedApplications())
                    builder.addAllowedApplication(includedApplication);

                for (final InetNetwork addr : config.getInterface().getAddresses())
                    builder.addAddress(addr.getAddress(), addr.getMask());

                for (final InetAddress addr : config.getInterface().getDnsServers())
                    builder.addDnsServer(addr.getHostAddress());

                for (final String dnsSearchDomain : config.getInterface().getDnsSearchDomains())
                    builder.addSearchDomain(dnsSearchDomain);

                boolean sawDefaultRoute = false;
                for (final Peer peer : config.getPeers()) {
                    for (final InetNetwork addr : peer.getAllowedIps()) {
                        if (addr.getMask() == 0)
                            sawDefaultRoute = true;
                        builder.addRoute(addr.getAddress(), addr.getMask());
                    }
                }

                // "Kill-switch" semantics
                if (!(sawDefaultRoute && config.getPeers().size() == 1)) {
                    builder.allowFamily(OsConstants.AF_INET);
                    builder.allowFamily(OsConstants.AF_INET6);
                }

                builder.setMtu(config.getInterface().getMtu().orElse(1280));

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    builder.setMetered(false);
                service.setUnderlyingNetworks(null);

                builder.setBlocking(true);
                try (final ParcelFileDescriptor tun = builder.establish()) {
                    if (tun == null)
                        throw new BackendException(Reason.TUN_CREATION_ERROR);

                    // When peers are proxied over TLS, each of their endpoints is pointed at a
                    // local UDP relay that races the peer's proxy server against, optionally, a
                    // direct UDP path to the peer. The relays' sockets do not need
                    // VpnService.protect(): the app's own package is excluded from the tunnel,
                    // so its traffic (including the relays') is never routed back into the TUN
                    // interface.
                    final Map<Key, InetEndpoint> relayEndpoints = new HashMap<>();
                    for (final Peer peer : config.getPeers()) {
                        if (!peer.isProxiedTunnel())
                            continue;
                        final InetEndpoint proxy = peer.getProxyServer().get().getResolved().get();
                        // When "Try UDP first" is enabled, handshakes are also sent directly to
                        // the peer's (pre-resolved) endpoint, with the first path to answer a
                        // handshake winning; without a resolvable endpoint the race is skipped.
                        final InetEndpoint directEndpoint = peer.isTryUdpFirst()
                                ? peer.getEndpoint().flatMap(InetEndpoint::getResolved).orElse(null)
                                : null;
                        if (peer.isTryUdpFirst() && directEndpoint == null)
                            Log.w(TAG, "Peer " + peer.getPublicKey().toBase64()
                                    + " has no resolvable endpoint; not trying UDP first");
                        final int handle = wgTlsProxyCreate(proxy.getHost(), proxy.getPort(),
                                peer.getProxyTlsHostname().orElse(null),
                                peer.getProxyPinnedPubkey().orElse(null),
                                directEndpoint != null ? directEndpoint.getHost() : null,
                                directEndpoint != null ? directEndpoint.getPort() : 0);
                        if (handle < 0)
                            throw new BackendException(Reason.TLS_PROXY_ERROR,
                                    "could not create the TLS proxy relay");
                        // Registered before start, so any failure below lands in the outer
                        // catch, which closes every relay through closeProxyClients().
                        final TlsProxy client = new TlsProxy(handle);
                        proxyClients.put(peer.getPublicKey(), client);
                        if (!wgTlsProxyStart(handle))
                            throw new BackendException(Reason.TLS_PROXY_ERROR,
                                    "could not start the TLS proxy relay threads");
                        client.setFailureCallback(() -> new Handler(Looper.getMainLooper()).post(() -> {
                            if (tunnel == currentTunnel && currentTunnelHandle != -1) {
                                Log.w(TAG, "TLS proxy connection failed; bringing tunnel down");
                                try {
                                    setStateInternal(tunnel, null, State.DOWN);
                                } catch (final Exception e) {
                                    Log.e(TAG, "Error bringing down tunnel after TLS proxy failure", e);
                                    tunnel.onStateChange(State.DOWN);
                                }
                            }
                        }));
                        final String relayEndpointString = wgTlsProxyGetEndpoint(handle);
                        if (relayEndpointString == null)
                            throw new BackendException(Reason.TLS_PROXY_ERROR,
                                    "the TLS proxy relay endpoint is unavailable");
                        final InetEndpoint relayEndpoint;
                        try {
                            relayEndpoint = InetEndpoint.parse(relayEndpointString);
                        } catch (final com.wireguard.config.ParseException e) {
                            throw new BackendException(Reason.TLS_PROXY_ERROR,
                                    e.getMessage() != null ? e.getMessage() : e.toString());
                        }
                        Log.i(TAG, "TLS proxy active for peer " + peer.getPublicKey().toBase64()
                                + "; overriding its endpoint with " + relayEndpoint);
                        relayEndpoints.put(peer.getPublicKey(), relayEndpoint);
                    }
                    final String goConfig = config.toWgUserspaceString(relayEndpoints);

                    Log.d(TAG, "BoringTun backend " + wgVersion());
                    currentTunnelHandle = wgTurnOn(tunnel.getName(), tun.detachFd(), goConfig);
                }
                if (currentTunnelHandle < 0)
                    throw new BackendException(Reason.ACTIVATION_ERROR_CODE, currentTunnelHandle);

                currentTunnel = tunnel;
                currentConfig = config;
            } catch (final Exception e) {
                closeProxyClients();
                throw e;
            }
        } else {
            if (currentTunnelHandle == -1) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            int handleToClose = currentTunnelHandle;
            currentTunnel = null;
            currentTunnelHandle = -1;
            currentConfig = null;
            wgTurnOff(handleToClose);
            closeProxyClients();
            try {
                vpnService.get(0, TimeUnit.NANOSECONDS).stopSelf();
            } catch (final TimeoutException ignored) { }
        }

        tunnel.onStateChange(state);
    }

    private void closeProxyClients() {
        for (final TlsProxy client : proxyClients.values())
            client.close();
        proxyClients.clear();
    }

    /**
     * Callback for {@link RustBackend} that is invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     */
    public interface AlwaysOnCallback {
        void alwaysOnTriggered();
    }

    /**
     * {@link android.net.VpnService} implementation for {@link RustBackend}
     */
    public static class VpnService extends android.net.VpnService {
        @Nullable private RustBackend owner;

        public Builder getBuilder() {
            return new Builder();
        }

        @Override
        public void onCreate() {
            vpnService.complete(this);
            super.onCreate();
        }

        @Override
        public void onDestroy() {
            if (owner != null) {
                final Tunnel tunnel = owner.currentTunnel;
                if (tunnel != null) {
                    if (owner.currentTunnelHandle != -1)
                        wgTurnOff(owner.currentTunnelHandle);
                    owner.currentTunnel = null;
                    owner.currentTunnelHandle = -1;
                    owner.currentConfig = null;
                    owner.closeProxyClients();
                    tunnel.onStateChange(State.DOWN);
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                vpnService = vpnService.newIncompleteFuture();
            else
                vpnService = new CompletableFuture<>();
            super.onDestroy();
        }

        @Override
        public int onStartCommand(@Nullable final Intent intent, final int flags, final int startId) {
            vpnService.complete(this);
            if (intent == null || intent.getComponent() == null || !intent.getComponent().getPackageName().equals(getPackageName())) {
                Log.d(TAG, "Service started by Always-on VPN feature");
                if (alwaysOnCallback != null)
                    alwaysOnCallback.alwaysOnTriggered();
            }
            return super.onStartCommand(intent, flags, startId);
        }

        public void setOwner(final RustBackend owner) {
            this.owner = owner;
        }
    }
}
