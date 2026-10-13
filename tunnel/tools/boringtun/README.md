# BoringTun (vendored)

This is a vendored, lightly forked copy of [BoringTun](https://github.com/cloudflare/boringtun)
version **0.7.1** as published on [crates.io](https://crates.io/crates/boringtun)
(BSD-3-Clause license), used by the userspace backend of WireGuard for Android.

Changes relative to the published crate:

- `src/device/api.rs` and `src/device/drop_privileges.rs` removed: the Unix "uapi"
  control socket and privilege dropping are not used on Android; the app talks to
  the device over JNI (see `../libwg-boringtun`).
- `src/device/mod.rs`:
  - `DeviceHandle::new()` takes a `BtConfig` (see `src/device/bt_config.rs`) which
    is applied before the event loop threads start; the listen port can be set.
  - `DeviceHandle` exposes `udp_socket_fds()` (the two unconnected UDP listener
    sockets, needed so the app can exempt them from its own VPN via
    `VpnService.protect()`) and `get_config_string()` (a serialization of the
    current configuration and per-peer statistics).
  - `DeviceHandle` joins its event loop threads on drop.
- `src/device/tun_linux.rs` is unchanged: passing the TUN file descriptor number
  as the device name makes the device use that existing TUN fd, which is how
  Android's `VpnService` provides tunnels.
- `src/ffi`, `src/jni`, `src/serialization`, the binary and benchmarks removed:
  they are not used by this build.

When updating to a newer BoringTun release, re-apply the device module changes
above to the new source.
