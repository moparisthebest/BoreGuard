# BoreGuard

**[Repository](https://github.com/moparisthebest/boreguard)**

BoreGuard is a rebranded fork of the [WireGuard](https://www.wireguard.com/) Android app. It is an Android GUI for WireGuard, [opportunistically using the kernel implementation](https://git.zx2c4.com/android_kernel_wireguard/about/), and falling back to a non-root [userspace implementation](https://github.com/cloudflare/boringtun) based on BoringTun.

## Differences from upstream

- Application package `com.moparisthebest.boreguard` (debug builds use `com.moparisthebest.boreguard.debug`). The Gradle `namespace` stays `com.wireguard.android`, because the source tree is tied to it.
- App label and a tunnel-boring-machine mascot: adaptive icon foreground vector, legacy and round launcher PNGs at all densities, TV banner and quick-settings tile.
- Rust dependencies bumped to absolute latest versions; `boringtun` is fetched from [a fork of boringtun 0.7.1](https://github.com/moparisthebest/boringtun) and the `wireguard-proxy` client from [its fork](https://github.com/moparisthebest/wireguard-proxy).

## Building

```
$ git clone --recurse-submodules https://github.com/moparisthebest/boreguard
$ cd boreguard
$ ./gradlew assembleRelease
```

A fresh clone builds out of the box: if a gitignored `keystore.properties` is present, release builds are signed with that keystore; otherwise an unsigned APK is produced so CI and fresh clones still build.

macOS users may need [flock(1)](https://github.com/discoteq/flock).

## Testing

`emulator-proxy-test.sh` runs an end-to-end test against a userdebug AVD: a proxy-fronted tunnel with the correct SPKI pin must come up, a wrong pin must be dropped, and the UDP-first race must connect whichever path answers first. The script boots the emulator if it is down, and cleans up the proxy daemon, host WireGuard interface and pushed config on exit (the emulator is left running unless `--stop-emulator` is given). See the script header for the environment variables (`AVD`, `APK`, `WG_PROXY_BIN`, `PKG`, `PROXY_PORT`, `WG_PORT`).

## Translating

Translations live in `ui/src/main/res/values-*/strings.xml`.
