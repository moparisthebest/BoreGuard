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
$ CARGO_NET_GIT_FETCH_WITH_CLI=true ./gradlew --no-daemon clean :ui:assembleRelease
```

All submodules and Rust dependencies are fetched from GitHub, so a fresh clone builds with only GitHub access. If a gitignored `keystore.properties` is present, release builds are signed with that keystore; otherwise an unsigned APK is produced so CI and fresh clones still build.

The build is reproducible: JDK 25, NDK 28.2.13676358, Rust 1.99.0 (pinned in `tunnel/tools/libwg-boringtun/Makefile` and `rust-toolchain.toml`), canonical native source paths, `--remap-path-prefix`, `--build-id=none`, `codegen-units = 1`, and deterministic R8 rules. See [F-DROID.md](F-DROID.md) for the exact F-Droid build recipe, signature-copy verification and submission metadata (`fastlane/` and `.fdroid.yml`).

macOS users may need [flock(1)](https://github.com/discoteq/flock).

## License

BoreGuard is licensed under Apache-2.0 (`COPYING`), including the tunnel-boring-machine mascot artwork. Portions are derived from WireGuard for Android (Apache-2.0) and include `wireguard-tools` (GPL-2.0) as a separately built executable.

## Testing

`emulator-proxy-test.sh` runs an end-to-end test against a userdebug AVD: a proxy-fronted tunnel with the correct SPKI pin must come up, a wrong pin must be dropped, and the UDP-first race must connect whichever path answers first. The script boots the emulator if it is down, and cleans up the proxy daemon, host WireGuard interface and pushed config on exit (the emulator is left running unless `--stop-emulator` is given). See the script header for the environment variables (`AVD`, `APK`, `WG_PROXY_BIN`, `PKG`, `PROXY_PORT`, `WG_PORT`).

## Translating

Translations live in `ui/src/main/res/values-*/strings.xml`.
