# F-Droid submission and reproducible builds

## Compliance

- **License:** Apache-2.0 (`COPYING`); the BoreGuard mascot icon artwork in `ui/src/main/res` and
  `fastlane/metadata/android/en-US/images/icon.png` is original artwork for this project and is
  likewise released under Apache-2.0.
- **Unique ID:** `com.moparisthebest.boreguard`, with its own app name, TBM mascot icon and
  translated strings. (The Gradle `namespace` remains `com.wireguard.android` because the source
  tree's generated `R` class and component names are tied to it.)
- **No non-free dependencies or anti-features:** no Google Play Services, Firebase, advertising,
  analytics, tracking, or in-app updater/donation prompts. All Gradle artifacts come from Maven
  Central / Google Maven and all Rust crates are built from source from crates.io or GitHub forks.
- **Upstream metadata:** `fastlane/metadata/android/{en-US,de,es}/` provides title, short/full
  descriptions, a changelog for versionCode 519, the 512px icon, and phone screenshots. `.fdroid.yml`
  carries the app's F-Droid metadata; this file documents the build recipe.

## Reproducible build recipe

F-Droid's build server defaults (Debian Trixie): **JDK 25**, Gradle **9.3.1** (wrapper),
Android Gradle Plugin **9.1.0**, **NDK 28.2.13676358** (auto-installed by AGP), `compileSdk 36`.
The Rust toolchain is pinned to **1.99.0** in `tunnel/tools/libwg-boringtun/Makefile` and
`rust-toolchain.toml`, so F-Droid's hermetic rustup install and developer machines compile with the
same rustc. Native builds use a canonical source directory (`/tmp/wg-boringtun-$ANDROID_ARCH_NAME`),
`--remap-path-prefix` for `CARGO_HOME`, `--build-id=none`, and `codegen-units = 1`. R8's
non-deterministic `ServiceLoader` optimization is disabled via keeps in
`ui/proguard-android-optimize.txt`, and `META-INF/version-control-info.textproto` records the
clean tagged commit.

Build from a clean checkout of the release tag (no `keystore.properties`, unsigned output):

```sh
git clone --recurse-submodules https://github.com/moparisthebest/boreguard.git
cd boreguard
git checkout v1.0.20260315
echo "sdk.dir=/path/to/android-sdk" > local.properties
CARGO_NET_GIT_FETCH_WITH_CLI=true ./gradlew --no-daemon clean :ui:assembleRelease
```

The resulting `ui/build/outputs/apk/release/ui-release-unsigned.apk` is byte-identical to the
signed GitHub release APK after removing its APK Signing Block. To verify with F-Droid's tool:

```sh
apksigcopier compare \
  BoreGuard-v1.0.20260315-beta.apk \
  --unsigned ui/build/outputs/apk/release/ui-release-unsigned.apk
```

The release APK is signed with `apksigner` from Android build-tools 37 (or any >= 35) with:

```sh
apksigner sign --alignment-preserved \
  --v1-signing-enabled=false \
  --v2-signing-enabled=true \
  --v3-signing-enabled=true \
  --ks keystore/release.jks --ks-key-alias <alias> \
  --out BoreGuard-v1.0.20260315-beta.apk \
  ui/build/outputs/apk/release/ui-release-unsigned.apk
```

`--alignment-preserved` keeps the source APK's native-library alignment (adding only zero
padding before the APK Signing Block), and v1 (JAR) signing is disabled because it appends
`META-INF` entries that would break the "signed APK minus signature block equals unsigned
APK" property that `apksigcopier` (and F-Droid's build verification) require (see F-Droid's
[Reproducible Builds](https://f-droid.org/docs/Reproducible_Builds/) docs). v2/v3-only signing
covers all devices since `minSdk = 24`. Verified: stripping the alignment padding and APK
Signing Block from the published APK yields the exact unsigned bytes. Signing certificate
SHA-256: `2c9b2ff220457a30f48ffecf8f926e265d78ebe565cba5ad11f5c4719fa7fc44`.

## fdroiddata build metadata

Suggested `metadata/com.moparisthebest.boreguard.yml` merge request (F-Droid requires a full
commit hash for `commit`, not a tag name):

```yaml
Categories:
  - Internet
  - Security
  - Network
License: Apache-2.0
AuthorName: moparisthebest
AuthorWebSite: https://moparisthebest.com
WebSite: https://github.com/moparisthebest/boreguard
SourceCode: https://github.com/moparisthebest/boreguard
IssueTracker: https://github.com/moparisthebest/boreguard/issues
AutoName: BoreGuard

RepoType: git
Repo: https://github.com/moparisthebest/boreguard.git

Builds:
  - versionName: 1.0.20260315
    versionCode: 519
    commit: f8d9e0b2b5d57217674af6b4f71217d01f2c6279
    submodules: true
    ndk: 28.2.13676358
    gradle:
      - yes

Binaries: https://github.com/moparisthebest/BoreGuard/releases/download/v1.0.20260315-beta/BoreGuard-v1.0.20260315-beta.apk
AllowedAPKSigningKeys: 2c9b2ff220457a30f48ffecf8f926e265d78ebe565cba5ad11f5c4719fa7fc44

AutoUpdateMode: Version
UpdateCheckMode: Tags .*[0-9]$
CurrentVersion: 1.0.20260315
CurrentVersionCode: 519
```
