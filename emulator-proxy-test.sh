#!/usr/bin/env bash
#
# End-to-end test of the app's "try UDP first" TLS proxy (race) client in an
# Android emulator, against a real kernel WireGuard peer on the host.
#
# Topology (QEMU SLIRP: the guest reaches the host's loopback via 10.0.2.2):
#
#   emulator app (BoringTun)
#       |  peer endpoint is overridden to the app's local UDP relay
#       v
#   race relay (wireguard-proxy::race, in the app process)
#       |  TCP/TLS (pinned)                     |  plain UDP, only with
#       v                                       |  TryUdpFirst = true
#   wireguard-proxy daemon (TLS)                v
#       |                                       |
#       +----------> host kernel peer <---------+
#
# Three scenarios are exercised, each with a freshly restarted app:
#   1. proxy only, correct SPKI pin  -> session up, traffic flows via proxy
#   2. proxy only, wrong SPKI pin    -> TLS rejected, no session, ping fails
#   3. race (TryUdpFirst = true)     -> session up, whichever path answers first
#
# Requirements:
#   - a userdebug AVD (so `adb root` works), QEMU SLIRP networking (default)
#   - passwordless sudo on the host (creates the WireGuard interface)
#   - the wireguard kernel module on the host
#   - an async build of wireguard-proxy with the race client (see -V output)
#   - a built debug APK (see -h), and VPN consent already granted to the app
#     (tap "Allow" once manually if a system dialog appears)
#
# The script boots the emulator if it is down, installs the APK, and cleans
# up everything it started (proxy daemon, host interface, pushed config) on
# exit. The emulator itself is left running unless --stop-emulator is given.

set -u -o pipefail

REPO_ROOT=$(cd "$(dirname "$0")" && pwd)

AVD="${AVD:-wireguard_test}"
APK="${APK:-$REPO_ROOT/ui/build/outputs/apk/debug/ui-debug.apk}"
WG_PROXY_BIN="${WG_PROXY_BIN:-$REPO_ROOT/../wireguard-proxy/target/release/wireguard-proxy}"
PKG="${PKG:-}"                       # app package; auto-detected when empty
PROXY_PORT="${PROXY_PORT:-5556}"     # host loopback port of the TLS proxyd
WG_PORT="${WG_PORT:-51821}"          # host kernel peer listen port
IFACE="wgrace"                       # host WireGuard interface used by the test
CONF_NAME="emulator-test.conf"       # config file name inside the app
SLIRP_HOST_IP="10.0.2.2"             # QEMU SLIRP: host loopback as seen by guest
PEER_NET="10.8.0.0/24"
HOST_ADDR="10.8.0.1/24"
CLIENT_ADDR="10.8.0.2/24"
BOOT_TIMEOUT=240                     # seconds to wait for the emulator to boot
TUNNEL_WAIT=60                       # seconds to wait for the tunnel to come up
STOP_EMULATOR=0

usage() {
    sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
    echo "  --stop-emulator   also stop the emulator on exit"
    echo "Environment: AVD APK WG_PROXY_BIN PKG PROXY_PORT WG_PORT"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --stop-emulator) STOP_EMULATOR=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

TMPDIR=$(mktemp -d /tmp/wg-emu-test.XXXXXX)
PROXYD_PID=""

log()  { printf '%s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [ -n "$PROXYD_PID" ]; then
        kill "$PROXYD_PID" 2>/dev/null || true
    fi
    sudo -n ip link del "$IFACE" 2>/dev/null || true
    if [ -n "$PKG" ]; then
        adb shell am force-stop "$PKG" 2>/dev/null || true
        adb shell rm -f "/data/data/$PKG/files/$CONF_NAME" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR"
    if [ "$STOP_EMULATOR" = 1 ]; then
        adb emu kill 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ----------------------------------------------------------------- preflights
for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
         "$HOME/android" "$HOME/Android/Sdk"; do
    [ -n "$d" ] || continue
    [ -x "$d/platform-tools/adb" ] && PATH="$d/platform-tools:$PATH"
    [ -x "$d/emulator/emulator" ] && PATH="$d/emulator:$PATH"
    export PATH
done
command -v adb >/dev/null || die "adb not found on PATH (set ANDROID_HOME or fix PATH)"
command -v sudo >/dev/null || die "sudo not found on PATH"
sudo -n true 2>/dev/null || die "passwordless sudo is required (creates $IFACE)"
command -v openssl >/dev/null || die "openssl not found on PATH"
command -v python3 >/dev/null || die "python3 not found on PATH (UI fallback)"
[ -x "$WG_PROXY_BIN" ] || die "wireguard-proxy binary not found at $WG_PROXY_BIN"
[ -f "$APK" ] || die "APK not found at $APK (build it with ./gradlew :ui:assembleDebug)"
"$WG_PROXY_BIN" -V 2>/dev/null | grep -q "try-UDP-first race: supported" \
    || die "$WG_PROXY_BIN was not built with the race client (async features)"

# Emulator boot (SLIRP default networking).
if ! adb devices 2>/dev/null | grep -qE '^emulator-[0-9]+[[:space:]]+device$'; then
    log "booting emulator $AVD"
    ( emulator -avd "$AVD" -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect \
        >"$TMPDIR/emulator.log" 2>&1 ) &
    timeout "$BOOT_TIMEOUT" adb wait-for-device \
        || die "emulator did not appear within ${BOOT_TIMEOUT}s (see $TMPDIR/emulator.log)"
    log "waiting for boot to complete"
    for _ in $(seq 1 "$BOOT_TIMEOUT"); do
        b=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
        [ "$b" = "1" ] && break
        sleep 2
    done
    [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = "1" ] \
        || die "emulator did not finish booting within ${BOOT_TIMEOUT}s"
fi

# adb root is needed to push the config into the app's private files dir.
adb root >/dev/null 2>&1 || true
sleep 2
[ "$(adb shell id -u | tr -d '\r')" = "0" ] \
    || die "adb root failed: the AVD must be a userdebug build"

# Locate the app package and its launcher activity.
if [ -z "$PKG" ]; then
    PKG=$(adb shell pm list packages | sed 's/^package://' \
        | grep -iE 'wireguard|boreguard' | sort | head -1)
fi
[ -n "$PKG" ] || die "no installed package matching 'wireguard' or 'boreguard' (set PKG=...)"
ACTIVITY=$(adb shell cmd package resolve-activity --brief "$PKG" | tail -1)
case "$ACTIVITY" in
    */*) : ;;
    *) die "could not resolve a launcher activity for $PKG" ;;
esac
log "app: $PKG ($ACTIVITY)"

# ---------------------------------------------------------------- host peer
log "generating keys"
wg genkey > "$TMPDIR/host.key"
wg pubkey < "$TMPDIR/host.key" > "$TMPDIR/host.pub"
wg genkey > "$TMPDIR/client.key"
wg pubkey < "$TMPDIR/client.key" > "$TMPDIR/client.pub"
HOST_PRIV=$(cat "$TMPDIR/host.key")
CLIENT_PRIV=$(cat "$TMPDIR/client.key")
CLIENT_PUB=$(cat "$TMPDIR/client.pub")

sudo -n ip link del "$IFACE" 2>/dev/null || true
sudo -n ip link add "$IFACE" type wireguard 2>"$TMPDIR/linkadd.err" \
    || { sudo -n modprobe wireguard 2>/dev/null \
          && sudo -n ip link add "$IFACE" type wireguard; } \
    || die "could not create $IFACE: $(head -1 "$TMPDIR/linkadd.err")"

# This host's wireguard-tools takes a file path for private-key; stock
# wireguard-tools takes the key value. Try the value form first, then the file.
if ! sudo -n wg set "$IFACE" private-key "$HOST_PRIV" listen-port "$WG_PORT" \
        2>"$TMPDIR/wg.err"; then
    sudo -n wg set "$IFACE" private-key "$TMPDIR/host.key" listen-port "$WG_PORT" \
        || die "could not set $IFACE private key: $(head -1 "$TMPDIR/wg.err")"
fi
sudo -n wg set "$IFACE" peer "$CLIENT_PUB" allowed-ips "$PEER_NET" \
    || die "could not add the client peer to $IFACE"
sudo -n ip addr add "$HOST_ADDR" dev "$IFACE" \
    || die "could not add $HOST_ADDR to $IFACE"
sudo -n ip link set "$IFACE" up \
    || die "could not bring $IFACE up"
log "host peer $IFACE listening on 127.0.0.1:$WG_PORT"

# ------------------------------------------------- TLS cert, pin, proxyd
log "generating a self-signed proxy certificate"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$TMPDIR/cert.key" -out "$TMPDIR/cert.pem" \
    -days 2 -nodes -subj "/CN=wg-emulator-test" \
    2>/dev/null || die "openssl failed to generate the certificate"
PIN_B64=$(openssl x509 -in "$TMPDIR/cert.pem" -pubkey -noout \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | openssl dgst -sha256 -binary | base64)
[ -n "$PIN_B64" ] || die "could not compute the SPKI pin of the certificate"
# A different base64 character -> a different digest, i.e. a bad pin.
case "${PIN_B64}" in
    *A) BAD_B64="${PIN_B64%?}B" ;;
    *)  BAD_B64="${PIN_B64%?}A" ;;
esac
PIN="sha256//$PIN_B64"
BAD_PIN="sha256//$BAD_B64"

log "starting the TLS proxy daemon on 127.0.0.1:$PROXY_PORT"
"$WG_PROXY_BIN" -th "127.0.0.1:$PROXY_PORT" -ut "127.0.0.1:$WG_PORT" \
    -tk "$TMPDIR/cert.key" -tc "$TMPDIR/cert.pem" \
    >"$TMPDIR/proxyd.log" 2>&1 &
PROXYD_PID=$!
for _ in $(seq 1 20); do
    grep -q "Listening" "$TMPDIR/proxyd.log" 2>/dev/null && break
    sleep 0.5
done
grep -q "Listening" "$TMPDIR/proxyd.log" \
    || die "proxy daemon did not start: $(cat "$TMPDIR/proxyd.log")"

# ----------------------------------------------------------------- helpers
log "installing $APK"
adb install -r "$APK" >/dev/null || die "adb install failed"

write_conf() { # $1 = pinned key value, $2 = tryudpfirst (true|false)
    cat > "$TMPDIR/test.conf" <<EOF
[Interface]
PrivateKey = $CLIENT_PRIV
Address = $CLIENT_ADDR

[Peer]
PublicKey = $(cat "$TMPDIR/host.pub")
Endpoint = $SLIRP_HOST_IP:$WG_PORT
AllowedIPs = $PEER_NET
ProxiedTunnel = true
ProxyServer = $SLIRP_HOST_IP:$PROXY_PORT
TryUdpFirst = $2
ProxyPinnedPubkey = $1
EOF
}

dump_ui() {
    adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
    adb pull /sdcard/ui.xml "$TMPDIR/ui.xml" >/dev/null 2>&1
}

# Tap the center of the node with the given text (UI fallback only).
tap_text() {
    local x y
    x=$(python3 - "$1" "$TMPDIR/ui.xml" <<'EOF'
import re, sys
xml = open(sys.argv[2]).read()
for m in re.finditer(r'<node([^>]*)>', xml):
    a = m.group(1)
    t = re.search(r'\btext="([^"]*)"', a)
    if t and t.group(1) == sys.argv[1]:
        b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', a)
        if b:
            x1, y1, x2, y2 = map(int, b.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            break
EOF
)
    [ -n "$x" ] || return 1
    adb shell input tap $x
    return 0
}

# Tap the first Switch on screen (the Interface on/off toggle).
tap_switch() {
    local x y
    x=$(python3 - "$TMPDIR/ui.xml" <<'EOF'
import re, sys
xml = open(sys.argv[1]).read()
for m in re.finditer(r'<node([^>]*)>', xml):
    a = m.group(1)
    if 'class="android.widget.Switch"' in a:
        b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', a)
        if b:
            x1, y1, x2, y2 = map(int, b.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            break
EOF
)
    [ -n "$x" ] || return 1
    adb shell input tap $x
    return 0
}

# Push the current config, restart the app, and wait for the tunnel route.
# The app reconnects its last-used tunnel at startup; if it does not, fall
# back to opening the tunnel in the UI (row tap, then the Interface switch).
# Android keeps a VPN's routes in a per-VPN routing table, not the main one,
# so the route check looks across all tables.
restart_tunnel() {
    adb logcat -c
    adb shell am force-stop "$PKG"
    sleep 2
    # The app creates its files dir on first run; make sure it exists so the
    # push works even right after a fresh install.
    adb shell mkdir -p "/data/data/$PKG/files"
    adb push "$TMPDIR/test.conf" "/data/data/$PKG/files/$CONF_NAME" >/dev/null \
        || die "could not push the config file"
    adb shell chmod 644 "/data/data/$PKG/files/$CONF_NAME"
    adb shell am start -n "$ACTIVITY" >/dev/null
    for _ in $(seq 1 "$TUNNEL_WAIT"); do
        adb shell ip -4 route show table all | grep -q "dev tun" && return 0
        sleep 1
    done
    log "tunnel did not come up on its own; trying the UI"
    dump_ui
    tap_text "${CONF_NAME%.conf}" || true
    sleep 3
    dump_ui
    tap_switch || true
    for _ in $(seq 1 "$TUNNEL_WAIT"); do
        adb shell ip -4 route show table all | grep -q "dev tun" && return 0
        sleep 1
    done
    return 1
}

host_rx_bytes() { # bytes received on the host peer
    sudo -n wg show "$IFACE" 2>/dev/null | grep -m1 -E '^[[:space:]]+transfer:' \
        | awk '{
            m = 1; u = $3
            if (u == "KiB") m = 1024
            else if (u == "MiB") m = 1048576
            else if (u == "GiB") m = 1073741824
            printf "%d", $2 * m
        }'
}

host_last_handshake_age() { # seconds since the peer's latest handshake, or ""
    sudo -n wg show "$IFACE" 2>/dev/null | grep -m1 "latest handshake" \
        | sed 's/.*latest handshake: //; s/ ago.*//' \
        | awk -F'[ ,]+' '{
            s = 0
            for (i = 1; i <= NF; i += 2) {
                v = $i + 0; u = $(i + 1)
                if (u ~ /second/) s += v
                else if (u ~ /minute/) s += v * 60
                else if (u ~ /hour/) s += v * 3600
            }
            print s
        }'
}

PASS=0
FAIL=0

run_test() { # $1 name, $2 pinned key, $3 tryudpfirst, $4 expect (ok|fail)
    local name=$1 expect=$4
    local base now age recv
    log "── test: $name"
    write_conf "$2" "$3"
    if ! restart_tunnel; then
        log "  FAIL: tunnel did not come up"
        FAIL=$((FAIL + 1))
        return
    fi
    base=$(host_rx_bytes)
    # The peer's handshake age is measured before and after the ping burst:
    # a handshake that completes inside the window resets the age to ~0, so a
    # fresh handshake means the age appeared or shrank. (The age cannot be
    # compared against a fixed cutoff: an earlier test's handshake may still
    # be young when this test starts.)
    age_before=$(host_last_handshake_age)
    # The first ping triggers the handshake; later packets flow once it is up.
    recv=$(adb shell ping -c 6 -W 2 10.8.0.1 2>&1 \
        | grep -oE '[0-9]+ received' | awk '{print $1}')
    sleep 1
    now=$(host_rx_bytes)
    age_after=$(host_last_handshake_age)
    fresh=0
    if [ -n "$age_after" ] \
        && { [ -z "$age_before" ] || [ "$age_after" -lt "$age_before" ]; }; then
        fresh=1
    fi
    local relay=1
    adb logcat -d | grep -q "TLS proxy active" || relay=0

    if [ "$expect" = ok ]; then
        if [ "${recv:-0}" -ge 4 ] && [ "${now:-0}" -gt "${base:-0}" ] \
            && [ "$fresh" = 1 ] && [ "$relay" = 1 ]; then
            log "  PASS: ping ${recv}/6, host rx $base -> ${now} B, " \
                "fresh handshake, relay active"
            PASS=$((PASS + 1))
        else
            log "  FAIL: ping ${recv:-0}/6, host rx $base -> ${now:-0} B, " \
                "handshake age '${age_before:-none}' -> '${age_after:-none}' " \
                "(fresh: $fresh), relay active: $relay"
            FAIL=$((FAIL + 1))
        fi
    else
        if [ "${recv:-1}" -eq 0 ] && [ "${now:-0}" -le "${base:-0}" ] \
            && [ "$fresh" = 0 ]; then
            log "  PASS: ping ${recv:-0}/6 (all dropped), host rx unchanged, " \
                "no fresh handshake"
            PASS=$((PASS + 1))
        else
            log "  FAIL: ping ${recv:-0}/6, host rx $base -> ${now:-0} B, " \
                "handshake age '${age_before:-none}' -> '${age_after:-none}' " \
                "(fresh: $fresh)"
            FAIL=$((FAIL + 1))
        fi
    fi
}

# ------------------------------------------------------------- the scenarios
run_test "proxy only, correct pin"  "$PIN"     false ok
run_test "proxy only, wrong pin"    "$BAD_PIN" false fail
run_test "race (try UDP first)"     "$PIN"     true  ok

log "────────────────────────────"
log "results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
