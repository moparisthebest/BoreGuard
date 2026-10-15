// Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! JNI bridge for the BoringTun-based userspace WireGuard backend.
//!
//! The app talks to the native library exclusively through the JNI methods
//! exported below, which are bound to the
//! [`com.wireguard.android.backend.RustBackend`] class.
//!
//! Proxied peers are carried by the `wireguard-proxy` "try UDP first" relay
//! client: its UDP relay socket stands in for the peer's endpoint, and it
//! races the TLS proxy path against a direct UDP path.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicI32, Ordering};

use boringtun::device::bt_config::{BtConfig, BtPeer};
use boringtun::device::peer::AllowedIP;
use boringtun::device::{DeviceConfig, DeviceHandle};
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jint, jstring};
use jni::vm::JavaVM;
use jni::{jni_sig, jni_str, Env, EnvUnowned, Outcome};
use libc::c_char;
use parking_lot::Mutex;
use tracing::{
    field::Visit,
    span::{Attributes, Id, Record},
    subscriber::Interest,
    Event, Level, Metadata, Subscriber,
};

const BORINGTUN_VERSION: &str = "0.7.1";

// ---------------------------------------------------------------------------
// Logging to Android logcat
// ---------------------------------------------------------------------------

mod logcat {
    use super::*;

    pub const LOG_DEBUG: i32 = 3;
    pub const LOG_INFO: i32 = 4;
    pub const LOG_WARN: i32 = 5;
    pub const LOG_ERROR: i32 = 6;

    const TAG: &str = "WireGuard/BoringTun";

    extern "C" {
        fn __android_log_write(prio: i32, tag: *const c_char, msg: *const c_char);
    }

    pub fn log(prio: i32, msg: &str) {
        let tag = std::ffi::CString::new(TAG).unwrap();
        // __android_log_write writes at most up to the first NUL.
        let msg_c = match msg.find('\0') {
            None => std::ffi::CString::new(msg).unwrap(),
            Some(n) => std::ffi::CString::new(&msg[..n]).unwrap(),
        };
        unsafe {
            __android_log_write(prio, tag.as_ptr(), msg_c.as_ptr());
        }
    }
}

#[derive(Clone)]
struct LogcatSubscriber;

impl Subscriber for LogcatSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn new_span(&self, _attrs: &Attributes<'_>) -> Id {
        Id::from_u64(0)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let level = match *event.metadata().level() {
            Level::TRACE | Level::DEBUG => logcat::LOG_DEBUG,
            Level::INFO => logcat::LOG_INFO,
            Level::WARN => logcat::LOG_WARN,
            Level::ERROR => logcat::LOG_ERROR,
        };

        let mut message = String::new();
        let mut extras: Vec<String> = Vec::new();
        let mut visitor = FieldVisitor {
            message: &mut message,
            extras: &mut extras,
        };
        event.record(&mut visitor);
        message.extend(extras);

        logcat::log(level, &message);
    }
}

struct FieldVisitor<'a> {
    message: &'a mut String,
    extras: &'a mut Vec<String>,
}

impl Visit for FieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.write(field, format!("{:?}", value));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.write(field, value.to_owned());
    }
}

impl FieldVisitor<'_> {
    fn write(&mut self, field: &tracing::field::Field, text: String) {
        if field.name() == "message" {
            self.message.push_str(&text);
        } else {
            self.extras.push(format!(" {}={}", field.name(), text));
        }
    }
}

fn install_logcat_subscriber() {
    // Ignore the error if a global subscriber was already installed.
    let _ = tracing::subscriber::set_global_default(LogcatSubscriber);
}

// The JavaVM, stashed in JNI_OnLoad so that relay threads can call back into
// Java (the proxy failure callback) from their own threads.
static VM: std::sync::OnceLock<JavaVM> = std::sync::OnceLock::new();

fn vm() -> &'static JavaVM {
    VM.get().expect("JavaVM must be stored in JNI_OnLoad")
}

// ---------------------------------------------------------------------------
// JNI exports (bound to the RustBackend class)
//
// JNI access goes through the `jni` crate's typed bindings (Env::get_string,
// Env::new_string, ...), which resolve the runtime vtable for us — no raw
// vtable pointers are handled here.
// ---------------------------------------------------------------------------

fn panic_to_message(panic: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = panic.downcast_ref::<&str>() {
        s.to_string()
    } else {
        "unknown panic".to_string()
    }
}

// ---------------------------------------------------------------------------
// Tunnel handles
// ---------------------------------------------------------------------------

struct TunnelHandle {
    device: DeviceHandle,
}

static HANDLES: std::sync::LazyLock<Mutex<HashMap<i32, TunnelHandle>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_HANDLE: AtomicI32 = AtomicI32::new(1);

fn turn_on(name: &str, tun_fd: i32, settings: &str) -> i32 {
    let bt = match parse_settings(settings) {
        Ok(cfg) => cfg,
        Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("Bad config: {}", e));
            return -1;
        }
    };

    logcat::log(
        logcat::LOG_DEBUG,
        &format!("Attaching to interface {}", name),
    );

    // The TUN is handed over as a file descriptor, so name the device by it.
    let device = match DeviceHandle::new(
        &tun_fd.to_string(),
        DeviceConfig {
            n_threads: 4,
            // All packets are sent from the two unconnected listener sockets.
            // The app's own sockets are exempted from the VPN by
            // addDisallowedApplication, so their traffic is never routed back
            // into the TUN interface.
            use_connected_socket: false,
            use_multi_queue: false,
        },
        &bt,
    ) {
        Ok(device) => device,
        Err(e) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("Unable to create device: {}", e),
            );
            return -1;
        }
    };

    let handle = loop {
        let h = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if h <= 0 {
            continue; // wrapped around
        }
        let handles = HANDLES.lock();
        if handles.get(&h).is_none() {
            break h;
        }
    };

    HANDLES.lock().insert(handle, TunnelHandle { device });

    logcat::log(logcat::LOG_DEBUG, "Device started");
    handle
}

fn turn_off(handle: i32) {
    // Dropping the handle stops the event loop threads and closes all
    // sockets, including the TUN file descriptor we took ownership of.
    if let Some(tunnel) = HANDLES.lock().remove(&handle) {
        drop(tunnel);
    }
}

fn get_config_string(handle: i32) -> Option<String> {
    HANDLES.lock().get(&handle).map(|tunnel| tunnel.device.get_config_string())
}

// ---------------------------------------------------------------------------
// TLS proxy handles (the wireguard-proxy "try UDP first" relay client)
// ---------------------------------------------------------------------------

static PROXIES: std::sync::LazyLock<
    Mutex<HashMap<i32, std::sync::Arc<wireguard_proxy::race::Client>>>,
> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_PROXY_HANDLE: AtomicI32 = AtomicI32::new(1);

fn next_proxy_handle() -> i32 {
    let proxies = PROXIES.lock();
    loop {
        let h = NEXT_PROXY_HANDLE.fetch_add(1, Ordering::Relaxed);
        if h <= 0 || proxies.get(&h).is_some() {
            continue;
        }
        return h;
    }
}

fn optional_string(env: &mut Env<'_>, s: &JString<'_>) -> jni::errors::Result<Option<String>> {
    if s.is_null() {
        Ok(None)
    } else {
        Ok(Some(s.mutf8_chars(env)?.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Userspace config parsing
//
// Parses the same "key=value" line format the app passes to the old
// wireguard-go backend (see Config#toWgUserspaceString): an interface section
// with private_key and optional listen_port, then one or more peer sections,
// each starting with public_key.
// ---------------------------------------------------------------------------

fn parse_hex_key(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "expected 64 hex digits, got {}",
            value.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        out[i] = u8::from_str_radix(
            unsafe { std::str::from_utf8_unchecked(chunk) },
            16,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn parse_allowed_ip(value: &str) -> Result<AllowedIP, String> {
    let (ip, cidr) = value
        .split_once('/')
        .ok_or_else(|| "invalid allowed_ip format".to_string())?;
    let addr: IpAddr = ip.parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
    let cidr: u8 = cidr.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
    match addr {
        IpAddr::V4(_) if cidr <= 32 => Ok(AllowedIP { addr, cidr }),
        IpAddr::V6(_) if cidr <= 128 => Ok(AllowedIP { addr, cidr }),
        _ => Err(format!("invalid allowed_ip: {}", value)),
    }
}

fn parse_settings(settings: &str) -> Result<BtConfig, String> {
    let mut cfg = BtConfig::new();
    let mut peer: Option<BtPeer> = None;

    for line in settings.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = match line.find('=') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => return Err(format!("invalid line: {}", line)),
        };

        match key {
            "private_key" => {
                if peer.is_some() || cfg.private_key.is_some() {
                    return Err("unexpected private_key".into());
                }
                cfg.private_key =
                    Some(parse_hex_key(value).map_err(|e| format!("invalid private_key: {}", e))?);
            }
            "listen_port" => {
                if peer.is_some() {
                    return Err("unexpected listen_port".into());
                }
                cfg.listen_port = Some(
                    value
                        .parse::<u16>()
                        .map_err(|e| format!("invalid listen_port: {}", e))?,
                );
            }
            "replace_peers" => {
                if peer.is_some() {
                    return Err("unexpected replace_peers".into());
                }
                cfg.replace_peers = match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(format!("invalid replace_peers: {}", value)),
                };
            }
            "public_key" => {
                // A new peer starts here; commit the previous one, if any.
                if let Some(p) = peer.take() {
                    commit_peer(&mut cfg.peers, p)?;
                }
                peer = Some(BtPeer::new(
                    parse_hex_key(value).map_err(|e| format!("invalid public_key: {}", e))?,
                ));
            }
            "allowed_ip" => {
                let p = peer
                    .as_mut()
                    .ok_or_else(|| "allowed_ip before public_key".to_string())?;
                p.allowed_ips.push(parse_allowed_ip(value)?);
            }
            "endpoint" => {
                let p = peer
                    .as_mut()
                    .ok_or_else(|| "endpoint before public_key".to_string())?;
                p.endpoint = Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("invalid endpoint: {}", e))?,
                );
            }
            "persistent_keepalive_interval" => {
                let p = peer
                    .as_mut()
                    .ok_or_else(|| "persistent_keepalive_interval before public_key".to_string())?;
                p.persistent_keepalive_interval = Some(
                    value
                        .parse::<u16>()
                        .map_err(|e| format!("invalid persistent_keepalive_interval: {}", e))?,
                );
            }
            "preshared_key" => {
                let p = peer
                    .as_mut()
                    .ok_or_else(|| "preshared_key before public_key".to_string())?;
                p.preshared_key =
                    Some(parse_hex_key(value).map_err(|e| format!("invalid preshared_key: {}", e))?);
            }
            _ => return Err(format!("unknown attribute: {}", key)),
        }
    }

    if let Some(p) = peer.take() {
        commit_peer(&mut cfg.peers, p)?;
    }

    if cfg.private_key.is_none() {
        return Err("missing private_key".into());
    }

    Ok(cfg)
}

fn commit_peer(peers: &mut Vec<BtPeer>, peer: BtPeer) -> Result<(), String> {
    if peer.allowed_ips.is_empty() {
        return Err(format!(
            "peer {} is missing an allowed_ip",
            hex::encode(peer.public_key)
        ));
    }
    peers.push(peer);
    Ok(())
}

// ---------------------------------------------------------------------------
// JNI exports (bound to the RustBackend class)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn JNI_OnLoad<'local>(
    _vm: *mut jni::sys::JavaVM,
    _reserved: JObject<'local>,
) -> jint {
    install_logcat_subscriber();
    let _ = VM.set(unsafe { JavaVM::from_raw(_vm) });
    // JNI_VERSION_1_6
    jni::sys::JNI_VERSION_1_6
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTurnOn<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    ifname: JString<'local>,
    tun_fd: jint,
    settings: JString<'local>,
) -> jint {
    match env
        .with_env(|env| -> jni::errors::Result<jint> {
            let name = ifname.mutf8_chars(env)?.to_string();
            let settings = settings.mutf8_chars(env)?.to_string();
            Ok(turn_on(&name, tun_fd, &settings))
        })
        .into_outcome()
    {
        Outcome::Ok(handle) => handle,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgTurnOn: {e}"));
            -1
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgTurnOn panicked: {}", panic_to_message(p)),
            );
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTurnOff<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) {
    if let Err(p) = std::panic::catch_unwind(AssertUnwindSafe(|| turn_off(handle))) {
        logcat::log(
            logcat::LOG_ERROR,
            &format!("wgTurnOff panicked: {}", panic_to_message(p)),
        );
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgGetConfig<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jstring {
    let Some(config) = std::panic::catch_unwind(AssertUnwindSafe(|| get_config_string(handle)))
        .unwrap_or(None)
    else {
        return std::ptr::null_mut();
    };
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            Ok(env.new_string(&config)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(js) => js,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgGetConfig: {e}"));
            std::ptr::null_mut()
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgGetConfig panicked: {}", panic_to_message(p)),
            );
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgVersion<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jstring {
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            Ok(env.new_string(BORINGTUN_VERSION)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(js) => js,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgVersion: {e}"));
            std::ptr::null_mut()
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgVersion panicked: {}", panic_to_message(p)),
            );
            std::ptr::null_mut()
        }
    }
}

// ---------------------------------------------------------------------------
// JNI exports for the "try UDP first" relay client (bound to the RustBackend
// class).
//
// The relay is created in a stopped state and started with wgTlsProxyStart.
// None of its sockets need VpnService.protect(): the app's own package is
// excluded from the tunnel (addDisallowedApplication), so its traffic is
// never routed back into the TUN interface.
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyCreate<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    server_host: JString<'local>,
    server_port: jint,
    tls_hostname: JString<'local>,
    pinned_pubkeys: JString<'local>,
    direct_host: JString<'local>,
    direct_port: jint,
) -> jint {
    let args = env
        .with_env(|env| -> jni::errors::Result<(String, Option<String>, Option<String>, Option<String>)>
        {
            let server_host = server_host.mutf8_chars(env)?.to_string();
            let tls_hostname = optional_string(env, &tls_hostname)?;
            let pinned_pubkeys = optional_string(env, &pinned_pubkeys)?;
            let direct_host = optional_string(env, &direct_host)?;
            Ok((server_host, tls_hostname, pinned_pubkeys, direct_host))
        })
        .into_outcome();
    let (server_host, tls_hostname, pinned_pubkeys, direct_host) = match args {
        Outcome::Ok(args) => args,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgTlsProxyCreate: {e}"));
            return -1;
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgTlsProxyCreate panicked: {}", panic_to_message(p)),
            );
            return -1;
        }
    };

    let server = match format!("{server_host}:{server_port}").parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(e) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgTlsProxyCreate: invalid proxy endpoint {server_host}:{server_port}: {e}"),
            );
            return -1;
        }
    };
    let direct = match (direct_host, direct_port) {
        (Some(host), port) if port > 0 => match format!("{host}:{port}").parse::<SocketAddr>() {
            Ok(addr) => Some(addr),
            Err(e) => {
                logcat::log(
                    logcat::LOG_ERROR,
                    &format!("wgTlsProxyCreate: invalid direct endpoint {host}:{port}: {e}"),
                );
                return -1;
            }
        },
        _ => None,
    };
    let pinned = pinned_pubkeys
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|pin| !pin.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();

    let client = wireguard_proxy::race::Client::new(wireguard_proxy::race::Config {
        // The WireGuard device's peer endpoint is pointed at this socket, so
        // it must be reachable on all of the device's interfaces.
        relay_bind: "0.0.0.0:0".parse().unwrap(),
        server,
        // The proxy always carries the traffic over TLS.
        tls: true,
        tls_hostname,
        pinned_pubkeys: pinned,
        direct,
    });
    match client {
        Ok(client) => {
            let handle = next_proxy_handle();
            PROXIES.lock().insert(handle, client);
            handle
        }
        Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgTlsProxyCreate: {e}"));
            -1
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyStart<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jni::sys::jboolean {
    PROXIES
        .lock()
        .get(&handle)
        .map(|client| client.start())
        .unwrap_or(false)
        .into()
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyGetEndpoint<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jstring {
    let endpoint = PROXIES
        .lock()
        .get(&handle)
        .and_then(|client| client.relay_endpoint().ok());
    let Some(endpoint) = endpoint else {
        return std::ptr::null_mut();
    };
    let endpoint = endpoint.to_string();
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            Ok(env.new_string(&endpoint)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(js) => js,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgTlsProxyGetEndpoint: {e}"));
            std::ptr::null_mut()
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgTlsProxyGetEndpoint panicked: {}", panic_to_message(p)),
            );
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyGetActivePath<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jint {
    PROXIES
        .lock()
        .get(&handle)
        .map(|client| client.active_path() as jint)
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyGetServerPin<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jstring {
    let pin = PROXIES
        .lock()
        .get(&handle)
        .and_then(|client| client.server_pin());
    let Some(pin) = pin else {
        return std::ptr::null_mut();
    };
    match env
        .with_env(|env| -> jni::errors::Result<jstring> {
            Ok(env.new_string(&pin)?.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(js) => js,
        Outcome::Err(e) => {
            logcat::log(logcat::LOG_ERROR, &format!("wgTlsProxyGetServerPin: {e}"));
            std::ptr::null_mut()
        }
        Outcome::Panic(p) => {
            logcat::log(
                logcat::LOG_ERROR,
                &format!("wgTlsProxyGetServerPin panicked: {}", panic_to_message(p)),
            );
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxySetFailureCallback<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
    callback: JObject<'local>,
) {
    // Clone the client out of the lock; the callback outlives the guard.
    let Some(client) = PROXIES.lock().get(&handle).cloned() else {
        return;
    };
    let result = env
        .with_env(|env| -> jni::errors::Result<()> {
            let callback = env.new_global_ref(&callback)?;
            let vm = vm().clone();
            client.set_failure_callback(Box::new(move || {
                let result = vm.attach_current_thread_for_scope(
                    |env| -> jni::errors::Result<()> {
                        env.call_method(&callback, jni_str!("run"), jni_sig!("()V"), &[])
                            .map(|_| ())
                    },
                );
                if let Err(e) = result {
                    logcat::log(
                        logcat::LOG_ERROR,
                        &format!("TLS proxy failure callback failed: {e}"),
                    );
                }
            }));
            Ok(())
        })
        .into_outcome();
    match result {
        Outcome::Ok(()) => {}
        Outcome::Err(e) => logcat::log(logcat::LOG_ERROR, &format!("wgTlsProxySetFailureCallback: {e}")),
        Outcome::Panic(p) => logcat::log(
            logcat::LOG_ERROR,
            &format!("wgTlsProxySetFailureCallback panicked: {}", panic_to_message(p)),
        ),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_wireguard_android_backend_RustBackend_wgTlsProxyClose<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jint,
) {
    if let Some(client) = PROXIES.lock().remove(&handle) {
        client.close();
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // 64-hex-digit keys for the tests.
    const PRIV_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const PUB_KEY_1: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const PUB_KEY_2: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    #[test]
    fn parse_minimal_config() {
        let s = format!(
            "private_key={PRIV_KEY}\nreplace_peers=true\npublic_key={PUB_KEY_1}\nallowed_ip=10.0.0.0/8\n"
        );
        let cfg = parse_settings(&s).unwrap();
        assert_eq!(cfg.private_key.unwrap()[0], 0);
        assert_eq!(cfg.private_key.unwrap()[31], 0x1f);
        assert!(cfg.replace_peers);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].allowed_ips.len(), 1);
        assert_eq!(cfg.peers[0].allowed_ips[0].cidr, 8);
    }

    #[test]
    fn parse_full_config() {
        let s = format!(
            "private_key={PRIV_KEY}\nlisten_port=51820\nreplace_peers=true\n\
             public_key={PUB_KEY_1}\nallowed_ip=10.0.0.0/8\nallowed_ip=::/0\n\
             endpoint=192.0.2.1:51820\npersistent_keepalive_interval=25\n\
             preshared_key=1111111111111111111111111111111111111111111111111111111111111111\n\
             public_key={PUB_KEY_2}\nallowed_ip=2001:db8::/64\nendpoint=[2001:db8::1]:443\n"
        );
        let cfg = parse_settings(&s).unwrap();
        assert_eq!(cfg.listen_port, Some(51820));
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.peers[0].persistent_keepalive_interval, Some(25));
        assert_eq!(cfg.peers[0].preshared_key.unwrap()[0], 0x11);
        assert_eq!(cfg.peers[0].allowed_ips.len(), 2);
        assert!(matches!(cfg.peers[0].endpoint.unwrap(), SocketAddr::V4(_)));
        assert!(matches!(cfg.peers[1].endpoint.unwrap(), SocketAddr::V6(_)));
        assert!(cfg.peers[1].allowed_ips[0].addr.is_ipv6());
    }

    #[test]
    fn parse_rejects_unknown_key() {
        let s = format!("private_key={PRIV_KEY}\nbogus=1\n");
        assert!(parse_settings(&s).is_err());
    }

    #[test]
    fn parse_rejects_missing_private_key() {
        let s = format!("public_key={PUB_KEY_1}\nallowed_ip=10.0.0.0/8\n");
        assert!(parse_settings(&s).is_err());
    }

    #[test]
    fn parse_rejects_peer_without_allowed_ip() {
        let s = format!(
            "private_key={PRIV_KEY}\npublic_key={PUB_KEY_1}\nendpoint=192.0.2.1:51820\n"
        );
        assert!(parse_settings(&s).is_err());
    }
}
