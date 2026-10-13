// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::peer::AllowedIP;
use std::net::SocketAddr;

/// The configuration of a device, in the same logical form as the userspace
/// uapi "set" command: an interface private key and listen port, followed by
/// zero or more peers.
#[derive(Debug, Clone)]
pub struct BtConfig {
    pub private_key: Option<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub replace_peers: bool,
    pub peers: Vec<BtPeer>,
}

impl BtConfig {
    pub fn new() -> Self {
        BtConfig {
            private_key: None,
            listen_port: None,
            replace_peers: false,
            peers: Vec::new(),
        }
    }
}

impl Default for BtConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// A single peer within a {@link BtConfig}.
#[derive(Debug, Clone)]
pub struct BtPeer {
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<AllowedIP>,
    pub persistent_keepalive_interval: Option<u16>,
    pub preshared_key: Option<[u8; 32]>,
}

impl BtPeer {
    pub fn new(public_key: [u8; 32]) -> Self {
        BtPeer {
            public_key,
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive_interval: None,
            preshared_key: None,
        }
    }
}
