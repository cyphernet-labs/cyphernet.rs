// Set of libraries for privacy-preserving networking apps
//
// SPDX-License-Identifier: Apache-2.0
//
// Designed and written in 2019-2026 by Dr. Maxim Orlovsky <orlovsky@cyphernet.io>
//
// Copyright 2022-2026 Cyphernet Labs, Institute for Distributed and Cognitive Computing.
// All rights reserved.
//
// Copyright (C) 2021-2025 Dr Maxim Orlovsky.
// All rights under the above copyrights are reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.

#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Cyphernet is a suite of libraries for privacy-preserving networking and
//! internet applications.
//!
//! The suite supports mix networks (Tor, I2P, Nym), SOCKS5 proxies, end-to-end
//! encryption without central authorities or PKI (Noise Protocol Framework
//! handshakes and transport encryption), and transport-independent peer
//! authentication (Eidolon).
//!
//! ## Architecture & modules
//!
//! `cyphernet` re-exports five focused workspace sub-crates under a unified
//! namespace:
//!
//! - **Cryptographic abstractions** (`cyphergraphy`, re-exported at the crate root):
//!   implementation-independent traits and types for ECDH ([`Ecdh`]), digital signatures
//!   ([`EcSign`], [`EcSig`]), self-signed certificates ([`Cert`]), and cryptographic digests
//!   ([`Digest`], [`Hmac`]).
//! - **Network addresses** ([`addr`], sub-crate `cypheraddr`): strongly typed addresses for IP,
//!   optional DNS, Tor (`.onion`), I2P (`.i2p`), Nym, SOCKS proxies, and P2P node public keys,
//!   designed so applications can disable clearnet DNS at compile time.
#![cfg_attr(
    feature = "noise-framework",
    doc = "- **End-to-end encryption** ([`encrypt::noise`], sub-crate `noise-framework`): SANS-IO \
           Noise Protocol Framework state machine supporting all 12 interactive fundamental \
           handshake patterns."
)]
#![cfg_attr(
    not(feature = "noise-framework"),
    doc = "- **End-to-end encryption** (`encrypt::noise`, sub-crate `noise-framework`, \
           *optional*): SANS-IO Noise Protocol Framework state machine supporting all 12 \
           interactive fundamental handshake patterns."
)]
#![cfg_attr(
    feature = "eidolon",
    doc = "- **Peer authentication** ([`auth::eidolon`], sub-crate `eidolon-auth`): binary mutual \
           authentication protocol decoupled from the underlying encryption layer."
)]
#![cfg_attr(
    not(feature = "eidolon"),
    doc = "- **Peer authentication** (`auth::eidolon`, sub-crate `eidolon-auth`, *feature \
           `eidolon`*): binary mutual authentication protocol decoupled from the underlying \
           encryption layer."
)]
//! - **SOCKS5 proxy client** ([`proxy::socks5`], sub-crate `socks5-client`): SANS-IO SOCKS5
//!   `CONNECT` client state machine supporting Tor extended onion service error codes.
//!
//! ## Network address types
#![cfg_attr(feature = "dns", doc = "* [`addr::InetHost`] - IP address or DNS domain name.")]
#![cfg_attr(
    not(feature = "dns"),
    doc = "* `addr::InetHost` *(requires `dns` feature)* - IP address or DNS domain name."
)]
//! * [`addr::HostName`] - IP, DNS, Tor, I2P, or Nym host name (without port or proxy information).
//! * [`addr::NetAddr`] - any host name paired with a mandatory service port.
//! * [`addr::PartialAddr`] - any host name paired with an optional port that defaults to a `const`
//!   generic port when omitted.
#![cfg_attr(
    any(feature = "p2p-ed25519", feature = "p2p-secp256k1"),
    doc = "* [`addr::PeerAddr`] - network address paired with a remote node public key \
           (`id@addr`) for peer authentication."
)]
#![cfg_attr(
    not(any(feature = "p2p-ed25519", feature = "p2p-secp256k1")),
    doc = "* `addr::PeerAddr` *(requires `p2p-ed25519` or `p2p-secp256k1` feature)* - network \
           address paired with a remote node public key (`id@addr`) for peer authentication."
)]
//! * [`addr::ProxiedHost`] - host name accessed either natively or through a proxy.
//! * [`addr::ProxiedAddr`] - destination address paired with a mandatory proxy endpoint.
//!
//! ## Feature flags
//!
//! `cyphernet` enables no optional features by default to keep dependencies and
//! compile times minimal:
//! - `all`: enables all crate features listed below.
//! - `eidolon`: enables the `auth::eidolon` peer authentication module.
//! - `tor`, `i2p`, `nym`, `mixnets`: enables mixnet overlay address and SOCKS5 support (`mixnets`
//!   enables all three).
//! - `dns`: enables clearnet DNS domain names alongside IP and mixnet addresses.
//! - `p2p-ed25519`, `p2p-secp256k1`: enables `addr::PeerAddr` authenticated P2P addresses.
//! - `x25519`, `ed25519`, `secp256k1`, `bip340`: enables elliptic-curve implementations in
//!   `cyphergraphy`.
//! - `sha2`, `ripemd`: enables `cypherhash`-backed `Sha256`, `Ripemd160`, and HMAC digest backends
//!   in `cyphergraphy`.
//! - `noise-framework`, `noise_all`, `noise_x25519`, `noise_secp256k1`, `noise_sha2`: enables
//!   `encrypt::noise` in [`encrypt`] with the selected curve and digest backends.
//! - `pem`, `multibase`, `serde`: enables PEM/DER key import/export, Multibase key/signature
//!   formatting, and `serde` serialization.
//!
//! ## Example
//!
//! ```
//! use std::net::IpAddr;
//!
//! use cyphernet::addr::{Addr, Host, NetAddr};
//!
//! let addr: NetAddr<IpAddr> = "127.0.0.1:9050".parse().unwrap();
//! assert!(!addr.requires_proxy());
//! assert_eq!(addr.port(), 9050);
//! ```
#![cfg_attr(
    all(
        feature = "tor",
        feature = "eidolon",
        feature = "ed25519",
        feature = "noise_x25519",
        feature = "noise_sha2"
    ),
    doc = r#"
```
use cyphernet::addr::{Addr, Host, HostName, NetAddr};
use cyphernet::encrypt::noise::{HandshakePattern, Keyset, NoiseState};
use cyphernet::{ed25519, x25519, EcSign, EcSk, Sha256};

// 1. Parse a Tor v3 hidden service address
let endpoint: NetAddr<HostName> =
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:9735"
        .parse()
        .unwrap();
assert!(endpoint.requires_proxy());
assert_eq!(endpoint.port(), 9735);

// 2. Establish an ephemeral Noise_NN encrypted session
let mut alice = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    HandshakePattern::nn(),
    true,
    b"",
    Keyset::noise_nn(),
);
let mut bob = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    HandshakePattern::nn(),
    false,
    b"",
    Keyset::noise_nn(),
);
let msg1 = alice.advance(&[]).unwrap();
let msg2 = bob.advance(&msg1).unwrap();
alice.advance(&msg2).unwrap();
let session_hash = alice.get_handshake_hash().unwrap();

// 3. Authenticate peers over the session hash using Eidolon
let (sk, _) = ed25519::PrivateKey::generate_keypair();
let cert = sk.cert().unwrap();
let mut auth = cyphernet::auth::eidolon::EidolonState::initiator(cert, vec![]);
auth.init(session_hash);
```
"#
)]

/// Network address types supporting mixnets, proxies, and P2P node public keys.
pub extern crate cypheraddr as addr;

/// End-to-end transport encryption protocols.
pub mod encrypt {
    /// Noise Protocol Framework implementation (`noise-framework`).
    #[cfg(feature = "noise-framework")]
    pub extern crate noise;
}

/// Network peer authentication protocols decoupled from transport encryption.
#[cfg(feature = "eidolon")]
pub mod auth {
    /// Eidolon binary authentication state machine (`eidolon-auth`).
    #[cfg(feature = "eidolon")]
    pub extern crate eidolon;
}

/// Proxy client protocol implementations.
pub mod proxy {
    /// SANS-IO SOCKS5 proxy client state machine (`socks5-client`).
    pub extern crate socks5_client as socks5;
}

#[doc(inline)]
pub use cypher::*;
