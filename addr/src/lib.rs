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

//! Network address types with minimal dependencies supporting SOCKS proxies,
//! mix networks (Tor, I2P, Nym), and peer-to-peer node public keys.
//!
//! By keeping DNS support behind the non-default `dns` feature flag,
//! applications can guarantee at compile time that clearnet DNS resolution
//! cannot occur accidentally outside of a mixnet or proxy context.
//!
//! The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet)
//! for privacy-preserving networking and internet applications.
//!
//! ## Address types
#![cfg_attr(
    feature = "dns",
    doc = "* [`InetHost`] - IP address or DNS domain name resolvable by the operating system."
)]
#![cfg_attr(
    not(feature = "dns"),
    doc = "* `InetHost` *(requires `dns` feature)* - IP address or DNS domain name resolvable by \
           the operating system."
)]
//! * [`HostName`] - IP, DNS, Tor, I2P, or Nym host name (without port or proxy information).
//! * [`NetAddr`] - host name paired with a mandatory TCP/UDP port number.
//! * [`PartialAddr`] - host name paired with an optional port number that falls back to a
//!   compile-time `const DEFAULT_PORT: u16`.
#![cfg_attr(
    any(feature = "p2p-ed25519", feature = "p2p-secp256k1"),
    doc = "* [`PeerAddr`] - network address paired with a cryptographic node public key \
           (`id@addr`) for peer authentication."
)]
#![cfg_attr(
    not(any(feature = "p2p-ed25519", feature = "p2p-secp256k1")),
    doc = "* `PeerAddr` *(requires `p2p-ed25519` or `p2p-secp256k1` feature)* - network address \
           paired with a cryptographic node public key (`id@addr`) for peer authentication."
)]
//! * [`ProxiedHost`] - host name that is accessed either natively or through a designated proxy.
//! * [`ProxiedAddr`] - remote network address paired with an explicit proxy endpoint.
//!
//! ## Feature flags
//!
//! Most optional network overlays and encodings are opt-in to keep compile
//! times and dependencies minimal:
//! - `dns`: enables `InetHost` and DNS domain variants in [`HostName`] and [`ProxiedHost`].
//! - `tor`: enables Tor v3 `.onion` addresses (`tor::OnionAddrV3`).
//! - `i2p`: enables I2P `.i2p`, `.b32.i2p`, and `.i2p.alt` addresses (`i2p::I2pAddr`).
//! - `nym`: enables Nym mixnet addresses (`nym::NymAddr`).
//! - `p2p-ed25519`: enables Ed25519 peer public key support for `PeerAddr`.
//! - `p2p-secp256k1`: enables Secp256k1 peer public key support for `PeerAddr`.
//! - `serde`: enables `serde` serialization and deserialization for address types.
//!
//! ## Example
//!
//! ```
//! use std::net::IpAddr;
//! use std::str::FromStr;
//!
//! use cypheraddr::{Addr, Host, NetAddr, PartialAddr};
//!
//! let addr = NetAddr::<IpAddr>::from_str("127.0.0.1:8080").unwrap();
//! assert_eq!(addr.port(), 8080);
//! assert!(!addr.requires_proxy());
//!
//! let partial = PartialAddr::<IpAddr, 9735>::from_str("127.0.0.1").unwrap();
//! assert_eq!(partial.port(), 9735);
//! ```

#[macro_use]
extern crate amplify;
#[cfg(feature = "serde")]
#[macro_use]
extern crate serde;

mod host;
#[cfg(feature = "i2p")]
pub mod i2p;
mod net;
#[cfg(feature = "nym")]
pub mod nym;
#[cfg(any(feature = "p2p-ed25519", feature = "p2p-secp256k1"))]
mod p2p;
mod proxied;
#[cfg(feature = "tor")]
pub mod tor;

pub use host::HostName;
#[cfg(feature = "dns")]
pub use host::{DnsName, InetHost, InvalidDnsName};
pub use net::{NetAddr, PartialAddr};
#[cfg(any(feature = "p2p-ed25519", feature = "p2p-secp256k1"))]
pub use p2p::{PeerAddr, PeerAddrParseError};
pub use proxied::{ProxiedAddr, ProxiedHost};

/// Trait implemented by all host name and network address types.
pub trait Host {
    /// Returns `true` if connecting to this host requires routing through a proxy (such as SOCKS5
    /// for Tor, I2P, or Nym overlay addresses).
    fn requires_proxy(&self) -> bool;
}

impl Host for std::net::IpAddr {
    fn requires_proxy(&self) -> bool { false }
}

impl Host for std::net::Ipv4Addr {
    fn requires_proxy(&self) -> bool { false }
}

impl Host for std::net::Ipv6Addr {
    fn requires_proxy(&self) -> bool { false }
}

impl Host for std::net::SocketAddr {
    fn requires_proxy(&self) -> bool { false }
}

impl Host for std::net::SocketAddrV4 {
    fn requires_proxy(&self) -> bool { false }
}

impl Host for std::net::SocketAddrV6 {
    fn requires_proxy(&self) -> bool { false }
}

/// Trait for address types which can represent a localhost address.
pub trait Localhost: Host {
    /// Returns a localhost address expressed by the means of this specific
    /// address type.
    fn localhost() -> Self;
}

impl Localhost for std::net::IpAddr {
    fn localhost() -> Self { std::net::Ipv4Addr::LOCALHOST.into() }
}

impl Localhost for std::net::Ipv4Addr {
    fn localhost() -> Self { std::net::Ipv4Addr::LOCALHOST }
}

impl Localhost for std::net::Ipv6Addr {
    fn localhost() -> Self { std::net::Ipv6Addr::LOCALHOST }
}

/// Trait for network addresses that include a service port number.
pub trait Addr: Host {
    /// Port number for the service.
    fn port(&self) -> u16;
}

impl Addr for std::net::SocketAddr {
    fn port(&self) -> u16 {
        match self {
            std::net::SocketAddr::V4(v4) => v4.port(),
            std::net::SocketAddr::V6(v6) => v6.port(),
        }
    }
}

impl Addr for std::net::SocketAddrV4 {
    fn port(&self) -> u16 { std::net::SocketAddrV4::port(self) }
}

impl Addr for std::net::SocketAddrV6 {
    fn port(&self) -> u16 { std::net::SocketAddrV6::port(self) }
}

/// Trait for types able to return an OS-level [`std::net::SocketAddr`] to connect to.
///
/// NB: In case of proxied addresses this should be the socket address of the proxy,
/// not the destination host.
///
/// The trait is required since the socket address has to be constructed from a
/// type reference without cloning.
pub trait ToSocketAddr {
    /// Converts `self` into the [`std::net::SocketAddr`] used for establishing a socket
    /// connection.
    fn to_socket_addr(&self) -> std::net::SocketAddr;
}

impl ToSocketAddr for std::net::SocketAddr {
    fn to_socket_addr(&self) -> std::net::SocketAddr { *self }
}

impl ToSocketAddr for std::net::SocketAddrV4 {
    fn to_socket_addr(&self) -> std::net::SocketAddr { std::net::SocketAddr::V4(*self) }
}

impl ToSocketAddr for std::net::SocketAddrV6 {
    fn to_socket_addr(&self) -> std::net::SocketAddr { std::net::SocketAddr::V6(*self) }
}

/// Error parsing network address.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum AddrParseError {
    #[from]
    #[cfg(feature = "dns")]
    #[display(inner)]
    /// invalid DNS host name
    Dns(InvalidDnsName),

    #[from]
    #[cfg(feature = "tor")]
    #[display(inner)]
    /// invalid Tor ONION address
    Tor(tor::OnionAddrParseError),

    #[from]
    #[cfg(feature = "i2p")]
    #[display(inner)]
    /// invalid I2P address
    I2p(i2p::I2pAddrParseError),

    #[from]
    #[display(inner)]
    /// invalid IP or socket address
    InvalidSocketAddr(std::net::AddrParseError),

    /// unexpected or absent URL scheme. The address should start with '{0}'
    InvalidUrlScheme(&'static str),

    /// invalid port number
    InvalidPort,

    /// absent port information
    PortAbsent,

    /// unknown network address format
    UnknownAddressFormat,
}
