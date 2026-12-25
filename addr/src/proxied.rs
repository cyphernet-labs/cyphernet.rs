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

use std::net::{IpAddr, ToSocketAddrs};

use crate::{Addr, Host, HostName, NetAddr};
#[cfg(feature = "dns")]
use crate::{DnsName, InetHost};

/// A hack to apply feature gates to the generic defaults
#[cfg(feature = "dns")]
type DefaultAddr = NetAddr<InetHost>;
#[cfg(not(feature = "dns"))]
type DefaultAddr = NetAddr<IpAddr>;

/// A host which may be accessed either directly (`Native`) or through an explicit proxy `P`.
#[derive(Clone, PartialEq, Eq, Hash, Debug, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[non_exhaustive]
pub enum ProxiedHost<P: ToSocketAddrs + Addr = DefaultAddr> {
    /// Clearnet IP or DNS host accessed directly without a proxy.
    #[cfg(feature = "dns")]
    #[from]
    #[from(DnsName)]
    #[from(IpAddr)]
    #[from(std::net::Ipv4Addr)]
    #[from(std::net::Ipv6Addr)]
    Native(InetHost),

    /// IP address accessed directly without a proxy.
    #[cfg(not(feature = "dns"))]
    #[from(IpAddr)]
    #[from(std::net::Ipv4Addr)]
    #[from(std::net::Ipv6Addr)]
    Native(IpAddr),

    /// IP address accessed through proxy `P`.
    Ip(IpAddr, P),

    /// Validated DNS domain name accessed through proxy `P`.
    #[cfg(feature = "dns")]
    Dns(DnsName, P),

    /// Tor v3 `.onion` address accessed through proxy `P`.
    #[cfg(feature = "tor")]
    Tor(super::tor::OnionAddrV3, P),

    /// I2P destination address accessed through proxy `P`.
    #[cfg(feature = "i2p")]
    I2p(super::i2p::I2pAddr, P),

    /// Nym mixnet destination address accessed through proxy `P`.
    #[cfg(feature = "nym")]
    Nym(super::nym::NymAddr, P),
}

impl<P: ToSocketAddrs + Addr> Host for ProxiedHost<P> {
    fn requires_proxy(&self) -> bool { !matches!(self, ProxiedHost::Native(_)) }
}

impl<P: ToSocketAddrs + Addr> ProxiedHost<P> {
    /// Wraps `host` so that connections to it are routed through `proxy`.
    pub fn with_proxy(host: HostName, proxy: P) -> Self {
        match host {
            HostName::Ip(ip) => ProxiedHost::Ip(ip, proxy),
            #[cfg(feature = "dns")]
            HostName::Dns(dns) => ProxiedHost::Dns(dns, proxy),
            #[cfg(feature = "tor")]
            HostName::Tor(tor) => ProxiedHost::Tor(tor, proxy),
            #[cfg(feature = "i2p")]
            HostName::I2p(i2p) => ProxiedHost::I2p(i2p, proxy),
            #[cfg(feature = "nym")]
            HostName::Nym(nym) => ProxiedHost::Nym(nym, proxy),
        }
    }

    /// Returns a reference to the configured proxy address, or `None` for [`ProxiedHost::Native`].
    pub fn proxy(&self) -> Option<&P> {
        match self {
            ProxiedHost::Native(_) => None,
            ProxiedHost::Ip(_, proxy) => Some(proxy),
            #[cfg(feature = "dns")]
            ProxiedHost::Dns(_, proxy) => Some(proxy),
            #[cfg(feature = "tor")]
            ProxiedHost::Tor(_, proxy) => Some(proxy),
            #[cfg(feature = "i2p")]
            ProxiedHost::I2p(_, proxy) => Some(proxy),
            #[cfg(feature = "nym")]
            ProxiedHost::Nym(_, proxy) => Some(proxy),
        }
    }
}

/// An address which must be accessed through a proxy (typically SOCKS5).
///
/// At the type level there is no restriction on the proxy protocol, although specific proxy
/// semantics may be carried by the generic address type `A`.
#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ProxiedAddr<A: Addr = NetAddr<HostName>> {
    /// Network address of the proxy server.
    #[cfg(feature = "dns")]
    pub proxy_addr: NetAddr<InetHost>,
    /// Socket address of the proxy server.
    #[cfg(not(feature = "dns"))]
    pub proxy_addr: std::net::SocketAddr,
    /// Destination address reached via the proxy.
    pub remote_addr: A,
}

impl<A: Addr> Host for ProxiedAddr<A> {
    fn requires_proxy(&self) -> bool { self.remote_addr.requires_proxy() }
}

impl<A: Addr> Addr for ProxiedAddr<A> {
    fn port(&self) -> u16 { self.remote_addr.port() }
}
