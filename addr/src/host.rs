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

#[cfg(feature = "dns")]
use std::borrow::Borrow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "dns")]
use std::ops::Deref;
use std::str::FromStr;

#[cfg(feature = "dns")]
use amplify::ascii::{AsciiError, AsciiGraphic};
#[cfg(feature = "dns")]
use amplify::confined::{self, ConfinedAsciiError, NonEmptyAscii, U8MAX};
use amplify::stringly::{impl_into_stringly_standard, impl_try_from_stringly_standard};

use crate::{AddrParseError, Host, Localhost};

/// Errors occurring when validating a [`DnsName`].
#[cfg(feature = "dns")]
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum InvalidDnsName {
    /// DNS host name cannot be empty.
    Empty,

    /// DNS host name length {0} exceeds the 255-octet wire limit.
    TooLong(usize),

    /// DNS host name contains non-ASCII or non-graphic character: {0}
    #[from]
    Ascii(AsciiError),

    /// DNS host name `{0}` contains invalid characters or malformed labels (RFC 952 / RFC 1123).
    Malformed(String),
}

#[cfg(feature = "dns")]
impl From<ConfinedAsciiError> for InvalidDnsName {
    fn from(err: ConfinedAsciiError) -> Self {
        match err {
            ConfinedAsciiError::Ascii(e) => Self::Ascii(e),
            ConfinedAsciiError::Confinement(confined::Error::Undersize { .. }) => Self::Empty,
            ConfinedAsciiError::Confinement(confined::Error::Oversize { len, .. })
            | ConfinedAsciiError::Confinement(confined::Error::CapacityExceeded { len }) => {
                Self::TooLong(len)
            }
            ConfinedAsciiError::Confinement(other) => Self::Malformed(other.to_string()),
        }
    }
}

/// Validated RFC 952 / RFC 1123 DNS host name confined to `1..=255` graphic ASCII bytes.
///
/// Enforces non-empty dot-separated labels composed exclusively of ASCII alphanumeric characters
/// and internal hyphens (`[A-Za-z0-9-]`), preventing empty names, oversized SOCKS5/DNS frames, and
/// control/delimiter injection.
#[cfg(feature = "dns")]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Display)]
#[display(inner)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "String", try_from = "amplify::serde::DeserBorrowStr")
)]
pub struct DnsName(NonEmptyAscii<U8MAX, AsciiGraphic>);

#[cfg(feature = "dns")]
impl DnsName {
    /// Returns the validated DNS name as a `&str` slice.
    pub fn as_str(&self) -> &str { self.0.as_str() }

    /// Returns the DNS name length in bytes as `u8` (guaranteed `1..=255` by confinement).
    pub fn len_u8(&self) -> u8 { self.0.len_u8() }

    /// Returns a reference to the underlying confined ASCII string.
    pub fn as_confined(&self) -> &NonEmptyAscii<U8MAX, AsciiGraphic> { &self.0 }

    /// Unwraps and returns the underlying confined ASCII string.
    pub fn into_confined(self) -> NonEmptyAscii<U8MAX, AsciiGraphic> { self.0 }
}

#[cfg(feature = "dns")]
impl Deref for DnsName {
    type Target = str;

    fn deref(&self) -> &Self::Target { self.as_str() }
}

#[cfg(feature = "dns")]
impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str { self.as_str() }
}

#[cfg(feature = "dns")]
impl Borrow<str> for DnsName {
    fn borrow(&self) -> &str { self.as_str() }
}

#[cfg(feature = "dns")]
impl PartialEq<str> for DnsName {
    fn eq(&self, other: &str) -> bool { self.as_str() == other }
}

#[cfg(feature = "dns")]
impl PartialEq<&str> for DnsName {
    fn eq(&self, other: &&str) -> bool { self.as_str() == *other }
}

#[cfg(feature = "dns")]
impl Host for DnsName {
    fn requires_proxy(&self) -> bool { false }
}

#[cfg(feature = "dns")]
impl FromStr for DnsName {
    type Err = InvalidDnsName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ascii = NonEmptyAscii::<U8MAX, AsciiGraphic>::try_from_str(s)?;
        let valid_labels = ascii.as_str().split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !valid_labels {
            return Err(InvalidDnsName::Malformed(s.to_owned()));
        }
        Ok(Self(ascii))
    }
}

#[cfg(feature = "dns")]
impl_try_from_stringly_standard!(DnsName);
#[cfg(feature = "dns")]
impl_into_stringly_standard!(DnsName);

/// An Internet host name which can be resolved by standard OS means (and thus
/// accepted by `std::net` methods via use of [`std::net::ToSocketAddrs`] trait,
/// when combined with a port address).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Display, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[display(inner)]
#[cfg(feature = "dns")]
pub enum InetHost {
    /// IP name, including both IPv4 and IPv6 variants.
    #[from]
    #[from(Ipv4Addr)]
    #[from(Ipv6Addr)]
    Ip(IpAddr),

    /// Validated DNS-based host name.
    #[from]
    Dns(DnsName),
}

#[cfg(feature = "dns")]
impl Host for InetHost {
    fn requires_proxy(&self) -> bool { false }
}

#[cfg(feature = "dns")]
impl Localhost for InetHost {
    fn localhost() -> Self { Self::Ip(Localhost::localhost()) }
}

#[cfg(feature = "dns")]
impl FromStr for InetHost {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match IpAddr::from_str(s) {
            Ok(addr) => Ok(Self::Ip(addr)),
            Err(_) => DnsName::from_str(s).map(Self::Dns).map_err(AddrParseError::from),
        }
    }
}

#[cfg(feature = "dns")]
impl_try_from_stringly_standard!(InetHost);
#[cfg(feature = "dns")]
impl_into_stringly_standard!(InetHost);

/// A host name covers multiple types which are not necessarily resolved by an
/// OS and may require additional name resolvers (like via SOCKS5 etc). The type
/// doesn't provide an information about the resolver; for that use
/// [`super::ProxiedHost`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Display, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[display(inner)]
#[non_exhaustive]
pub enum HostName {
    /// Standard IPv4 or IPv6 address.
    #[from]
    #[from(Ipv4Addr)]
    #[from(Ipv6Addr)]
    Ip(IpAddr),

    /// Validated Domain Name System (DNS) host name.
    #[cfg(feature = "dns")]
    #[from]
    Dns(DnsName),

    /// Tor v3 `.onion` hidden service address.
    #[cfg(feature = "tor")]
    #[from]
    Tor(super::tor::OnionAddrV3),

    /// I2P destination host address (`.i2p`, `.b32.i2p`, or `.alt` variants).
    #[cfg(feature = "i2p")]
    #[from]
    I2p(super::i2p::I2pAddr),

    /// Nym mixnet destination address.
    #[cfg(feature = "nym")]
    #[from]
    Nym(super::nym::NymAddr),
}

impl Host for HostName {
    fn requires_proxy(&self) -> bool {
        match self {
            HostName::Ip(_) => false,
            #[cfg(feature = "dns")]
            HostName::Dns(_) => false,
            #[allow(unreachable_patterns)]
            _ => true,
        }
    }
}

impl Localhost for HostName {
    fn localhost() -> Self { Self::Ip(Localhost::localhost()) }
}

#[cfg(feature = "dns")]
impl From<InetHost> for HostName {
    fn from(host: InetHost) -> Self {
        match host {
            InetHost::Ip(ip) => HostName::Ip(ip),
            InetHost::Dns(dns) => HostName::Dns(dns),
        }
    }
}

impl FromStr for HostName {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = IpAddr::from_str(s) {
            return Ok(Self::Ip(addr));
        }
        #[cfg(feature = "tor")]
        if s.ends_with(".onion") {
            return super::tor::OnionAddrV3::from_str(s)
                .map(Self::Tor)
                .map_err(AddrParseError::from);
        }
        #[cfg(feature = "i2p")]
        if super::i2p::ends_with_suffix(s) {
            return super::i2p::I2pAddr::from_str(s).map(Self::I2p).map_err(AddrParseError::from);
        }

        // TODO: Support Nym
        #[cfg(feature = "dns")]
        {
            DnsName::from_str(s).map(Self::Dns).map_err(AddrParseError::from)
        }
        #[cfg(not(feature = "dns"))]
        {
            Err(AddrParseError::UnknownAddressFormat)
        }
    }
}

impl_try_from_stringly_standard!(HostName);
impl_into_stringly_standard!(HostName);
