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

//! Minimalistic pure-Rust SANS-IO SOCKS5 client state machine.
//!
//! The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet)
//! and is used to establish outbound TCP connections over SOCKS5 proxies,
//! including Tor, I2P, and Nym mixnet gateways as well as proxied IP/DNS
//! targets.
//!
//! ## State machine workflow
//!
//! [`Socks5`] decouples SOCKS5 wire framing from socket I/O so it can be driven
//! by blocking `std::net::TcpStream`, non-blocking `mio`/`popol` reactors, or
//! async runtimes alike:
//! 1. Construct a session with [`Socks5::with`], passing the target `NetAddr<HostName>` and whether
//!    proxying should be forced even for direct IP/DNS addresses.
//! 2. Loop while not in [`Socks5::Active`]: read [`Socks5::next_read_len`] bytes from the proxy
//!    socket, pass them into [`Socks5::advance`], and write any returned bytes to the proxy socket.
//!
//! ## Feature flags
//!
//! - `dns`: enables proxying of DNS domain names (`HostName::Dns`).
//! - `tor`: enables proxying of Tor v3 `.onion` addresses (`HostName::Tor`).
//! - `i2p`: enables proxying of I2P `.i2p` addresses (`HostName::I2p`).
//! - `nym`: enables proxying of Nym mixnet addresses (`HostName::Nym`).
//!
//! ## Example
//!
//! ```
//! use std::net::{IpAddr, Ipv4Addr};
//!
//! use cypheraddr::{HostName, NetAddr};
//! use socks5_client::Socks5;
//!
//! let target = NetAddr::new(HostName::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), 80);
//! let mut socks = Socks5::with(target, true);
//!
//! // Step 1: send SOCKS5 greeting (VER=5, NMETHODS=1, NO_AUTH=0)
//! assert_eq!(socks.next_read_len(), 0);
//! let greeting = socks.advance(&[]).unwrap();
//! assert_eq!(greeting, vec![0x05, 0x01, 0x00]);
//!
//! // Step 2: feed server method selection (VER=5, METHOD=0) and send CONNECT request
//! assert_eq!(socks.next_read_len(), 2);
//! let connect_req = socks.advance(&[0x05, 0x00]).unwrap();
//! assert_eq!(&connect_req[..4], &[0x05, 0x01, 0x00, 0x01]);
//!
//! // Step 3: feed first 5 bytes of server reply (VER=5, REP=0, RSV=0, ATYP=IPV4, first IP byte)
//! assert_eq!(socks.next_read_len(), 5);
//! assert!(socks.advance(&[0x05, 0x00, 0x00, 0x01, 127]).unwrap().is_empty());
//!
//! // Step 4: feed remaining 5 bytes of bound IPv4 + port (0.0.1 : 1080)
//! assert_eq!(socks.next_read_len(), 5);
//! assert!(socks.advance(&[0, 0, 1, 0x04, 0x38]).unwrap().is_empty());
//! assert!(matches!(socks, Socks5::Active(_)));
//! ```

#[macro_use]
extern crate amplify;

mod encoding;
mod error;

use amplify::confined_io::ConfinedWriter;
use amplify::io::traits::Write as _;
use amplify::io::Cursor;
use cypheraddr::{Host, HostName, NetAddr};
pub use encoding::{Encoding, EncodingError};
pub use error::ServerError;

use crate::encoding::{DOMAIN, IPV4, IPV6};

/// Minimum valid SOCKS5 `CONNECT` request or reply frame size in bytes (`VER, CMD, RSV, ATYP=3,
/// LEN=1, 1B host, 2B port`).
const MIN_SOCKS5_CONNECT_LEN: usize = 8;
/// Maximum valid SOCKS5 `CONNECT` request or reply frame size in bytes (`VER, CMD, RSV, ATYP=3,
/// LEN=255, 255B host, 2B port`).
const MAX_SOCKS5_FRAME_LEN: usize = 262;

/// Errors produced by the [`Socks5`] client handshake state machine.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum Error {
    /// SOCKS5 server rejected the connection request with an error reply code.
    #[from]
    #[display(inner)]
    Server(ServerError),
    /// Wire-level address or protocol encoding/decoding error.
    #[from]
    #[display(inner)]
    Encoding(EncodingError),

    /// invalid server reply
    InvalidReply,

    /// not supported SOCKS protocol version {0}
    VersionNotSupported(u8),

    /// server requires authentication with an unsupported method
    AuthRequired,

    /// SOCKS5 connection is established, the handshake is complete
    Completed,

    /// connection is closed due to a failure
    Closed,
}

/// SANS-IO state machine representing a client-side SOCKS5 `CONNECT` handshake.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum Socks5 {
    /// Initial state holding the destination address and `force_proxy` flag.
    Initial(NetAddr<HostName>, bool),
    /// Greeting sent; awaiting the 2-byte server authentication method selection before sending
    /// the `CONNECT` request for the stored destination address.
    Connected(NetAddr<HostName>),
    /// `CONNECT` request sent; awaiting the initial 5-byte server reply header.
    Awaiting,
    /// Server accepted the connection; reading the remaining bound address and port bytes using
    /// the stored `(atyp, first_byte)` prefix.
    Reading(u8, u8),
    /// Handshake succeeded (or was bypassed when `force_proxy` is `false` and the target does not
    /// require a proxy); holds the bound or target [`NetAddr<HostName>`].
    Active(NetAddr<HostName>),
    /// Server rejected the connection with [`ServerError`]; holds the error and the `(atyp,
    /// first_byte)` prefix of the trailing reply address.
    Rejected(ServerError, u8, u8),
    /// Handshake terminated due to a protocol or authentication [`enum@Error`].
    Failed(Error),
}

impl Socks5 {
    /// Creates a new [`Socks5`] handshake state machine targeting `addr`.
    ///
    /// When `force_proxy` is `false` and `addr.requires_proxy()` is `false`, the first call to
    /// [`Self::advance`] transitions immediately to [`Socks5::Active`] without emitting SOCKS5
    /// wire traffic.
    pub fn with(addr: impl Into<NetAddr<HostName>>, force_proxy: bool) -> Self {
        Self::Initial(addr.into(), force_proxy)
    }

    /// Advances the SOCKS5 handshake by feeding `input` bytes received from the proxy (of length
    /// [`Self::next_read_len`]) and returning any outgoing bytes to write to the proxy stream.
    ///
    /// # Errors
    ///
    /// Returns [`enum@Error`] if the server speaks an unsupported SOCKS version, requires
    /// authentication, sends a malformed address, or if the state machine has already completed
    /// ([`Error::Completed`]) or closed ([`Error::Closed`]).
    pub fn advance(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let expected_read_len = self.next_read_len();
        match self {
            Socks5::Initial(addr, false) if !addr.requires_proxy() => {
                if !input.is_empty() {
                    *self = Socks5::Failed(Error::InvalidReply);
                    return Err(Error::InvalidReply);
                }
                *self = Socks5::Active(addr.clone());
                Ok(vec![])
            }
            Socks5::Initial(addr, _) => {
                if !input.is_empty() {
                    *self = Socks5::Failed(Error::InvalidReply);
                    return Err(Error::InvalidReply);
                }
                let out = vec![0x05, 0x01, 0x00];
                *self = Socks5::Connected(addr.clone());
                Ok(out)
            }
            Socks5::Connected(addr) => {
                let &[ver, method] = input else {
                    *self = Socks5::Failed(Error::InvalidReply);
                    return Err(Error::InvalidReply);
                };
                if ver != 0x05 {
                    *self = Socks5::Failed(Error::VersionNotSupported(ver));
                    return Err(Error::VersionNotSupported(ver));
                }
                if method != 0x00 {
                    *self = Socks5::Failed(Error::AuthRequired);
                    return Err(Error::AuthRequired);
                }

                let mut writer =
                    ConfinedWriter::<Vec<u8>, MIN_SOCKS5_CONNECT_LEN, MAX_SOCKS5_FRAME_LEN>::vec();
                if let Err(err) = writer
                    .write_all(&[0x05, 0x01, 0x00])
                    .map_err(EncodingError::from)
                    .and_then(|()| addr.encode(&mut writer))
                {
                    let err = Error::from(err);
                    *self = Socks5::Failed(err.clone());
                    return Err(err);
                }
                let out = writer.try_release().map_err(|_| {
                    *self = Socks5::Failed(Error::InvalidReply);
                    Error::InvalidReply
                })?;
                *self = Socks5::Awaiting;
                Ok(out)
            }
            Socks5::Awaiting => {
                let &[ver, rep, rsv, atyp, first] = input else {
                    *self = Socks5::Failed(Error::InvalidReply);
                    return Err(Error::InvalidReply);
                };
                if ver != 0x05 {
                    *self = Socks5::Failed(Error::VersionNotSupported(ver));
                    return Err(Error::VersionNotSupported(ver));
                }
                if rsv != 0x00 {
                    let err = Error::Encoding(EncodingError::InvalidReserveByte);
                    *self = Socks5::Failed(err.clone());
                    return Err(err);
                }
                if rep != 0x00 {
                    let err = ServerError::from(rep);
                    *self = Socks5::Rejected(err, atyp, first);
                } else {
                    *self = Socks5::Reading(atyp, first);
                }
                Ok(vec![])
            }
            Socks5::Reading(code1, code2) => {
                if input.len() != expected_read_len {
                    *self = Socks5::Failed(Error::InvalidReply);
                    return Err(Error::InvalidReply);
                }
                let mut vec = Vec::with_capacity(input.len() + 2);
                vec.extend_from_slice(&[*code1, *code2]);
                vec.extend_from_slice(input);
                let mut cursor = Cursor::new(vec);
                let addr = match NetAddr::<HostName>::decode(&mut cursor) {
                    Ok(addr) if cursor.is_eof() => addr,
                    Ok(_) => {
                        *self = Socks5::Failed(Error::InvalidReply);
                        return Err(Error::InvalidReply);
                    }
                    Err(e) => {
                        let err = Error::from(e);
                        *self = Socks5::Failed(err.clone());
                        return Err(err);
                    }
                };
                *self = Socks5::Active(addr);
                Ok(vec![])
            }
            Socks5::Active(_) => Err(Error::Completed),
            Socks5::Rejected(_, _, _) | Socks5::Failed(_) => Err(Error::Closed),
        }
    }

    /// Returns the exact number of bytes that must be read from the proxy stream and supplied to
    /// the next [`Self::advance`] call (`0` when this side writes first or has finished).
    pub fn next_read_len(&self) -> usize {
        match self {
            Socks5::Initial(_, _) => 0,
            Socks5::Connected(_) => 2,
            Socks5::Awaiting => 5,
            Socks5::Reading(ty, _) | Socks5::Rejected(_, ty, _) if *ty == IPV4 => 5,
            Socks5::Reading(ty, _) | Socks5::Rejected(_, ty, _) if *ty == IPV6 => 17,
            Socks5::Reading(ty, len) | Socks5::Rejected(_, ty, len) if *ty == DOMAIN => {
                *len as usize + 2
            }
            Socks5::Reading(_, _) | Socks5::Rejected(_, _, _) => 1,
            Socks5::Active(_) | Socks5::Failed(_) => 0,
        }
    }
}

#[cfg(test)]
mod test {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn target_v4() -> NetAddr<HostName> {
        NetAddr::new(HostName::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))), 80)
    }

    fn target_v6() -> NetAddr<HostName> {
        NetAddr::new(HostName::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), 8080)
    }

    #[test]
    fn rfc1928_no_acceptable_methods_closes_the_session() {
        // Section 3 requires the client to close when the server selects method 0xff.
        let mut client = Socks5::with(target_v4(), true);
        assert_eq!(client.advance(&[]).unwrap(), [0x05, 0x01, 0x00]);
        assert!(matches!(client.advance(&[0x05, 0xff]), Err(Error::AuthRequired)));
        assert_eq!(client.next_read_len(), 0);
        assert!(matches!(client.advance(&[]), Err(Error::Closed)));
    }

    #[test]
    fn rfc1928_connect_reply_requires_zero_reserved_byte() {
        // Section 6 requires RSV = 0 on both success and error replies.
        for reply in [0x00, 0x05] {
            let mut client = Socks5::Awaiting;
            assert!(matches!(
                client.advance(&[0x05, reply, 0x01, 0x01, 127]),
                Err(Error::Encoding(EncodingError::InvalidReserveByte))
            ));
            assert_eq!(client.next_read_len(), 0);
            assert!(matches!(client.advance(&[]), Err(Error::Closed)));
        }
    }

    #[cfg(feature = "dns")]
    #[test]
    fn rfc1928_domain_length_counts_octets_and_excludes_the_port() {
        // Sections 4–6 specify a single length octet, no NUL terminator and a big-endian port.
        let name: cypheraddr::DnsName = "a".repeat(255).parse().unwrap();
        let target = NetAddr::new(HostName::Dns(name.clone()), 443);
        let mut client = Socks5::with(target.clone(), true);
        client.advance(&[]).unwrap();
        let request = client.advance(&[5, 0]).unwrap();
        assert_eq!(&request[..5], &[5, 1, 0, 3, 255]);
        assert_eq!(&request[5..260], name.as_bytes());
        assert_eq!(&request[260..], &[0x01, 0xbb]);
        client.advance(&[5, 0, 0, 3, 255]).unwrap();
        assert_eq!(client.next_read_len(), 257);
        client.advance(&request[5..]).unwrap();
        assert!(matches!(client, Socks5::Active(addr) if addr == target));
    }

    #[test]
    fn direct_bypass_when_proxy_not_required_or_forced() {
        let target = target_v4();
        let mut socks = Socks5::with(target.clone(), false);
        assert_eq!(socks.next_read_len(), 0);
        let out = socks.advance(&[]).unwrap();
        assert!(out.is_empty());
        assert!(matches!(&socks, Socks5::Active(addr) if addr == &target));
        assert_eq!(socks.next_read_len(), 0);
        assert!(matches!(socks.advance(&[]), Err(Error::Completed)));
    }

    #[test]
    fn socks5_connect_handshake_with_ipv4_and_ipv6_bound_replies() {
        // IPv4 target, IPv4 bound address in server reply.
        let mut socks = Socks5::with(target_v4(), true);
        assert_eq!(socks.next_read_len(), 0);
        assert_eq!(socks.advance(&[]).unwrap(), vec![0x05, 0x01, 0x00]);
        assert_eq!(socks.next_read_len(), 2);

        let req = socks.advance(&[0x05, 0x00]).unwrap();
        assert_eq!(req, vec![0x05, 0x01, 0x00, IPV4, 93, 184, 216, 34, 0x00, 0x50]);
        assert_eq!(socks.next_read_len(), 5);

        assert!(socks.advance(&[0x05, 0x00, 0x00, IPV4, 127]).unwrap().is_empty());
        assert_eq!(socks.next_read_len(), 5);
        assert!(socks.advance(&[0, 0, 1, 0x04, 0x38]).unwrap().is_empty());
        let expected_bound4 =
            NetAddr::new(HostName::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))), 1080);
        assert!(matches!(&socks, Socks5::Active(addr) if addr == &expected_bound4));
        assert_eq!(socks.next_read_len(), 0);
        assert!(matches!(socks.advance(&[]), Err(Error::Completed)));

        // IPv6 target, IPv6 bound address in server reply.
        let mut socks6 = Socks5::with(target_v6(), true);
        assert_eq!(socks6.advance(&[]).unwrap(), vec![0x05, 0x01, 0x00]);
        let req6 = socks6.advance(&[0x05, 0x00]).unwrap();
        assert_eq!(req6, [5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1f, 0x90,]);

        assert!(socks6.advance(&[0x05, 0x00, 0x00, IPV6, 0]).unwrap().is_empty());
        assert_eq!(socks6.next_read_len(), 17);
        let mut rest_v6 = [0u8; 17];
        rest_v6[14] = 1; // ::1
        rest_v6[15] = 0x23;
        rest_v6[16] = 0x5A; // port 9050
        assert!(socks6.advance(&rest_v6).unwrap().is_empty());
        let expected_bound6 = NetAddr::new(HostName::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), 9050);
        assert!(matches!(&socks6, Socks5::Active(addr) if addr == &expected_bound6));
    }

    #[cfg(feature = "dns")]
    #[test]
    fn socks5_connect_with_domain_bound_reply() {
        let target = NetAddr::new(HostName::Dns("example.com".parse().unwrap()), 443);
        let mut socks = Socks5::with(target, true);
        let _ = socks.advance(&[]).unwrap();
        let req = socks.advance(&[0x05, 0x00]).unwrap();
        assert_eq!(&req[..5], &[0x05, 0x01, 0x00, DOMAIN, 11]);

        let domain = b"proxy.local";
        assert!(socks.advance(&[0x05, 0x00, 0x00, DOMAIN, domain.len() as u8]).unwrap().is_empty());
        assert_eq!(socks.next_read_len(), domain.len() + 2);
        let mut rest = domain.to_vec();
        rest.extend_from_slice(&1080u16.to_be_bytes());
        assert_eq!(rest.len(), socks.next_read_len());
        assert!(socks.advance(&rest).unwrap().is_empty());
        let expected_bound = NetAddr::new(HostName::Dns("proxy.local".parse().unwrap()), 1080);
        assert_eq!(socks, Socks5::Active(expected_bound));
    }

    #[test]
    fn socks5_version_auth_server_rejection_and_unknown_atyp_errors() {
        // 1. Unsupported version in greeting reply.
        let mut s = Socks5::with(target_v4(), true);
        let _ = s.advance(&[]).unwrap();
        assert!(matches!(s.advance(&[0x04, 0x00]), Err(Error::VersionNotSupported(4))));
        assert!(matches!(s, Socks5::Failed(Error::VersionNotSupported(4))));
        assert_eq!(s.next_read_len(), 0);
        assert!(matches!(s.advance(&[]), Err(Error::Closed)));

        // 2. Authentication required by server.
        let mut s = Socks5::with(target_v4(), true);
        let _ = s.advance(&[]).unwrap();
        assert!(matches!(s.advance(&[0x05, 0x02]), Err(Error::AuthRequired)));
        assert_eq!(s.next_read_len(), 0);
        assert!(matches!(s.advance(&[]), Err(Error::Closed)));

        // 3. Unsupported version in CONNECT reply.
        let mut s = Socks5::with(target_v4(), true);
        let _ = s.advance(&[]).unwrap();
        let _ = s.advance(&[0x05, 0x00]).unwrap();
        assert!(matches!(
            s.advance(&[0x04, 0x00, 0x00, IPV4, 127]),
            Err(Error::VersionNotSupported(4))
        ));
        assert_eq!(s.next_read_len(), 0);
        assert!(matches!(s.advance(&[]), Err(Error::Closed)));

        // 4. Server rejection across all ATYP branches (IPV4, IPV6, DOMAIN, unknown).
        for (rep, expected_err, atyp, b0, expected_next_len) in [
            (0x05u8, ServerError::ConnectionRefused, IPV4, 127u8, 5usize),
            (0xF0u8, ServerError::HsDescNotFound, IPV6, 0u8, 17usize),
            (0xF6u8, ServerError::HsBadAddress, DOMAIN, 10u8, 12usize),
            (0x01u8, ServerError::GeneralFailure, 0x99u8, 0u8, 1usize),
        ] {
            let mut s = Socks5::with(target_v4(), true);
            let _ = s.advance(&[]).unwrap();
            let _ = s.advance(&[0x05, 0x00]).unwrap();
            assert!(s.advance(&[0x05, rep, 0x00, atyp, b0]).unwrap().is_empty());
            assert!(
                matches!(s, Socks5::Rejected(err, a, b) if err == expected_err && a == atyp && b == b0)
            );
            assert_eq!(s.next_read_len(), expected_next_len);
            assert!(matches!(s.advance(&[]), Err(Error::Closed)));
        }

        // 5. Unknown ATYP on accepted reply transitions to Reading(_, _) with next_read_len == 1,
        // and fails decoding with EncodingError::UnknownHostCode while closing the state machine.
        let mut s = Socks5::with(target_v4(), true);
        let _ = s.advance(&[]).unwrap();
        let _ = s.advance(&[0x05, 0x00]).unwrap();
        assert!(s.advance(&[0x05, 0x00, 0x00, 0x77, 0x00]).unwrap().is_empty());
        assert_eq!(s.next_read_len(), 1);
        assert_eq!(s.advance(&[0x00]), Err(Error::Encoding(EncodingError::UnknownHostCode(0x77))));
        assert_eq!(s.next_read_len(), 0);
        assert_eq!(s.advance(&[]), Err(Error::Closed));

        // 6. Malformed/truncated slice lengths in every state return Error::InvalidReply instead
        // of panicking in release builds, and transition the state machine to Failed.
        let mut s_init = Socks5::with(target_v4(), true);
        assert_eq!(s_init.advance(&[0x05]), Err(Error::InvalidReply));
        assert_eq!(s_init, Socks5::Failed(Error::InvalidReply));
        assert_eq!(s_init.advance(&[]), Err(Error::Closed));

        let mut s_bypass = Socks5::with(target_v4(), false);
        assert_eq!(s_bypass.advance(&[0x05]), Err(Error::InvalidReply));
        assert_eq!(s_bypass, Socks5::Failed(Error::InvalidReply));

        for bad_greeting in [&[][..], &[0x05][..], &[0x05, 0x00, 0x00][..]] {
            let mut s_conn = Socks5::with(target_v4(), true);
            s_conn.advance(&[]).unwrap();
            assert_eq!(s_conn.advance(bad_greeting), Err(Error::InvalidReply));
            assert_eq!(s_conn, Socks5::Failed(Error::InvalidReply));
        }

        for bad_hdr in [&[][..], &[0x05, 0x00, 0x00][..], &[0x05, 0x00, 0x00, IPV4, 127, 0][..]] {
            let mut s_await = Socks5::Awaiting;
            assert_eq!(s_await.advance(bad_hdr), Err(Error::InvalidReply));
            assert_eq!(s_await, Socks5::Failed(Error::InvalidReply));
        }

        for bad_tail in [&[0, 0, 1, 0x04][..], &[0, 0, 1, 0x04, 0x38, 0x99][..]] {
            let mut s_read = Socks5::Reading(IPV4, 127);
            assert_eq!(s_read.advance(bad_tail), Err(Error::InvalidReply));
            assert_eq!(s_read, Socks5::Failed(Error::InvalidReply));
        }

        // 7. Error Display and From conversions.
        assert_eq!(
            Error::from(ServerError::HostUnreachable).to_string(),
            ServerError::HostUnreachable.to_string()
        );
        assert_eq!(
            Error::from(EncodingError::AddrNotSupported).to_string(),
            EncodingError::AddrNotSupported.to_string()
        );
        assert_eq!(Error::InvalidReply.to_string(), "invalid server reply");
        assert_eq!(
            Error::VersionNotSupported(4).to_string(),
            "not supported SOCKS protocol version 4"
        );
        assert!(!Error::AuthRequired.to_string().is_empty());
        assert!(!Error::Completed.to_string().is_empty());
        assert!(!Error::Closed.to_string().is_empty());
        assert!(!format!("{s:?}").is_empty());
    }

    #[cfg(feature = "tor")]
    #[test]
    fn onion_target_uses_proxy_without_force_flag() {
        let onion: NetAddr<HostName> =
            "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:9735".parse().unwrap();
        let mut socks = Socks5::with(onion, false);
        assert_eq!(socks.advance(&[]).unwrap(), vec![0x05, 0x01, 0x00]);
        let req = socks.advance(&[0x05, 0x00]).unwrap();
        assert_eq!(&req[..4], &[0x05, 0x01, 0x00, DOMAIN]);
    }
}
