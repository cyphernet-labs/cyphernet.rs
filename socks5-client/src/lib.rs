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

use std::io;

use cypheraddr::{Host, HostName, NetAddr};
pub use error::ServerError;

use crate::encoding::{Encoding, EncodingError, DOMAIN, IPV4, IPV6};

/// Errors produced by the [`Socks5`] client handshake state machine.
#[derive(Debug, Display, Error, From)]
#[display(inner)]
pub enum Error {
    /// SOCKS5 server rejected the connection request with an error reply code.
    #[from]
    Server(ServerError),
    /// Wire-level address or protocol encoding/decoding error.
    #[from]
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
#[derive(Debug)]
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
        match self {
            Socks5::Initial(addr, false) if !addr.requires_proxy() => {
                *self = Socks5::Active(addr.clone());
                Ok(vec![])
            }
            Socks5::Initial(addr, _) => {
                debug_assert!(input.is_empty());
                let out = vec![0x05, 0x01, 0x00];
                *self = Socks5::Connected(addr.clone());
                Ok(out)
            }
            Socks5::Connected(addr) => {
                debug_assert_eq!(input.len(), 2);
                if input[0] != 0x05 {
                    *self = Socks5::Failed(Error::VersionNotSupported(input[0]));
                    return Err(Error::VersionNotSupported(input[0]));
                }
                if input[1] != 0x00 {
                    *self = Socks5::Failed(Error::AuthRequired);
                    return Err(Error::AuthRequired);
                }

                let mut out = vec![0x05, 0x01, 0x00];
                addr.encode(&mut out)?;
                *self = Socks5::Awaiting;
                Ok(out)
            }
            Socks5::Awaiting => {
                debug_assert_eq!(input.len(), 5);
                if input[0] != 0x05 {
                    *self = Socks5::Failed(Error::VersionNotSupported(input[0]));
                    return Err(Error::VersionNotSupported(input[0]));
                }
                if input[1] != 0x00 {
                    let err = ServerError::from(input[1]);
                    *self = Socks5::Rejected(err, input[3], input[4]);
                } else {
                    *self = Socks5::Reading(input[3], input[4]);
                }
                Ok(vec![])
            }
            Socks5::Reading(code1, code2) => {
                let mut vec = Vec::with_capacity(input.len() + 2);
                vec.extend_from_slice(&[*code1, *code2]);
                vec.extend_from_slice(input);
                let mut cursor = io::Cursor::new(vec);
                let addr = NetAddr::<HostName>::decode(&mut cursor)?;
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
                *len as usize + 1
            }
            Socks5::Reading(_, _) | Socks5::Rejected(_, _, _) => 1,
            Socks5::Active(_) | Socks5::Failed(_) => 0,
        }
    }
}
