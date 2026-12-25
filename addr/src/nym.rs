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

//! Nym mixnet destination addresses.

use amplify::stringly::{impl_into_stringly_standard, impl_try_from_stringly_standard};
use amplify::Bytes32;

/// 32-byte Nym mixnet destination address.
#[derive(Wrapper, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug, Display, From)]
#[wrapper(Deref, AsSlice, Hex, FromStr)]
#[display(LowerHex)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize), serde(transparent))]
pub struct NymAddr(
    #[from]
    #[from([u8; 32])]
    Bytes32,
);

impl_try_from_stringly_standard!(NymAddr);
impl_into_stringly_standard!(NymAddr);

#[cfg(test)]
mod test {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::str::FromStr;

    use super::NymAddr;
    use crate::{Host, HostName, ProxiedHost};

    #[test]
    fn nym_requires_a_proxy_and_preserves_the_destination() {
        let addr = NymAddr::from([0x42; 32]);
        let host = HostName::from(addr);
        assert!(host.requires_proxy());
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080));
        let proxied = ProxiedHost::with_proxy(host, proxy);
        assert_eq!(proxied, ProxiedHost::Nym(addr, proxy));
        assert!(proxied.requires_proxy());
        assert_eq!(proxied.proxy(), Some(&proxy));

        let hex = addr.to_string();
        assert_eq!(hex.len(), 64);
        assert_eq!(NymAddr::from_str(&hex).unwrap(), addr);
        assert_eq!(NymAddr::try_from(hex.as_str()).unwrap(), addr);
        assert_eq!(String::from(addr), hex);
    }
}
