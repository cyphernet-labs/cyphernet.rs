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

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

/// 32-byte Nym mixnet destination address.
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct NymAddr([u8; 32]);

impl FromStr for NymAddr {
    type Err = ();

    fn from_str(_s: &str) -> Result<Self, Self::Err> { todo!() }
}

impl Display for NymAddr {
    fn fmt(&self, _f: &mut Formatter<'_>) -> fmt::Result { todo!() }
}

#[cfg(test)]
mod test {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::NymAddr;
    use crate::{Host, HostName, ProxiedHost};

    #[test]
    fn nym_requires_a_proxy_and_preserves_the_destination() {
        let addr = NymAddr([0x42; 32]);
        let host = HostName::from(addr);
        assert!(host.requires_proxy());
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 1080));
        let proxied = ProxiedHost::with_proxy(host, proxy);
        assert_eq!(proxied, ProxiedHost::Nym(addr, proxy));
        assert!(proxied.requires_proxy());
        assert_eq!(proxied.proxy(), Some(&proxy));
    }
}
