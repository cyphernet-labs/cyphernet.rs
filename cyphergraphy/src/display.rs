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

//! Binary-to-text encodings and parameterized display formatting for cryptographic types.

// TODO: Move to amplify crate

use std::fmt::Display;

use amplify::hex::ToHex;

/// Binary-to-text encoding schemes supported when formatting keys, signatures, and certificates.
#[derive(Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum Encoding {
    /// Lowercase hexadecimal (Base16) encoding without prefix.
    Base16,

    /// Unprefixed lowercase RFC 4648 Base32 encoding.
    #[cfg(feature = "multibase")]
    Base32,

    /// Unprefixed Bitcoin Base58 alphabet encoding.
    #[cfg(feature = "multibase")]
    Base58,

    /// Unprefixed standard Base64 encoding.
    #[cfg(feature = "multibase")]
    Base64,

    /// Self-describing Multibase encoding with base prefix character.
    #[cfg(feature = "multibase")]
    Multibase(multibase::Base),
}

impl Encoding {
    /// Encodes raw `data` bytes into a string using this [`Encoding`] scheme.
    pub fn encode(&self, data: &[u8]) -> String {
        #[cfg(feature = "multibase")]
        use multibase::{encode, Base};

        match self {
            Encoding::Base16 => data.to_hex(),

            #[cfg(feature = "multibase")]
            Encoding::Base32 => {
                let mut s: String = encode(Base::Base32Lower, data);
                s.remove(0);
                s
            }

            #[cfg(feature = "multibase")]
            Encoding::Base58 => {
                let mut s: String = encode(Base::Base58Btc, data);
                s.remove(0);
                s
            }

            #[cfg(feature = "multibase")]
            Encoding::Base64 => {
                let mut s: String = encode(Base::Base64, data);
                s.remove(0);
                s
            }

            #[cfg(feature = "multibase")]
            Encoding::Multibase(base) => encode(*base, data),
        }
    }
}

/// Trait for types that can be formatted into a [`Display`] representation parameterized by a
/// format specification `F` (such as [`Encoding`] or [`crate::CertFormat`]).
pub trait MultiDisplay<F> {
    /// Concrete [`Display`] output type produced by formatting.
    type Display: Display;

    /// Formats `self` using `F::default()`.
    fn display(&self) -> Self::Display
    where F: Default {
        self.display_fmt(&default!())
    }
    /// Formats `self` according to the provided format configuration `f`.
    fn display_fmt(&self, f: &F) -> Self::Display;
}
