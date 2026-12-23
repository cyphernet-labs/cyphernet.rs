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

#[cfg(test)]
mod test {
    use super::*;

    #[derive(Default)]
    struct DefaultHexFormat;

    struct SampleBytes(Vec<u8>);

    impl MultiDisplay<DefaultHexFormat> for SampleBytes {
        type Display = String;

        fn display_fmt(&self, _: &DefaultHexFormat) -> Self::Display {
            Encoding::Base16.encode(&self.0)
        }
    }

    #[test]
    fn base16_encoding_and_multi_display_default() {
        assert_eq!(Encoding::Base16.encode(&[]), "");
        assert_eq!(Encoding::Base16.encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(Encoding::Base16.encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");

        let enc = Encoding::Base16;
        assert_eq!(enc.clone(), Encoding::Base16);
        assert_eq!(format!("{enc:?}"), "Base16");

        let sample = SampleBytes(vec![0xca, 0xfe]);
        assert_eq!(sample.display(), "cafe");
        assert_eq!(sample.display_fmt(&DefaultHexFormat), "cafe");
    }

    #[cfg(feature = "multibase")]
    #[test]
    fn rfc4648_section_10_vectors() {
        // The crate's unprefixed encodings use lowercase hex and Base32 without padding.
        for (input, hex, b32, b64) in [
            ("", "", "", ""),
            ("f", "66", "MY======", "Zg=="),
            ("fo", "666F", "MZXQ====", "Zm8="),
            ("foo", "666F6F", "MZXW6===", "Zm9v"),
            ("foob", "666F6F62", "MZXW6YQ=", "Zm9vYg=="),
            ("fooba", "666F6F6261", "MZXW6YTB", "Zm9vYmE="),
            ("foobar", "666F6F626172", "MZXW6YTBOI======", "Zm9vYmFy"),
        ] {
            let bytes = input.as_bytes();
            assert_eq!(Encoding::Base16.encode(bytes), hex.to_ascii_lowercase());
            assert_eq!(
                Encoding::Base32.encode(bytes),
                b32.trim_end_matches('=').to_ascii_lowercase()
            );
            assert_eq!(Encoding::Base64.encode(bytes), b64.trim_end_matches('='));
        }
    }

    #[cfg(feature = "multibase")]
    #[test]
    fn multibase_reference_vectors() {
        use multibase::Base;

        // Multiformats multibase tests, basic and leading-zero examples.
        for (base, expected) in [
            (Base::Base16Lower, "f796573206d616e692021"),
            (Base::Base32Lower, "bpfsxgidnmfxgsibb"),
            (Base::Base58Btc, "z7paNL19xttacUY"),
            (Base::Base64, "meWVzIG1hbmkgIQ"),
        ] {
            assert_eq!(Encoding::Multibase(base).encode(b"yes mani !"), expected);
        }
        assert_eq!(Encoding::Base58.encode(b"\x00yes mani !"), "17paNL19xttacUY");
        assert_eq!(Encoding::Base58.encode(b"\x00\x00yes mani !"), "117paNL19xttacUY");
    }

    #[cfg(feature = "multibase")]
    #[test]
    fn multibase_encodings_strip_or_preserve_prefix() {
        use multibase::Base;

        let data = b"hello cyphernet";

        assert_eq!(Encoding::Base32.encode(&[]), "");
        assert_eq!(Encoding::Base58.encode(&[]), "");
        assert_eq!(Encoding::Base64.encode(&[]), "");

        assert_eq!(Encoding::Base32.encode(b"foo"), "mzxw6");
        assert_eq!(Encoding::Base58.encode(b"hello"), "Cn8eVZg");
        assert_eq!(Encoding::Base64.encode(b"light work."), "bGlnaHQgd29yay4");

        let b32 = Encoding::Base32.encode(data);
        let mb32 = Encoding::Multibase(Base::Base32Lower).encode(data);
        assert_eq!(mb32, format!("b{b32}"));
        assert_eq!(multibase::decode(&mb32).unwrap(), (Base::Base32Lower, data.to_vec()));

        let b58 = Encoding::Base58.encode(data);
        let mb58 = Encoding::Multibase(Base::Base58Btc).encode(data);
        assert_eq!(mb58, format!("z{b58}"));
        assert_eq!(multibase::decode(&mb58).unwrap(), (Base::Base58Btc, data.to_vec()));

        let b64 = Encoding::Base64.encode(data);
        let mb64 = Encoding::Multibase(Base::Base64).encode(data);
        assert_eq!(mb64, format!("m{b64}"));
        assert_eq!(multibase::decode(&mb64).unwrap(), (Base::Base64, data.to_vec()));

        let mb16 = Encoding::Multibase(Base::Base16Lower).encode(data);
        assert_eq!(mb16, format!("f{}", Encoding::Base16.encode(data)));
    }
}
