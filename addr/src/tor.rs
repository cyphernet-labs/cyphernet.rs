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

//! Tor version 3 `.onion` hidden service addresses.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use amplify::stringly::{impl_into_stringly_standard, impl_try_from_stringly_standard};
use amplify::Bytes32;
use base32::Alphabet;
use cypher::ed25519::PublicKey;
use cypher::{EcPk, EcPkInvalid};
use cypherhash::sha3_256;

const ALPHABET: Alphabet = Alphabet::RFC4648 { padding: false };
/// Length in bytes of a binary-encoded Tor v3 onion address (`32`-byte Ed25519 public key +
/// `2`-byte SHA3-256 checksum + `1`-byte version `0x03`).
pub const ONION_V3_RAW_LEN: usize = 35;

/// Tor version 3 `.onion` hidden service address backed by an Ed25519 public key and 2-byte
/// SHA3-256 checksum.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "String", try_from = "amplify::serde::DeserBorrowStr")
)]
pub struct OnionAddrV3 {
    pk: PublicKey,
    checksum: u16,
}

impl From<PublicKey> for OnionAddrV3 {
    fn from(pk: PublicKey) -> Self {
        const PREFIX: &[u8; 15] = b".onion checksum";
        let mut msg = [0u8; 15 + 32 + 1];
        msg[..15].copy_from_slice(PREFIX);
        msg[15..47].copy_from_slice(&pk[..]);
        msg[47] = 3;
        let hash = sha3_256(&msg);
        let checksum = u16::from_le_bytes([hash[0], hash[1]]);
        Self { pk, checksum }
    }
}

impl From<OnionAddrV3> for PublicKey {
    fn from(onion: OnionAddrV3) -> Self { onion.pk }
}

/// Errors occurring when decoding an [`OnionAddrV3`] from raw binary bytes.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[display(doc_comments)]
pub enum OnionAddrDecodeError {
    /// onion address has a version number {0} which is not supported.
    UnsupportedVersion(u8),

    /// onion address contains invalid public key.
    #[from(EcPkInvalid)]
    InvalidKey,

    /// onion address contains invalid checksum.
    InvalidChecksum,
}

impl OnionAddrV3 {
    /// Returns the Ed25519 [`PublicKey`] encoded in this onion address.
    pub const fn public_key(&self) -> PublicKey { self.pk }

    /// Extracts the underlying Ed25519 [`PublicKey`] encoded in this onion address.
    pub const fn into_public_key(self) -> PublicKey { self.pk }

    /// Decodes a 35-byte binary Tor v3 onion address (`pubkey || checksum || 0x03`), verifying the
    /// version byte, public key, and SHA3-256 checksum.
    pub fn from_raw_bytes(bytes: [u8; ONION_V3_RAW_LEN]) -> Result<Self, OnionAddrDecodeError> {
        let version = bytes[ONION_V3_RAW_LEN - 1];
        if version != 3 {
            return Err(OnionAddrDecodeError::UnsupportedVersion(version));
        }

        let pk_bytes = Bytes32::from_slice_checked(&bytes[..32]);
        let pk = PublicKey::from_pk_compressed(pk_bytes)?;
        let checksum = u16::from_le_bytes([bytes[32], bytes[33]]);
        let addr = OnionAddrV3::from(pk);

        if addr.checksum != checksum {
            return Err(OnionAddrDecodeError::InvalidChecksum);
        }

        Ok(addr)
    }

    /// Encodes this [`OnionAddrV3`] into its canonical 35-byte binary layout (`pubkey || checksum
    /// || 0x03`).
    pub fn into_raw_bytes(self) -> [u8; ONION_V3_RAW_LEN] {
        let mut data = [0u8; ONION_V3_RAW_LEN];
        data[..32].copy_from_slice(self.pk.as_slice());
        data[32..34].copy_from_slice(&self.checksum.to_le_bytes());
        data[ONION_V3_RAW_LEN - 1] = 3;
        data
    }

    /// Returns the 16-bit truncated SHA3-256 checksum embedded in this onion address.
    pub const fn checksum(self) -> u16 { self.checksum }
}

/// Errors occurring when parsing an [`OnionAddrV3`] from a `<base32>.onion` string.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[display(doc_comments)]
pub enum OnionAddrParseError {
    /// onion address {0} doesn't end with `.onion` suffix.
    NoSuffix(String),

    /// onion address {0} has an invalid base32 encoding.
    InvalidBase32(String),

    /// onion address {0} has an invalid length.
    InvalidLen(String),

    /// version {1} encoded in address {0} doesn't match V3.
    VersionMismatch(String, u8),

    /// onion address {addr} has an invalid checksum {found} instead of {expected}.
    InvalidChecksum {
        /// Checksum computed from the public key and version byte.
        expected: u16,
        /// Checksum encoded in the parsed onion address.
        found: u16,
        /// Original onion address string that failed validation.
        addr: String,
    },

    /// address contains invalid public key
    #[from(EcPkInvalid)]
    InvalidKey,
}

impl FromStr for OnionAddrV3 {
    type Err = OnionAddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let stripped =
            s.strip_suffix(".onion").ok_or_else(|| OnionAddrParseError::NoSuffix(s.to_owned()))?;
        // The 35-byte v3 input fills exactly 56 Base32 symbols, with no padding.
        if stripped.len() != ONION_V3_RAW_LEN * 8 / 5 {
            return Err(OnionAddrParseError::InvalidLen(s.to_owned()));
        }
        let data = base32::decode(ALPHABET, stripped)
            .filter(|data| data.len() == ONION_V3_RAW_LEN && !stripped.contains('='))
            .ok_or_else(|| OnionAddrParseError::InvalidBase32(s.to_owned()))?;
        let ver = data[ONION_V3_RAW_LEN - 1];
        if ver != 3 {
            return Err(OnionAddrParseError::VersionMismatch(s.to_owned(), ver));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[..32]);
        let pk = OnionAddrV3::from(PublicKey::from_pk_compressed(key.into())?);
        let checksum = u16::from_le_bytes([data[32], data[33]]);
        if pk.checksum != checksum {
            return Err(OnionAddrParseError::InvalidChecksum {
                expected: pk.checksum,
                found: checksum,
                addr: s.to_owned(),
            });
        }
        Ok(pk)
    }
}

impl Display for OnionAddrV3 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut b32 = base32::encode(ALPHABET, &self.into_raw_bytes());
        if !f.alternate() {
            b32 = b32.to_lowercase();
        }
        write!(f, "{}.onion", b32)
    }
}

impl_try_from_stringly_standard!(OnionAddrV3);
impl_into_stringly_standard!(OnionAddrV3);

#[cfg(test)]
mod test {
    use amplify::hex::ToHex;

    use super::*;

    const ONION: &str = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";

    #[test]
    fn tor_spec_onionaddress_examples() {
        // All three examples from the Tor rendezvous specification, [ONIONADDRESS].
        // https://spec.torproject.org/rend-spec/encoding-onion-addresses.html
        for (name, key, checksum) in [
            (
                "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
                "79bcc625184b05194975c28b66b66b0469f7f6556fb1ac3189a79b40dda32f1f",
                0x4721,
            ),
            (
                "sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
                "93f6ad7b54b6391d2b78147a0b2e808e143780de07f1bda6ee7f052d2e9da67b",
                0x1229,
            ),
            (
                "xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion",
                "b8391d2003bb3bd285b035ac8eb30c80c4e2a29bb7a2f0ce0df8743c37ec3593",
                0x27ee,
            ),
        ] {
            let addr = name.parse::<OnionAddrV3>().unwrap();
            assert_eq!(addr.into_public_key().as_slice().to_hex(), key);
            assert_eq!(addr.checksum(), checksum);
            assert_eq!(addr.to_string(), name);
        }
    }

    #[test]
    fn v3_requires_exactly_56_base32_characters() {
        let extra = ONION.replace(".onion", "a.onion");
        assert!(matches!(extra.parse::<OnionAddrV3>(), Err(OnionAddrParseError::InvalidLen(_))));
        for padded in [ONION.replacen('a', "=", 1), ONION.replace("d.onion", "=.onion")] {
            assert!(matches!(
                padded.parse::<OnionAddrV3>(),
                Err(OnionAddrParseError::InvalidBase32(_))
            ));
        }
    }

    #[test]
    fn display_from_str() {
        let onion = OnionAddrV3::try_from(ONION.to_owned()).unwrap();
        let uppercase = format!("{onion:#}");
        assert_eq!(uppercase, format!("{}.onion", ONION.trim_end_matches(".onion").to_uppercase()));
        assert_eq!(uppercase.parse::<OnionAddrV3>().unwrap(), onion);
        assert_eq!(String::from(onion), ONION);
    }

    #[test]
    fn binary_code() {
        let onion = ONION.parse::<OnionAddrV3>().unwrap();
        let key = onion.into_public_key();
        assert_eq!(key, PublicKey::from(onion));
        assert_eq!(
            key.as_slice().to_hex(),
            "adadec040be047f9658668b11a504f3155001f231a37f54c4476c07fb4cc139e"
        );
        assert_eq!(OnionAddrV3::from(key), onion);
        assert_eq!(onion.checksum(), 0xe3d7);
        let raw = onion.into_raw_bytes();
        assert_eq!(&raw[..32], key.as_slice());
        assert_eq!(&raw[32..], &[0xd7, 0xe3, 3]);
        assert_eq!(OnionAddrV3::from_raw_bytes(raw), Ok(onion));
    }

    #[test]
    fn text_errors_retain_the_input() {
        use OnionAddrParseError::*;

        for (input, error) in
            [("abc", NoSuffix("abc".to_owned())), ("abc.onion", InvalidLen("abc.onion".to_owned()))]
        {
            assert_eq!(input.parse::<OnionAddrV3>(), Err(error));
        }
        let invalid = ONION.replacen('a', "0", 1);
        assert_eq!(invalid.parse::<OnionAddrV3>(), Err(InvalidBase32(invalid)));
    }

    #[test]
    fn binary_and_text_decoders_check_version_and_checksum() {
        let onion = ONION.parse::<OnionAddrV3>().unwrap();
        let mut raw = onion.into_raw_bytes();
        raw[34] = 2;
        assert_eq!(
            OnionAddrV3::from_raw_bytes(raw),
            Err(OnionAddrDecodeError::UnsupportedVersion(2))
        );
        let name = format!("{}.onion", base32::encode(ALPHABET, &raw));
        assert_eq!(name.parse::<OnionAddrV3>(), Err(OnionAddrParseError::VersionMismatch(name, 2)));

        raw[34] = 3;
        raw[32] ^= 1;
        assert_eq!(OnionAddrV3::from_raw_bytes(raw), Err(OnionAddrDecodeError::InvalidChecksum));
        let name = format!("{}.onion", base32::encode(ALPHABET, &raw));
        assert_eq!(
            name.parse::<OnionAddrV3>(),
            Err(OnionAddrParseError::InvalidChecksum {
                expected: onion.checksum(),
                found: onion.checksum() ^ 1,
                addr: name,
            })
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_validates_onion_strings() {
        use serde::de::value::{Error, StrDeserializer};
        use serde::Deserialize;

        let decode = |s| OnionAddrV3::deserialize(StrDeserializer::<Error>::new(s));
        assert_eq!(decode(ONION).unwrap(), ONION.parse().unwrap());
        assert!(decode("abc.onion").is_err());
    }
}
