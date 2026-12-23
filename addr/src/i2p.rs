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

//! I2P network destination addresses (`.i2p`, `.b32.i2p`, and `.i2p.alt`).

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use base32;

const SUFFIX_I2P: &str = ".i2p";
const SUFFIX_I2P_ALT: &str = ".i2p.alt";

/// Checks if the given string ends with a valid I2P address suffix,
/// and thus could be considered for parsing as an I2P address.
pub fn ends_with_suffix(s: &str) -> bool { s.ends_with(SUFFIX_I2P) || s.ends_with(SUFFIX_I2P_ALT) }

const SUFFIX_B32_I2P: &str = ".b32.i2p";
const SUFFIX_B32_I2P_ALT: &str = ".b32.i2p.alt";

const ALPHABET: base32::Alphabet = base32::Alphabet::RFC4648 { padding: false };

const B32_LEN_BYTES: usize = 32;
const B32_LEN_CHARS: usize = 52;

const EXT_B32_CHECKSUM_BYTES: usize = 3;
const EXT_B32_MIN_LEN_BYTES: usize = B32_LEN_BYTES + EXT_B32_CHECKSUM_BYTES;
const EXT_B32_MIN_LEN_CHARS: usize = 56;
const EXT_B32_FLAGS_MASK: u8 = 0b0000_0111;
const EXT_B32_FLAG_TWO_BYTE_SIGTYPE: u8 = 0b0000_0001;

const fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

const fn sigtype_pubkey_len(sigtype: u8) -> Option<usize> {
    match sigtype {
        0 => Some(128),  // DSA_SHA1
        1 => Some(64),   // ECDSA_SHA256_P256
        2 => Some(96),   // ECDSA_SHA384_P384
        3 => Some(132),  // ECDSA_SHA512_P521
        4 => Some(256),  // RSA_SHA256_2048
        5 => Some(384),  // RSA_SHA384_3072
        6 => Some(512),  // RSA_SHA512_4096
        7 => Some(32),   // EdDSA_SHA512_Ed25519
        8 => Some(32),   // EdDSA_SHA512_Ed25519ph
        9 => Some(64),   // Reserved GOST R 34.10-2012-256
        10 => Some(128), // Reserved GOST R 34.10-2012-512
        11 => Some(32),  // RedDSA_SHA512_Ed25519
        _ => None,
    }
}

fn verify_ext_b32_checksum(checksum: [u8; EXT_B32_CHECKSUM_BYTES], payload: &[u8]) -> bool {
    let crc = crc32(payload).to_le_bytes();
    let flags = checksum[0] ^ crc[0];
    if flags & !EXT_B32_FLAGS_MASK != 0 || flags & EXT_B32_FLAG_TWO_BYTE_SIGTYPE != 0 {
        return false;
    }
    let pubkey_sigtype = checksum[1] ^ crc[1];
    let blinded_sigtype = checksum[2] ^ crc[2];
    let Some(expected_len) = sigtype_pubkey_len(pubkey_sigtype) else {
        return false;
    };
    sigtype_pubkey_len(blinded_sigtype).is_some() && payload.len() == expected_len
}

/// An I2P address, with support for [Base32 Names] and the [.i2p.alt Domain].
///
/// The main purpose of this implementation is to reliably detect I2P addresses,
/// and differentiate them from other types of addresses, such as Tor onion
/// addresses or regular domain names. It is not intended to be fully compliant
/// with I2P. The following limitations are known:
///
///   1. Base64 names are not parsed/validated. In particular, this implementation does not check
///      whether their length is within bounds (between 516 and 616 bytes).
///   2. [Naming Rules] are not checked. In particular, this implementation does not exclude
///      malformed names, such as those containing "..".
///
/// If these limitations are addressed in the future, some invalid addresses
/// might not be accepted in future versions.
///
/// [.i2p.alt Domain]: https://i2p.net/docs/overview/naming/#i2palt-domain
/// [Base32 Names]: https://i2p.net/docs/overview/naming/#base32-names
/// [Naming Rules]: https://i2p.net/docs/overview/naming/#naming-rules
#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum I2pAddr {
    /// Standard 52-character Base32 I2P destination address (`*.b32.i2p` or `*.b32.i2p.alt`).
    Base32 {
        /// 32-byte SHA-256 digest of the I2P destination.
        digest: [u8; B32_LEN_BYTES],
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
    /// Extended Base32 I2P address (`*.b32.i2p` or `*.b32.i2p.alt` with >= 56 Base32 characters).
    ExtendedBase32 {
        /// 3-byte header/checksum prefix of the extended Base32 address.
        checksum: [u8; EXT_B32_CHECKSUM_BYTES],
        /// Remaining decoded bytes of the extended Base32 address payload.
        payload: Vec<u8>,
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
    /// Human-readable I2P address book name (`*.i2p` or `*.i2p.alt`).
    Name {
        /// Host label preceding `.i2p` or `.i2p.alt`.
        name: String,
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
}

/// Errors occurring when parsing an [`I2pAddr`] from a string.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[display(doc_comments)]
#[non_exhaustive]
pub enum I2pAddrParseError {
    /// I2P address {0} does not end with known I2P suffix.
    NoSuffix(String),

    /// I2P address {0} is not valid Base32.
    InvalidBase32(String),

    /// I2P address {0} has an invalid length.
    InvalidLen(String),

    /// I2P address {0} has an invalid checksum.
    InvalidChecksum(String),
}

impl I2pAddr {
    fn try_from_b32(stripped: &str, alt: bool) -> Result<Self, I2pAddrParseError> {
        if stripped.len() == B32_LEN_CHARS {
            let Some(digest) = base32::decode(ALPHABET, stripped) else {
                return Err(I2pAddrParseError::InvalidBase32(stripped.to_owned()));
            };
            if digest.len() != B32_LEN_BYTES {
                return Err(I2pAddrParseError::InvalidLen(stripped.to_owned()));
            }
            match digest.try_into() {
                Ok(digest) => Ok(Self::Base32 { digest, alt }),
                Err(_) => unreachable!("digest length is checked"),
            }
        } else if stripped.len() >= EXT_B32_MIN_LEN_CHARS {
            let Some(decoded) = base32::decode(ALPHABET, stripped) else {
                return Err(I2pAddrParseError::InvalidBase32(stripped.to_owned()));
            };
            if decoded.len() < EXT_B32_MIN_LEN_BYTES {
                return Err(I2pAddrParseError::InvalidLen(stripped.to_owned()));
            }
            let (checksum, payload) = decoded.split_at(EXT_B32_CHECKSUM_BYTES);
            let checksum: [u8; EXT_B32_CHECKSUM_BYTES] = checksum
                .try_into()
                .unwrap_or_else(|_| unreachable!("checksum length is guaranteed by split_at"));

            if !verify_ext_b32_checksum(checksum, payload) {
                return Err(I2pAddrParseError::InvalidChecksum(stripped.to_owned()));
            }

            Ok(Self::ExtendedBase32 {
                checksum,
                payload: payload.to_vec(),
                alt,
            })
        } else {
            Err(I2pAddrParseError::InvalidLen(stripped.to_owned()))
        }
    }

    fn prefix(&self) -> String {
        match self {
            Self::Base32 { digest, .. } => {
                base32::encode(ALPHABET, digest.as_slice()).to_lowercase()
            }
            Self::ExtendedBase32 {
                checksum, payload, ..
            } => base32::encode(ALPHABET, &[checksum.as_slice(), payload.as_slice()].concat())
                .to_lowercase(),
            Self::Name { name, .. } => name.clone(),
        }
    }

    fn suffix(&self) -> &'static str {
        match self {
            Self::Base32 { alt, .. } | Self::ExtendedBase32 { alt, .. } => {
                if *alt {
                    SUFFIX_B32_I2P_ALT
                } else {
                    SUFFIX_B32_I2P
                }
            }
            Self::Name { alt, .. } => {
                if *alt {
                    SUFFIX_I2P_ALT
                } else {
                    SUFFIX_I2P
                }
            }
        }
    }
}

impl FromStr for I2pAddr {
    type Err = I2pAddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(stripped) = s.strip_suffix(SUFFIX_B32_I2P) {
            Self::try_from_b32(stripped, false)
        } else if let Some(stripped) = s.strip_suffix(SUFFIX_B32_I2P_ALT) {
            Self::try_from_b32(stripped, true)
        } else if let Some(stripped) = s.strip_suffix(SUFFIX_I2P) {
            Ok(Self::Name {
                name: stripped.to_owned(),
                alt: false,
            })
        } else if let Some(stripped) = s.strip_suffix(SUFFIX_I2P_ALT) {
            Ok(Self::Name {
                name: stripped.to_owned(),
                alt: true,
            })
        } else {
            Err(I2pAddrParseError::NoSuffix(s.to_owned()))
        }
    }
}

impl Display for I2pAddr {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.prefix(), self.suffix())
    }
}

impl From<I2pAddr> for String {
    fn from(addr: I2pAddr) -> Self { addr.to_string() }
}

impl TryFrom<String> for I2pAddr {
    type Error = I2pAddrParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> { Self::from_str(&s) }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn roundtrip() {
        for raw in [
            // https://pablo.rauzy.name/outreach/2600/how-to-run-an-i2p-hidden-service.txt
            "khpazz3f747z5zet72s6g3dccw53bfdqyhxt5da4sv7ouve5veuq.b32.i2p",
            // https://i2p.net/docs/overview/naming/
            "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p",
            "i2p-projekt.i2p",
            // https://github.com/PurpleI2P/i2pd_docs_en/blob/838f712527ae0c58c03f419c1fa31f16d52152bb/docs/tutorials/Filesharing/qBittorrent.md?plain=1#L20
            "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p",
            // https://www.reddit.com/r/i2p/comments/njm1d6/comment/gzf05kx/
            "lhxgk47niirkle3zb35fyq2iyzgvpmzydjqbirzcjng3lookrmmxalzz.b32.i2p",
        ] {
            assert_eq!(raw, I2pAddr::from_str(raw).unwrap().to_string());

            let raw = raw.to_owned() + ".alt";
            assert_eq!(raw, I2pAddr::from_str(&raw).unwrap().to_string());
        }
    }

    #[test]
    fn invalid() {
        for raw in [
            // No suffix.
            "khpazz3f747z5zet72s6g3dccw53bfdqyhxt5da4sv7ouve5veuq",
            // Invalid length.
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.b32.i2p",
        ] {
            assert!(I2pAddr::from_str(raw).is_err());
        }
    }

    fn encode_ext_b32(flags: u8, pubkey_sigtype: u8, blinded_sigtype: u8, payload: &[u8]) -> String {
        let crc = crc32(payload).to_le_bytes();
        let mut raw = Vec::with_capacity(EXT_B32_CHECKSUM_BYTES + payload.len());
        raw.extend_from_slice(&[flags ^ crc[0], pubkey_sigtype ^ crc[1], blinded_sigtype ^ crc[2]]);
        raw.extend_from_slice(payload);
        format!("{}.b32.i2p", base32::encode(ALPHABET, &raw).to_lowercase())
    }

    #[test]
    fn ext_b32_crc32() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn ext_b32_checksum() {
        let key32 = [0x42u8; 32];
        // Valid flag combinations: none, secret, per-client auth, both.
        for flags in [0x00, 0x02, 0x04, 0x06] {
            let addr = encode_ext_b32(flags, 7, 11, &key32);
            assert_eq!(addr, I2pAddr::from_str(&addr).unwrap().to_string());
        }

        // Valid non-32-byte key type (ECDSA P-256 = 64 bytes).
        let key64 = [0x24u8; 64];
        let p256_addr = encode_ext_b32(0x00, 1, 1, &key64);
        assert_eq!(p256_addr, I2pAddr::from_str(&p256_addr).unwrap().to_string());

        // Single character flip in known valid extended b32 address.
        let corrupted = "lhxgk47niirkle3zb35fyq2iyzgvpmzydjqbirzcjng3lookrmmxalzy.b32.i2p";
        assert!(matches!(
            I2pAddr::from_str(corrupted),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));

        // Reserved flag bits set.
        let bad_flags = encode_ext_b32(0x08, 7, 11, &key32);
        assert!(matches!(
            I2pAddr::from_str(&bad_flags),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));

        // Two-byte sigtype flag set (unsupported).
        let two_byte = encode_ext_b32(0x01, 7, 11, &key32);
        assert!(matches!(
            I2pAddr::from_str(&two_byte),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));

        // Unknown sigtypes.
        let bad_pubkey_sig = encode_ext_b32(0x00, 99, 11, &key32);
        assert!(matches!(
            I2pAddr::from_str(&bad_pubkey_sig),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));
        let bad_blinded_sig = encode_ext_b32(0x00, 7, 99, &key32);
        assert!(matches!(
            I2pAddr::from_str(&bad_blinded_sig),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));

        // Payload length mismatch for sigtype.
        let bad_len = encode_ext_b32(0x00, 1, 1, &key32);
        assert!(matches!(
            I2pAddr::from_str(&bad_len),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));
    }
}
