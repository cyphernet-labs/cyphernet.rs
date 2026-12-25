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

use amplify::ascii::AsciiGraphic;
use amplify::confined::{ConfinedBlob, NonEmptyAscii, U8MAX};
use amplify::num::u3;
use amplify::stringly::{impl_into_stringly_standard, impl_try_from_stringly_standard};
use amplify::{Bytes, Bytes32};
use base32;

const SUFFIX_I2P: &str = ".i2p";
const SUFFIX_I2P_ALT: &str = ".i2p.alt";

/// Checks if the given string ends with a valid I2P address suffix (case-insensitively),
/// and thus could be considered for parsing as an I2P address.
pub fn ends_with_suffix(s: &str) -> bool {
    let tail = if s.len() > SUFFIX_I2P_ALT.len() {
        let start = s.len() - SUFFIX_I2P_ALT.len();
        if s.is_char_boundary(start) {
            &s[start..]
        } else {
            return false;
        }
    } else {
        s
    };
    tail.eq_ignore_ascii_case(SUFFIX_I2P_ALT)
        || (tail.len() >= SUFFIX_I2P.len()
            && s.is_char_boundary(s.len() - SUFFIX_I2P.len())
            && s[s.len() - SUFFIX_I2P.len()..].eq_ignore_ascii_case(SUFFIX_I2P))
}

const SUFFIX_B32_I2P: &str = ".b32.i2p";
const SUFFIX_B32_I2P_ALT: &str = ".b32.i2p.alt";

const ALPHABET: base32::Alphabet = base32::Alphabet::RFC4648 { padding: false };

/// Byte length of a standard I2P Base32 SHA-256 destination digest.
pub const B32_LEN_BYTES: usize = 32;
const B32_LEN_CHARS: usize = 52;

/// Byte length of the header/checksum prefix in an extended Base32 I2P address.
pub const EXT_B32_CHECKSUM_BYTES: usize = 3;
/// Maximum public-key payload length in bytes in an extended Base32 I2P address
/// (`RSA_SHA512_4096`).
pub const EXT_B32_MAX_PAYLOAD_BYTES: usize = 512;
const EXT_B32_MIN_LEN_BYTES: usize = B32_LEN_BYTES + EXT_B32_CHECKSUM_BYTES;
const EXT_B32_MIN_LEN_CHARS: usize = 56;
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
    let Ok(flags) = u3::try_from(checksum[0] ^ crc[0]) else {
        return false;
    };
    if flags.to_u8() & EXT_B32_FLAG_TWO_BYTE_SIGTYPE != 0 {
        return false;
    }
    let pubkey_sigtype = checksum[1] ^ crc[1];
    let blinded_sigtype = checksum[2] ^ crc[2];
    let Some(expected_len) = sigtype_pubkey_len(pubkey_sigtype) else {
        return false;
    };
    sigtype_pubkey_len(blinded_sigtype).is_some() && payload.len() == expected_len
}

fn is_valid_i2p_name_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// An I2P address, with support for [Base32 Names], [Naming Rules], and the [.i2p.alt Domain].
///
/// The main purpose of this implementation is to reliably detect and validate I2P addresses,
/// differentiating them from other types of addresses, such as Tor onion addresses or regular
/// domain names. Note that legacy raw Base64 destination strings (`516..=616` chars without an
/// `.i2p` suffix) are not parsed as [`I2pAddr`].
///
/// [.i2p.alt Domain]: https://i2p.net/docs/overview/naming/#i2palt-domain
/// [Base32 Names]: https://i2p.net/docs/overview/naming/#base32-names
/// [Naming Rules]: https://i2p.net/docs/overview/naming/#naming-rules
#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "String", try_from = "amplify::serde::DeserBorrowStr")
)]
pub enum I2pAddr {
    /// Standard 52-character Base32 I2P destination address (`*.b32.i2p` or `*.b32.i2p.alt`).
    Base32 {
        /// 32-byte SHA-256 digest of the I2P destination.
        digest: Bytes32,
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
    /// Extended Base32 I2P address (`*.b32.i2p` or `*.b32.i2p.alt` with >= 56 Base32 characters).
    ExtendedBase32 {
        /// 3-byte header/checksum prefix of the extended Base32 address.
        checksum: Bytes<EXT_B32_CHECKSUM_BYTES>,
        /// Confined (`32..=512` byte) decoded public-key payload of the extended Base32 address.
        payload: ConfinedBlob<B32_LEN_BYTES, EXT_B32_MAX_PAYLOAD_BYTES>,
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
    /// Human-readable I2P address book name (`*.i2p` or `*.i2p.alt`).
    Name {
        /// Validated lowercase ASCII host prefix preceding `.i2p` or `.i2p.alt`.
        name: NonEmptyAscii<U8MAX, AsciiGraphic>,
        /// Whether the address uses the RFC 9476 `.i2p.alt` domain suffix.
        alt: bool,
    },
}

/// Errors occurring when parsing an [`I2pAddr`] from a string.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error)]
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

    /// I2P address book name {0} violates I2P naming rules.
    InvalidName(String),
}

impl I2pAddr {
    fn try_from_b32(stripped: &str, alt: bool) -> Result<Self, I2pAddrParseError> {
        let min_bytes = match stripped.len() {
            B32_LEN_CHARS => B32_LEN_BYTES,
            EXT_B32_MIN_LEN_CHARS.. => EXT_B32_MIN_LEN_BYTES,
            _ => return Err(I2pAddrParseError::InvalidLen(stripped.to_owned())),
        };
        let decoded = base32::decode(ALPHABET, stripped)
            .ok_or_else(|| I2pAddrParseError::InvalidBase32(stripped.to_owned()))?;
        if decoded.len() < min_bytes {
            Err(I2pAddrParseError::InvalidLen(stripped.to_owned()))
        } else if !base32::encode(ALPHABET, &decoded).eq_ignore_ascii_case(stripped) {
            // The decoder accepts embedded padding and discards unused bits (RFC 4648 §3.5).
            Err(I2pAddrParseError::InvalidBase32(stripped.to_owned()))
        } else if let Ok(digest) = Bytes32::from_slice(&decoded) {
            Ok(Self::Base32 { digest, alt })
        } else {
            let (checksum, payload) = decoded.split_at(EXT_B32_CHECKSUM_BYTES);
            let checksum = Bytes::<EXT_B32_CHECKSUM_BYTES>::from_slice_checked(checksum);
            if !verify_ext_b32_checksum(checksum.to_byte_array(), payload) {
                return Err(I2pAddrParseError::InvalidChecksum(stripped.to_owned()));
            }
            let payload = ConfinedBlob::try_from_slice(payload)
                .map_err(|_| I2pAddrParseError::InvalidLen(stripped.to_owned()))?;
            Ok(Self::ExtendedBase32 {
                checksum,
                payload,
                alt,
            })
        }
    }

    fn try_from_name(stripped: &str, full: &str, alt: bool) -> Result<Self, I2pAddrParseError> {
        if full.len() > U8MAX {
            return Err(I2pAddrParseError::InvalidLen(full.to_owned()));
        }
        if stripped.is_empty() || !stripped.split('.').all(is_valid_i2p_name_label) {
            return Err(I2pAddrParseError::InvalidName(full.to_owned()));
        }
        let lower = stripped.to_ascii_lowercase();
        let name = NonEmptyAscii::<U8MAX, AsciiGraphic>::try_from_str(&lower)
            .map_err(|_| I2pAddrParseError::InvalidName(full.to_owned()))?;
        Ok(Self::Name { name, alt })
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
            Self::Name { name, .. } => name.as_str().to_owned(),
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
        fn strip_ascii_suffix_ignore_case<'a>(input: &'a str, suffix: &str) -> Option<&'a str> {
            let split = input.len().checked_sub(suffix.len())?;
            if input.is_char_boundary(split) && input[split..].eq_ignore_ascii_case(suffix) {
                Some(&input[..split])
            } else {
                None
            }
        }

        if let Some(stripped) = strip_ascii_suffix_ignore_case(s, SUFFIX_B32_I2P) {
            Self::try_from_b32(stripped, false)
        } else if let Some(stripped) = strip_ascii_suffix_ignore_case(s, SUFFIX_B32_I2P_ALT) {
            Self::try_from_b32(stripped, true)
        } else if let Some(stripped) = strip_ascii_suffix_ignore_case(s, SUFFIX_I2P) {
            Self::try_from_name(stripped, s, false)
        } else if let Some(stripped) = strip_ascii_suffix_ignore_case(s, SUFFIX_I2P_ALT) {
            Self::try_from_name(stripped, s, true)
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

impl_try_from_stringly_standard!(I2pAddr);
impl_into_stringly_standard!(I2pAddr);

#[cfg(test)]
mod test {
    use amplify::hex::FromHex;

    use super::*;

    #[test]
    fn i2p_naming_spec_base32_examples() {
        // https://i2p.net/en/docs/overview/naming/#base32-names
        let name = "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p";
        let digest =
            Bytes32::from_hex("a2894dabaec08c0051a481a6dac88b64f98232ae42d4b6fd2fa81952dfe36a87")
                .unwrap();
        let addr = I2pAddr::Base32 { digest, alt: false };
        assert_eq!(name.parse::<I2pAddr>().unwrap(), addr);
        assert_eq!(addr.to_string(), name);

        // Independent fixture for "Extended Base32 Names" with flags 6 and sigtypes 7 and 11.
        // The RFC 8032 test 1 public key has CRC-32 0x3fa206b2 (Python zlib.crc32).
        let name = "wqa2tv22taayfmikw7kux7wtzfsaooqo4fzphwvgems26aq2nd3qoui2.b32.i2p";
        let payload = ConfinedBlob::from_hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let addr = I2pAddr::ExtendedBase32 {
            checksum: Bytes::from_array([0xb4, 0x01, 0xa9]),
            payload,
            alt: false,
        };
        assert_eq!(name.parse::<I2pAddr>().unwrap(), addr);
        assert_eq!(addr.to_string(), name);
    }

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
            // Malformed I2P address-book names violating I2P Naming Rules.
            ".i2p",
            "a..b.i2p",
            "-leading.i2p",
            "trailing-.i2p.alt",
            "bad space.i2p",
            "evil@host.i2p",
        ] {
            assert!(I2pAddr::from_str(raw).is_err());
        }
    }

    #[test]
    fn base32_names_preserve_the_suffix_and_normalize_case() {
        for alt in [false, true] {
            let suffix = if alt { ".b32.i2p.alt" } else { ".b32.i2p" };
            let name = format!("{}{suffix}", "A".repeat(52));
            assert!(ends_with_suffix(&name));
            let addr = I2pAddr::try_from(name.clone()).unwrap();
            assert_eq!(addr, I2pAddr::Base32 {
                digest: Bytes32::zero(),
                alt
            });
            assert_eq!(String::from(addr), name.to_lowercase());
        }
        assert_eq!(I2pAddr::from_str("STATS.I2P").unwrap().to_string(), "stats.i2p");
        assert!(!ends_with_suffix("example.i2p.example"));
        assert_eq!(
            I2pAddr::try_from("example".to_owned()),
            Err(I2pAddrParseError::NoSuffix("example".to_owned()))
        );
    }

    #[test]
    fn base32_rejects_invalid_characters_and_short_decoded_data() {
        for len in [52, 56] {
            let invalid = "0".repeat(len);
            assert_eq!(
                format!("{invalid}.b32.i2p").parse::<I2pAddr>(),
                Err(I2pAddrParseError::InvalidBase32(invalid))
            );
            // Padding occupies a character but leaves the decoded address one byte short.
            let padded = "a".repeat(len - 1) + "=";
            assert_eq!(
                format!("{padded}.b32.i2p.alt").parse::<I2pAddr>(),
                Err(I2pAddrParseError::InvalidLen(padded))
            );
        }
    }

    #[test]
    fn standard_base32_rejects_embedded_padding_and_nonzero_unused_bits() {
        // The last symbol of a 256-bit digest carries one data bit (RFC 4648 §§3.5, 6).
        let prefix = "a".repeat(51);
        for invalid in [format!("={prefix}"), format!("{prefix}b"), format!("{prefix}r")] {
            assert_eq!(
                format!("{invalid}.b32.i2p").parse::<I2pAddr>(),
                Err(I2pAddrParseError::InvalidBase32(invalid))
            );
        }
    }

    fn encode_ext_b32(
        flags: u8,
        pubkey_sigtype: u8,
        blinded_sigtype: u8,
        payload: &[u8],
    ) -> String {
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
    fn extended_base32_checks_the_key_length_for_each_signature_type() {
        let key_lengths = [128, 64, 96, 132, 256, 384, 512, 32, 32, 64, 128, 32];
        for (sigtype, len) in key_lengths.into_iter().enumerate() {
            let encode = |size| encode_ext_b32(0, sigtype as u8, 11, &vec![0x42; size]);
            let addr = encode(len);
            assert_eq!(addr.parse::<I2pAddr>().unwrap().to_string(), addr);
            assert!(matches!(
                encode(len + 1).parse::<I2pAddr>(),
                Err(I2pAddrParseError::InvalidChecksum(_))
            ));
        }
    }

    #[test]
    fn extended_base32_requires_zero_unused_bits() {
        // A three-byte header and a 64-byte key leave four unused bits in the last symbol.
        let name = encode_ext_b32(0, 1, 1, &[0; 64]);
        let prefix = name.strip_suffix("a.b32.i2p").unwrap();
        let noncanonical = format!("{prefix}b.b32.i2p");
        assert!(matches!(
            noncanonical.parse::<I2pAddr>(),
            Err(I2pAddrParseError::InvalidBase32(_))
        ));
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
        assert!(matches!(I2pAddr::from_str(corrupted), Err(I2pAddrParseError::InvalidChecksum(_))));

        // Reserved flag bits set.
        let bad_flags = encode_ext_b32(0x08, 7, 11, &key32);
        assert!(matches!(
            I2pAddr::from_str(&bad_flags),
            Err(I2pAddrParseError::InvalidChecksum(_))
        ));

        // Two-byte sigtype flag set (unsupported).
        let two_byte = encode_ext_b32(0x01, 7, 11, &key32);
        assert!(matches!(I2pAddr::from_str(&two_byte), Err(I2pAddrParseError::InvalidChecksum(_))));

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
        assert!(matches!(I2pAddr::from_str(&bad_len), Err(I2pAddrParseError::InvalidChecksum(_))));
    }
}
