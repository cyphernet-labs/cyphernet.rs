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

//! Edwards25519 curve keys and EdDSA algorithm implementation for Ed25519 scheme.

use std::cmp::Ordering;
use std::fmt;
use std::ops::Deref;

use amplify::{Bytes32, Bytes64};

use crate::display::{Encoding, MultiDisplay};
use crate::{
    ct_eq, EcPk, EcPkInvalid, EcSig, EcSigInvalid, EcSign, EcSk, EcSkInvalid, EcVerifyError,
};

// ============================================================================
// ec25519 keys

impl MultiDisplay<Encoding> for ec25519::PublicKey {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(self.as_slice()) }
}

impl EcPk for ec25519::PublicKey {
    const COMPRESSED_LEN: usize = 32;
    const CURVE_NAME: &'static str = "Edwards25519";
    type Compressed = Bytes32;

    fn base_point() -> Self {
        ec25519::PublicKey::new([
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ])
    }

    fn to_pk_compressed(&self) -> Self::Compressed { Bytes32::from_byte_array(*self.deref()) }

    fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
        Ok(ec25519::PublicKey::new(pk.to_byte_array()))
    }

    fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
        Bytes32::from_slice(slice).map_err(|_| EcPkInvalid {}).and_then(Self::from_pk_compressed)
    }
}

impl EcSk for ec25519::SecretKey {
    type Pk = ec25519::PublicKey;

    fn generate_keypair() -> (Self, Self::Pk)
    where Self: Sized {
        let pair = ec25519::KeyPair::generate();
        (pair.sk, pair.pk)
    }

    fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> { Ok(self.public_key()) }
}

// ============================================================================
// Key newtypes

/// Edwards25519 public key used for Ed25519 EdDSA signature verification.
#[derive(Wrapper, Copy, Clone, PartialEq, Eq, Hash, Debug, From)]
#[wrapper(Deref)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "String", try_from = "amplify::serde::DeserBorrowStr")
)]
pub struct PublicKey(#[from] ec25519::PublicKey);

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> Ordering { self.0.as_ref().cmp(other.0.as_ref()) }
}

impl EcPk for PublicKey {
    const COMPRESSED_LEN: usize = 32;
    const CURVE_NAME: &'static str = "Edwards25519";
    type Compressed = Bytes32;

    fn base_point() -> Self { Self(ec25519::PublicKey::base_point()) }

    fn to_pk_compressed(&self) -> Self::Compressed { self.0.to_pk_compressed() }

    fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
        ec25519::PublicKey::from_pk_compressed(pk).map(Self)
    }

    fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
        ec25519::PublicKey::from_pk_compressed_slice(slice).map(Self)
    }
}

impl MultiDisplay<Encoding> for PublicKey {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> Self::Display { self.0.display_fmt(f) }
}

/// Edwards25519 secret key used for Ed25519 EdDSA signing.
///
/// Equality is evaluated in constant time and [`fmt::Debug`] output is redacted so key material
/// cannot leak into logs.
#[derive(Wrapper, Clone, From)]
#[wrapper(Deref)]
pub struct PrivateKey(#[from] ec25519::SecretKey);

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool { ct_eq(self.0.as_slice(), other.0.as_slice()) }
}

impl Eq for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

impl EcSk for PrivateKey {
    type Pk = PublicKey;

    fn generate_keypair() -> (Self, Self::Pk)
    where Self: Sized {
        let (sk, pk) = ec25519::SecretKey::generate_keypair();
        (sk.into(), pk.into())
    }

    fn to_pk(&self) -> Result<PublicKey, EcSkInvalid> { self.0.to_pk().map(PublicKey::from) }
}

// ============================================================================
// EdDSA

impl EcSign for ec25519::SecretKey {
    type Sig = ec25519::Signature;

    fn sign(&self, msg: impl AsRef<[u8]>) -> ec25519::Signature { self.sign(msg, None) }
}

impl MultiDisplay<Encoding> for ec25519::Signature {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(self.as_slice()) }
}

impl EcSig for ec25519::Signature {
    const COMPRESSED_LEN: usize = 64;

    type Pk = ec25519::PublicKey;
    type Compressed = Bytes64;

    fn to_sig_compressed(&self) -> Self::Compressed { Bytes64::from_byte_array(*self.deref()) }

    fn from_sig_compressed(sig: Self::Compressed) -> Result<Self, EcSigInvalid> {
        Ok(Self::new(sig.to_byte_array()))
    }

    fn from_sig_compressed_slice(slice: &[u8]) -> Result<Self, EcSigInvalid> {
        Bytes64::from_slice(slice).map_err(|_| EcSigInvalid {}).and_then(Self::from_sig_compressed)
    }

    fn verify(&self, pk: &Self::Pk, msg: impl AsRef<[u8]>) -> Result<(), EcVerifyError> {
        pk.verify(msg, self).map_err(EcVerifyError::from)
    }
}

/// Cryptographic signature.
#[derive(Wrapper, Copy, Clone, PartialEq, Eq, Hash, Debug, From)]
#[wrapper(Deref, AsSlice)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(into = "String", try_from = "amplify::serde::DeserBorrowStr")
)]
pub struct Signature(#[from] ec25519::Signature);

impl MultiDisplay<Encoding> for Signature {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> Self::Display { self.0.display_fmt(f) }
}

impl EcSig for Signature {
    const COMPRESSED_LEN: usize = 64;
    type Pk = PublicKey;
    type Compressed = Bytes64;

    fn to_sig_compressed(&self) -> Self::Compressed { self.0.to_sig_compressed() }

    fn from_sig_compressed(sig: Self::Compressed) -> Result<Self, EcSigInvalid> {
        ec25519::Signature::from_sig_compressed(sig).map(Self)
    }

    fn from_sig_compressed_slice(slice: &[u8]) -> Result<Self, EcSigInvalid> {
        ec25519::Signature::from_sig_compressed_slice(slice).map(Self)
    }

    fn verify(&self, pk: &Self::Pk, msg: impl AsRef<[u8]>) -> Result<(), EcVerifyError> {
        self.0.verify(pk, msg)
    }
}

impl EcSign for PrivateKey {
    type Sig = Signature;

    fn sign(&self, msg: impl AsRef<[u8]>) -> Signature { Signature(self.0.sign(msg, None)) }
}

// ============================================================================
// Display and from string

#[cfg(feature = "multibase")]
mod human_readable {
    use std::fmt::{self, Display, Formatter};
    use std::str::FromStr;

    use amplify::stringly::{impl_into_stringly_standard, impl_try_from_stringly_standard};

    use super::*;
    use crate::EcSerError;

    impl PublicKey {
        /// Multicodec key type for Ed25519 keys.
        pub const MULTICODEC_TYPE: [u8; 2] = [0xED, 0x1];

        /// Encode public key in human-readable format.
        ///
        /// We use the format specified by the DID `key` method, which is described as:
        ///
        /// `did:key:MULTIBASE(base58-btc, MULTICODEC(public-key-type, raw-public-key-bytes))`
        pub fn to_human_readable(&self) -> String {
            let mut buf = [0; 2 + ec25519::PublicKey::BYTES];
            buf[..2].copy_from_slice(&Self::MULTICODEC_TYPE);
            buf[2..].copy_from_slice(self.0.deref());

            multibase::encode(multibase::Base::Base58Btc, buf)
        }
    }

    impl Display for PublicKey {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            f.write_str(&self.to_human_readable())
        }
    }

    impl FromStr for PublicKey {
        type Err = EcSerError;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            let (_, bytes) = multibase::decode(s)?;

            if let Some(bytes) = bytes.strip_prefix(&Self::MULTICODEC_TYPE) {
                let key = ec25519::PublicKey::from_slice(bytes)?;

                Ok(Self(key))
            } else {
                Err(EcSerError::DataEncoding(s!("unrecognized multicode type")))
            }
        }
    }

    impl_try_from_stringly_standard!(PublicKey);
    impl_into_stringly_standard!(PublicKey);

    impl Display for Signature {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            let base = multibase::Base::Base58Btc;
            write!(f, "{}", multibase::encode(base, self.0))
        }
    }

    impl FromStr for Signature {
        type Err = EcSerError;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            let (_, bytes) = multibase::decode(s)?;
            let sig = ec25519::Signature::from_slice(bytes.as_slice())?;

            Ok(Self(sig))
        }
    }

    impl_try_from_stringly_standard!(Signature);
    impl_into_stringly_standard!(Signature);
}

#[cfg(feature = "pem")]
mod pem_der {
    use super::*;

    impl PublicKey {
        /// Parses an Ed25519 [`PublicKey`] from a PEM-encoded string.
        pub fn from_pem(pem: &str) -> Result<Self, ec25519::Error> {
            ec25519::PublicKey::from_pem(pem).map(Self)
        }

        /// Parses an Ed25519 [`PublicKey`] from DER-encoded bytes.
        pub fn from_der(der: &[u8]) -> Result<Self, ec25519::Error> {
            ec25519::PublicKey::from_der(der).map(Self::from)
        }

        /// Encodes this Ed25519 [`PublicKey`] as a PEM string.
        pub fn to_pem(&self) -> String { self.0.to_pem() }
    }

    impl PrivateKey {
        /// Parses an Ed25519 [`PrivateKey`] from a PEM-encoded string.
        pub fn from_pem(pem: &str) -> Result<Self, ec25519::Error> {
            ec25519::SecretKey::from_pem(pem).map(Self::from)
        }

        /// Parses an Ed25519 [`PrivateKey`] from DER-encoded bytes.
        pub fn from_der(der: &[u8]) -> Result<Self, ec25519::Error> {
            ec25519::SecretKey::from_der(der).map(Self::from)
        }

        /// Encodes this Ed25519 [`PrivateKey`] as a PEM string.
        pub fn to_pem(&self) -> String { self.0.to_pem() }
    }
}

#[cfg(test)]
mod test {
    use amplify::hex::ToHex;

    use super::*;
    use crate::CertFormat;

    #[test]
    fn ed25519_keys_signing_verification_and_ordering() {
        assert_eq!(PublicKey::COMPRESSED_LEN, 32);
        assert_eq!(PublicKey::CURVE_NAME, "Edwards25519");
        assert_eq!(ec25519::PublicKey::COMPRESSED_LEN, 32);
        assert_eq!(ec25519::PublicKey::CURVE_NAME, "Edwards25519");
        assert_eq!(Signature::COMPRESSED_LEN, 64);
        assert_eq!(ec25519::Signature::COMPRESSED_LEN, 64);

        let bp = PublicKey::base_point();
        assert_eq!(
            bp.to_pk_compressed().as_slice().to_hex(),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );
        assert_eq!(PublicKey::from_pk_compressed(bp.to_pk_compressed()).unwrap(), bp);
        assert_eq!(PublicKey::from_pk_compressed_slice(bp.as_slice()).unwrap(), bp);
        assert_eq!(PublicKey::from_pk_compressed_slice(&[0u8; 31]), Err(EcPkInvalid {}));
        assert_eq!(PublicKey::from_pk_compressed_slice(&[0u8; 33]), Err(EcPkInvalid {}));

        // Raw ec25519 traits and newtype wrappers.
        let (raw_sk, raw_pk) = ec25519::SecretKey::generate_keypair();
        assert_eq!(raw_sk.to_pk().unwrap(), raw_pk);
        let raw_sig = EcSign::sign(&raw_sk, b"cyphernet");
        assert_eq!(raw_sig.verify(&raw_pk, b"cyphernet"), Ok(()));
        assert_eq!(raw_sig.verify(&raw_pk, b"tampered"), Err(EcVerifyError::SignatureMismatch));
        assert_eq!(
            ec25519::Signature::from_sig_compressed(raw_sig.to_sig_compressed()).unwrap(),
            raw_sig
        );
        assert_eq!(
            ec25519::Signature::from_sig_compressed_slice(raw_sig.as_ref()).unwrap(),
            raw_sig
        );
        assert_eq!(ec25519::Signature::from_sig_compressed_slice(&[0u8; 63]), Err(EcSigInvalid {}));
        assert_eq!(raw_pk.display_fmt(&Encoding::Base16).len(), 64);
        assert_eq!(raw_sig.display_fmt(&Encoding::Base16).len(), 128);

        let (sk1, pk1) = PrivateKey::generate_keypair();
        let (sk2, pk2) = PrivateKey::generate_keypair();
        assert_eq!(sk1.to_pk().unwrap(), pk1);
        assert_eq!(pk1.partial_cmp(&pk2), Some(pk1.cmp(&pk2)));
        assert_eq!(sk1, sk1.clone());
        assert_ne!(sk1, sk2);
        assert_eq!(format!("{sk1:?}"), "PrivateKey(<redacted>)");

        let sig = sk1.sign(b"message");
        assert_eq!(<Signature as AsRef<[u8]>>::as_ref(&sig).len(), 64);
        assert_eq!(Signature::from(*sig), sig);
        assert_eq!(Signature::from_sig_compressed(sig.to_sig_compressed()).unwrap(), sig);
        assert_eq!(
            Signature::from_sig_compressed_slice(<Signature as AsRef<[u8]>>::as_ref(&sig)).unwrap(),
            sig
        );
        assert_eq!(Signature::from_sig_compressed_slice(&[0u8; 63]), Err(EcSigInvalid {}));
        assert_eq!(Signature::from_sig_compressed_slice(&[0u8; 65]), Err(EcSigInvalid {}));

        assert_eq!(sig.verify(&pk1, b"message"), Ok(()));
        assert_eq!(sig.verify(&pk1, b"other"), Err(EcVerifyError::SignatureMismatch));
        assert_eq!(sig.verify(&pk2, b"message"), Err(EcVerifyError::SignatureMismatch));

        let weak_pk = PublicKey::from_pk_compressed_slice(&[0u8; 32]).unwrap();
        assert_eq!(sig.verify(&weak_pk, b"message"), Err(EcVerifyError::WeakPk));

        let cert = sk1.cert().unwrap();
        assert_eq!(cert.verify(), Ok(()));
        let rendered = cert.display_fmt(&CertFormat::new(".", Encoding::Base16));
        assert_eq!(
            rendered,
            format!(
                "{}.{}",
                pk1.display_fmt(&Encoding::Base16),
                cert.sig.display_fmt(&Encoding::Base16)
            )
        );
    }

    #[cfg(feature = "multibase")]
    #[test]
    fn ed25519_multibase_human_readable_and_errors() {
        use std::str::FromStr;

        use crate::EcSerError;

        let (sk, pk) = PrivateKey::generate_keypair();
        let hr = pk.to_human_readable();
        assert!(hr.starts_with('z'));
        assert_eq!(pk.to_string(), hr);
        assert_eq!(String::from(pk), hr);
        assert_eq!(PublicKey::from_str(&hr).unwrap(), pk);
        assert_eq!(PublicKey::try_from(hr).unwrap(), pk);

        // Invalid multibase string.
        assert!(matches!(PublicKey::from_str("!bad"), Err(EcSerError::DataEncoding(_))));

        // Wrong multicodec prefix.
        let wrong_codec = multibase::encode(multibase::Base::Base58Btc, [0x00u8; 34]);
        assert_eq!(
            PublicKey::from_str(&wrong_codec),
            Err(EcSerError::DataEncoding(s!("unrecognized multicode type")))
        );

        // Right multicodec prefix, wrong key length.
        let short_key = multibase::encode(multibase::Base::Base58Btc, [0xed, 0x01, 0xaa]);
        assert!(matches!(PublicKey::from_str(&short_key), Err(EcSerError::DataEncoding(_))));

        // Signature Display, FromStr, and stringly roundtrip + errors.
        let sig = sk.sign(b"signed payload");
        let sig_str = sig.to_string();
        assert!(sig_str.starts_with('z'));
        assert_eq!(Signature::from_str(&sig_str).unwrap(), sig);
        assert_eq!(Signature::try_from(sig_str.as_str()).unwrap(), sig);
        assert_eq!(String::from(sig), sig_str);
        assert!(matches!(Signature::from_str("!bad"), Err(EcSerError::DataEncoding(_))));
        let short_sig = multibase::encode(multibase::Base::Base58Btc, [0x11u8; 10]);
        assert!(matches!(Signature::from_str(&short_sig), Err(EcSerError::DataEncoding(_))));
    }

    #[cfg(all(feature = "serde", feature = "multibase"))]
    #[test]
    fn ed25519_public_key_and_signature_serde_roundtrip() {
        use serde::de::value::{Error as DeError, StrDeserializer};
        use serde::Deserialize;

        let (sk, pk) = PrivateKey::generate_keypair();
        let encoded = String::from(pk);
        let restored = PublicKey::deserialize(StrDeserializer::<DeError>::new(&encoded)).unwrap();
        assert_eq!(restored, pk);

        let sig = sk.sign(b"serde-msg");
        let sig_encoded = String::from(sig);
        let sig_restored =
            Signature::deserialize(StrDeserializer::<DeError>::new(&sig_encoded)).unwrap();
        assert_eq!(sig_restored, sig);

        let bad = PublicKey::deserialize(StrDeserializer::<DeError>::new("!invalid"));
        assert!(bad.is_err());
        let bad_sig = Signature::deserialize(StrDeserializer::<DeError>::new("!invalid"));
        assert!(bad_sig.is_err());
    }

    #[cfg(feature = "pem")]
    #[test]
    fn ed25519_pem_and_der_import_export() {
        let (sk, pk) = PrivateKey::generate_keypair();

        let pk_pem = pk.to_pem();
        assert!(pk_pem.contains("BEGIN PUBLIC KEY"));
        assert_eq!(PublicKey::from_pem(&pk_pem).unwrap(), pk);
        assert_eq!(PublicKey::from_der(&pk.to_der()).unwrap(), pk);
        assert!(PublicKey::from_pem("not a pem").is_err());
        assert!(PublicKey::from_der(&[0x00, 0x01, 0x02]).is_err());

        let sk_pem = sk.to_pem();
        assert!(sk_pem.contains("BEGIN PRIVATE KEY"));
        assert_eq!(PrivateKey::from_pem(&sk_pem).unwrap(), sk);
        assert_eq!(PrivateKey::from_der(&sk.to_der()).unwrap(), sk);
        assert!(PrivateKey::from_pem("not a pem").is_err());
        assert!(PrivateKey::from_der(&[0x00, 0x01, 0x02]).is_err());
    }
}
