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

//! Implementation-independent abstractions for main cryptographic algorithms
//! used in end-to-end encryption and authentication.
//!
//! Note that while the Cargo package is named `cyphergraphy`, the library crate
//! name is `cypher` (`use cypher::*;`). It is also re-exported at the root of
//! the `cyphernet` umbrella crate.
//!
//! ## Provided abstractions
//!
//! - **Elliptic-curve primitives**: [`EcPk`] (public keys), [`EcSk`] (secret keys), [`Ecdh`]
//!   (Diffie-Hellman key agreement), [`EcSig`] (signatures), and [`EcSign`] (signing keys), along
//!   with self-signed public key certificates ([`Cert`] and [`CertFormat`]).
//! - **Curve implementations**:
#![cfg_attr(
    feature = "x25519",
    doc = "  - [`x25519`] *(feature `x25519`)*: Curve25519 keys and X25519 ECDH key agreement."
)]
#![cfg_attr(
    not(feature = "x25519"),
    doc = "  - `x25519` *(feature `x25519`)*: Curve25519 keys and X25519 ECDH key agreement."
)]
#![cfg_attr(
    feature = "ed25519",
    doc = "  - [`ed25519`] *(feature `ed25519`)*: Edwards25519 keys and Ed25519 EdDSA signatures."
)]
#![cfg_attr(
    not(feature = "ed25519"),
    doc = "  - `ed25519` *(feature `ed25519`)*: Edwards25519 keys and Ed25519 EdDSA signatures."
)]
//! - **Cryptographic digests**: [`Digest`], [`MidstateDigest`], [`Digest20`], [`Digest32`],
//!   [`Digest64`], [`KeyedDigest`], [`HmacDigest`], [`Hmac`], [`SimpleHmac`], [`ct_eq`],
//!   [`zeroize_bytes`], `Sha256` *(feature `sha2`)*, and `Ripemd160` *(feature `ripemd`)*
//!   re-exported from `cypherhash`.
//! - **Multi-format display**: [`display::Encoding`] and [`display::MultiDisplay`] for formatting
//!   keys, signatures, and certificates in hexadecimal, Base32, Base58, Base64, or Multibase
//!   *(feature `multibase`)*.
//!
//! ## Feature flags
//!
//! - `x25519`: enables `x25519` Curve25519 ECDH implementation.
//! - `ed25519`: enables `ed25519` Edwards25519 EdDSA implementation and key generation.
//! - `ec25519`: enables base Curve25519/Ed25519 error conversions via `ec25519`.
//! - `keygen_25519`: enables random key generation for 25519 curves.
//! - `secp256k1`, `keygen_secp256k1`, `bip340`: Secp256k1 curve and BIP340 Schnorr feature flags.
//! - `cypherhash`, `sha2`, `ripemd`: pure-Rust `Sha256`, `Ripemd160`, and `Hmac` digest backends.
//! - `multibase`: human-readable Base32/Base58/Base64/Multibase key and signature encodings.
//! - `pem`: PEM and DER import/export for Ed25519 keys.
//! - `serde`: `serde` serialization and deserialization support.
//!
//! ## Example
//!
//! ```
//! use cypher::display::Encoding;
//!
//! assert_eq!(Encoding::Base16.encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
//! ```

#[macro_use]
extern crate amplify;
#[cfg(all(feature = "serde", feature = "ed25519"))]
#[macro_use]
extern crate serde;
#[cfg(feature = "secp256k1")]
use secp256k1 as _;
#[cfg(all(feature = "serde", not(feature = "ed25519")))]
use serde as _;

#[cfg(feature = "x25519")]
pub mod x25519;
#[cfg(feature = "ed25519")]
pub mod ed25519;

pub mod display;

use std::fmt::{Debug, Display};
use std::hash::Hash;

pub use cypherhash::{
    ct_eq, zeroize_bytes, Digest, Digest20, Digest32, Digest64, Hmac, HmacDigest, KeyedDigest,
    MidstateDigest, SimpleHmac,
};
#[cfg(feature = "ripemd")]
pub use cypherhash::{ripemd160, HmacRipemd160, Ripemd160};
#[cfg(feature = "sha2")]
pub use cypherhash::{sha256, HmacSha256, Sha256};

use crate::display::{Encoding, MultiDisplay};

/// Error indicating that raw bytes do not represent a valid elliptic-curve secret key.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error, Default)]
#[display("invalid secret key")]
#[non_exhaustive]
pub struct EcSkInvalid {}

/// Error indicating that raw bytes do not represent a valid elliptic-curve public key.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error, Default)]
#[display("invalid public key")]
#[non_exhaustive]
pub struct EcPkInvalid {}

/// Error indicating that raw bytes do not represent a valid elliptic-curve signature.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error, Default)]
#[display("invalid signature data")]
#[non_exhaustive]
pub struct EcSigInvalid {}

/// Errors occurring during elliptic-curve Diffie-Hellman (ECDH) key agreement.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
#[non_exhaustive]
pub enum EcdhError {
    /// public key provided for the ECDH is a weak key
    WeakPk,

    /// invalid public key provided for ECDH
    #[display(inner)]
    #[from]
    InvalidPk(EcPkInvalid),

    /// invalid secret key provided for ECDH
    #[display(inner)]
    #[from]
    InvalidSk(EcSkInvalid),
}

/// Errors occurring during serialization, deserialization, or string parsing of elliptic-curve
/// keys and signatures.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum EcSerError {
    /// I/O error while reading or writing key material
    #[display(inner)]
    #[from]
    #[from(std::io::Error)]
    Io(amplify::io::IoError),

    /// public key has invalid length {0}
    InvalidKeyLength(usize),

    /// decoded bytes do not form a valid public key
    #[display(inner)]
    #[from]
    InvalidKey(EcPkInvalid),

    /// error parsing encoding: {0}
    DataEncoding(String),
}

/// Errors occurring during elliptic-curve signature verification.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum EcVerifyError {
    /// public key provided for the ECDH is weak key
    WeakPk,

    /// public key used for verification is invalid
    #[display(inner)]
    #[from]
    InvalidPk(EcPkInvalid),

    /// signature data is malformed
    #[display(inner)]
    #[from]
    InvalidSignature(EcSigInvalid),

    /// the provided signature does not matches public key or is not valid for
    /// the given message
    SignatureMismatch,
}

/// Elliptic-curve based public key type which can be used in ECDH or signature schemes.
///
/// # Safety
///
/// The type provides no guarantees on the key validity upon deserialization.
pub trait EcPk: Clone + Eq + Send + Debug + MultiDisplay<Encoding> {
    /// Length of the compressed public key representation in bytes.
    const COMPRESSED_LEN: usize;
    /// Canonical name of the underlying elliptic curve (e.g. `"Curve25519"`, `"Edwards25519"`).
    const CURVE_NAME: &'static str;

    /// Fixed-size compressed byte representation of the public key.
    // TODO: When generic_const_exprs arrive switch to Self::COMPRESSED_LEN arrays
    type Compressed: Copy + Sized + Eq + Ord + Hash + AsRef<[u8]> + Send + Debug + Display;

    /// Returns the standard generator (base point) of the elliptic curve.
    fn base_point() -> Self;

    /// Serializes the public key into its compressed fixed-size byte representation.
    fn to_pk_compressed(&self) -> Self::Compressed;
    /// Reconstructs a public key from its compressed representation.
    fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid>;
    /// Reconstructs a public key from a byte slice containing its compressed representation.
    ///
    /// Returns [`EcPkInvalid`] if `slice.len() != Self::COMPRESSED_LEN` or if the key bytes are
    /// invalid for this curve.
    fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid>;
}

/// Elliptic-curve based private key type.
///
/// # Safety
///
/// The type provides no guarantees on the key validity upon deserialization.
pub trait EcSk: Clone + Eq + Send {
    /// Public key type corresponding to this secret key.
    type Pk: EcPk;

    /// Randomly generates a fresh secret/public keypair using a cryptographically secure RNG.
    fn generate_keypair() -> (Self, Self::Pk)
    where Self: Sized;
    /// Derives the corresponding public key from this secret key.
    fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid>;
}

/// Trait for elliptic-curve based cryptographic signatures.
pub trait EcSig: Clone + Eq + Sized + Send + AsRef<[u8]> + Debug + MultiDisplay<Encoding> {
    /// Length of the compressed signature representation in bytes.
    const COMPRESSED_LEN: usize;

    /// Public key type used to verify this signature.
    type Pk: EcPk;
    /// Fixed-size compressed byte representation of the signature.
    // TODO: When generic_const_exprs arrive switch to Self::COMPRESSED_LEN arrays
    type Compressed: Copy + Sized + Eq + Ord + Hash + AsRef<[u8]> + Send + Debug + Display;

    /// Serializes the signature into its compressed fixed-size representation.
    fn to_sig_compressed(&self) -> Self::Compressed;
    /// Reconstructs a signature from its compressed representation.
    fn from_sig_compressed(sig: Self::Compressed) -> Result<Self, EcSigInvalid>;
    /// Reconstructs a signature from a byte slice containing its compressed representation.
    ///
    /// Returns [`EcSigInvalid`] if the slice length or signature encoding is invalid.
    fn from_sig_compressed_slice(slice: &[u8]) -> Result<Self, EcSigInvalid>;

    /// Verifies this signature over `msg` against the given public key `pk`.
    fn verify(&self, pk: &Self::Pk, msg: impl AsRef<[u8]>) -> Result<(), EcVerifyError>;
}

/// Elliptic-curve secret key type which can be used for Diffie-Hellman key agreement (ECDH).
///
/// # Safety
///
/// The type provides no guarantees on the key validity upon deserialization.
pub trait Ecdh: EcSk {
    /// Shared secret output produced by the ECDH computation.
    type SharedSecret: Copy + Eq + Sized + Send + AsRef<[u8]>;

    /// Computes the shared Diffie-Hellman secret between `self` and the remote peer's public key
    /// `pk`.
    fn ecdh(&self, pk: &Self::Pk) -> Result<Self::SharedSecret, EcdhError>;
}

/// Elliptic-curve signing secret key trait.
pub trait EcSign: EcSk {
    /// Signature type produced by this signing key.
    type Sig: EcSig<Pk = Self::Pk>;

    /// Creates a self-signed [`Cert`] binding the public key derived from `self` by signing its
    /// compressed public key bytes.
    fn cert(&self) -> Result<Cert<Self::Sig>, EcSkInvalid> {
        let pk = self.to_pk()?;
        let sig = self.sign(pk.to_pk_compressed());
        Ok(Cert { pk, sig })
    }
    /// Signs `msg` using this secret key and returns the resulting signature.
    fn sign(&self, msg: impl AsRef<[u8]>) -> Self::Sig;
}

/// Display formatting configuration for rendering a [`Cert`] via [`MultiDisplay`].
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct CertFormat {
    /// Binary-to-text encoding applied to both the public key and the signature.
    pub enc: Encoding,
    /// Separator placed between the encoded public key and the encoded signature.
    pub sep: &'static str,
}

impl CertFormat {
    /// Constructs a new [`CertFormat`] using the given separator `sep` and [`Encoding`] `enc`.
    pub fn new(sep: &'static str, enc: Encoding) -> Self { CertFormat { enc, sep } }
}

/// Self-signed public key certificate consisting of an elliptic-curve public key and a signature
/// over its compressed representation.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Cert<S: EcSig> {
    /// Identity public key.
    pub pk: S::Pk,
    /// Self-signature over `pk.to_pk_compressed()`.
    pub sig: S,
}

impl<S: EcSig> MultiDisplay<CertFormat> for Cert<S>
where
    S: MultiDisplay<Encoding>,
    S::Pk: MultiDisplay<Encoding>,
{
    type Display = String;
    fn display_fmt(&self, f: &CertFormat) -> Self::Display {
        format!("{}{}{}", self.pk.display_fmt(&f.enc), f.sep, self.sig.display_fmt(&f.enc))
    }
}

impl<S: EcSig> Cert<S> {
    /// Verifies that `self.sig` is a valid signature by `self.pk` over its compressed bytes.
    pub fn verify(&self) -> Result<(), EcVerifyError> {
        self.sig.verify(&self.pk, self.pk.to_pk_compressed())
    }
}

#[cfg(feature = "ec25519")]
mod ec22519_err_convert {
    use ec25519::Error;

    use super::*;

    impl From<Error> for EcPkInvalid {
        fn from(err: Error) -> Self {
            match err {
                Error::InvalidPublicKey => EcPkInvalid {},

                Error::WeakPublicKey
                | Error::InvalidSecretKey
                | Error::SignatureMismatch
                | Error::InvalidSignature
                | Error::InvalidSeed
                | Error::InvalidBlind
                | Error::InvalidNoise
                | Error::ParseError
                | Error::NonCanonical => {
                    unreachable!("ECDH in ed25519-compact crate should not generate this errors")
                }
            }
        }
    }

    impl From<Error> for EcSkInvalid {
        fn from(err: Error) -> Self {
            match err {
                Error::InvalidSecretKey => EcSkInvalid {},

                Error::WeakPublicKey
                | Error::InvalidPublicKey
                | Error::SignatureMismatch
                | Error::InvalidSignature
                | Error::InvalidSeed
                | Error::InvalidBlind
                | Error::InvalidNoise
                | Error::ParseError
                | Error::NonCanonical => {
                    unreachable!("ECDH in ed25519-compact crate should not generate this errors")
                }
            }
        }
    }

    impl From<Error> for EcSerError {
        fn from(err: Error) -> Self { EcSerError::DataEncoding(err.to_string()) }
    }

    impl From<Error> for EcdhError {
        fn from(err: Error) -> Self {
            match err {
                Error::WeakPublicKey => EcdhError::WeakPk,
                Error::InvalidPublicKey => EcdhError::InvalidPk(EcPkInvalid {}),
                Error::InvalidSecretKey => EcdhError::InvalidSk(EcSkInvalid {}),

                Error::SignatureMismatch
                | Error::InvalidSignature
                | Error::InvalidSeed
                | Error::InvalidBlind
                | Error::InvalidNoise
                | Error::ParseError
                | Error::NonCanonical => {
                    unreachable!("ECDH in ed25519-compact crate should not generate this errors")
                }
            }
        }
    }

    impl From<Error> for EcVerifyError {
        fn from(err: Error) -> Self {
            match err {
                Error::WeakPublicKey => EcVerifyError::WeakPk,
                Error::InvalidPublicKey => EcVerifyError::InvalidPk(EcPkInvalid {}),
                Error::SignatureMismatch => EcVerifyError::SignatureMismatch,
                Error::InvalidSignature => EcVerifyError::InvalidSignature(EcSigInvalid {}),

                Error::InvalidSecretKey
                | Error::InvalidSeed
                | Error::InvalidBlind
                | Error::InvalidNoise
                | Error::ParseError
                | Error::NonCanonical => {
                    unreachable!("ECDH in ed25519-compact crate should not generate this errors")
                }
            }
        }
    }
}

#[cfg(feature = "multibase")]
impl From<multibase::Error> for EcSerError {
    fn from(err: multibase::Error) -> Self { EcSerError::DataEncoding(err.to_string()) }
}

#[cfg(test)]
mod test {
    use amplify::{Bytes, Bytes32};

    use super::*;

    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    struct MockPk(u8);

    impl MultiDisplay<Encoding> for MockPk {
        type Display = String;
        fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(&[self.0]) }
    }

    impl EcPk for MockPk {
        const COMPRESSED_LEN: usize = 32;
        const CURVE_NAME: &'static str = "MockCurve";
        type Compressed = Bytes32;

        fn base_point() -> Self { Self(1) }

        fn to_pk_compressed(&self) -> Self::Compressed {
            let mut b = [0u8; 32];
            b[0] = self.0;
            Bytes32::from_byte_array(b)
        }

        fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
            let arr = pk.to_byte_array();
            if arr[0] == 0 {
                Err(EcPkInvalid {})
            } else {
                Ok(Self(arr[0]))
            }
        }

        fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
            Bytes32::from_slice(slice)
                .map_err(|_| EcPkInvalid {})
                .and_then(Self::from_pk_compressed)
        }
    }

    #[derive(Clone, Eq, PartialEq, Debug)]
    struct MockSk(u8);

    impl EcSk for MockSk {
        type Pk = MockPk;

        fn generate_keypair() -> (Self, Self::Pk) { (Self(7), MockPk(7)) }

        fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> {
            if self.0 == 0 {
                Err(EcSkInvalid {})
            } else {
                Ok(MockPk(self.0))
            }
        }
    }

    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    struct MockSig([u8; 2]);

    impl AsRef<[u8]> for MockSig {
        fn as_ref(&self) -> &[u8] { &self.0 }
    }

    impl MultiDisplay<Encoding> for MockSig {
        type Display = String;
        fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(&self.0) }
    }

    impl EcSig for MockSig {
        const COMPRESSED_LEN: usize = 2;
        type Pk = MockPk;
        type Compressed = Bytes<2>;

        fn to_sig_compressed(&self) -> Self::Compressed { Bytes::from_byte_array(self.0) }

        fn from_sig_compressed(sig: Self::Compressed) -> Result<Self, EcSigInvalid> {
            let raw = sig.to_byte_array();
            if raw == [0, 0] {
                Err(EcSigInvalid {})
            } else {
                Ok(Self(raw))
            }
        }

        fn from_sig_compressed_slice(slice: &[u8]) -> Result<Self, EcSigInvalid> {
            Bytes::<2>::from_slice(slice)
                .map_err(|_| EcSigInvalid {})
                .and_then(Self::from_sig_compressed)
        }

        fn verify(&self, pk: &Self::Pk, msg: impl AsRef<[u8]>) -> Result<(), EcVerifyError> {
            let checksum = msg.as_ref().iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
            if self.0 == [pk.0, checksum] {
                Ok(())
            } else {
                Err(EcVerifyError::SignatureMismatch)
            }
        }
    }

    impl EcSign for MockSk {
        type Sig = MockSig;

        fn sign(&self, msg: impl AsRef<[u8]>) -> Self::Sig {
            let checksum = msg.as_ref().iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
            MockSig([self.0, checksum])
        }
    }

    #[test]
    fn cert_lifecycle_format_and_error_types() {
        let (sk, pk) = MockSk::generate_keypair();
        let cert = sk.cert().unwrap();
        assert_eq!(cert.pk, pk);
        assert_eq!(cert.verify(), Ok(()));

        let fmt = CertFormat::new(":", Encoding::Base16);
        assert_eq!(fmt.clone(), CertFormat {
            enc: Encoding::Base16,
            sep: ":",
        });
        assert_eq!(cert.display_fmt(&fmt), "07:0707");

        let tampered = Cert {
            pk: MockPk(9),
            sig: cert.sig,
        };
        assert_eq!(tampered.verify(), Err(EcVerifyError::SignatureMismatch));

        // Invalid secret key fails cert creation via `to_pk()?`.
        assert_eq!(MockSk(0).cert(), Err(EcSkInvalid {}));

        // Error formatting and conversions.
        assert_eq!(EcSkInvalid::default().to_string(), "invalid secret key");
        assert_eq!(EcPkInvalid::default().to_string(), "invalid public key");
        assert_eq!(EcSigInvalid::default().to_string(), "invalid signature data");

        assert_eq!(EcdhError::WeakPk.to_string(), "public key provided for the ECDH is a weak key");
        assert_eq!(EcdhError::from(EcPkInvalid {}).to_string(), "invalid public key");
        assert_eq!(EcdhError::from(EcSkInvalid {}).to_string(), "invalid secret key");

        let std_io = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
        let io_err = amplify::io::IoError::from(std_io);
        assert_eq!(EcSerError::from(io_err.clone()).to_string(), io_err.to_string());
        assert_eq!(
            EcSerError::from(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof")),
            EcSerError::Io(io_err)
        );

        // Constant-time comparison and safe byte zeroization.
        assert!(ct_eq(b"cyphernet", b"cyphernet"));
        assert!(!ct_eq(b"cyphernet", b"cypherneX"));
        assert!(!ct_eq(b"cyphernet", b"short"));
        let mut secret = [0xAAu8; 32];
        zeroize_bytes(&mut secret);
        assert_eq!(secret, [0u8; 32]);
        assert_eq!(
            EcSerError::InvalidKeyLength(15).to_string(),
            "public key has invalid length 15"
        );
        assert_eq!(EcSerError::from(EcPkInvalid {}).to_string(), "invalid public key");
        assert_eq!(
            EcSerError::DataEncoding(s!("bad base")).to_string(),
            "error parsing encoding: bad base"
        );

        assert_eq!(
            EcVerifyError::WeakPk.to_string(),
            "public key provided for the ECDH is weak key"
        );
        assert_eq!(EcVerifyError::from(EcPkInvalid {}).to_string(), "invalid public key");
        assert_eq!(EcVerifyError::from(EcSigInvalid {}).to_string(), "invalid signature data");
        assert!(EcVerifyError::SignatureMismatch
            .to_string()
            .contains("signature does not matches"));
    }

    #[cfg(feature = "multibase")]
    #[test]
    fn multibase_error_converts_into_ec_ser_error() {
        let err = multibase::decode("!not-valid-multibase").unwrap_err();
        let ser_err = EcSerError::from(err);
        assert!(matches!(ser_err, EcSerError::DataEncoding(_)));
    }

    #[cfg(feature = "ec25519")]
    #[test]
    fn ec25519_error_conversions() {
        use ec25519::Error;

        assert_eq!(EcPkInvalid::from(Error::InvalidPublicKey), EcPkInvalid {});
        assert_eq!(EcSkInvalid::from(Error::InvalidSecretKey), EcSkInvalid {});
        assert!(matches!(EcSerError::from(Error::ParseError), EcSerError::DataEncoding(_)));

        assert_eq!(EcdhError::from(Error::WeakPublicKey), EcdhError::WeakPk);
        assert_eq!(EcdhError::from(Error::InvalidPublicKey), EcdhError::InvalidPk(EcPkInvalid {}));
        assert_eq!(EcdhError::from(Error::InvalidSecretKey), EcdhError::InvalidSk(EcSkInvalid {}));

        assert_eq!(EcVerifyError::from(Error::WeakPublicKey), EcVerifyError::WeakPk);
        assert_eq!(
            EcVerifyError::from(Error::InvalidPublicKey),
            EcVerifyError::InvalidPk(EcPkInvalid {})
        );
        assert_eq!(EcVerifyError::from(Error::SignatureMismatch), EcVerifyError::SignatureMismatch);
        assert_eq!(
            EcVerifyError::from(Error::InvalidSignature),
            EcVerifyError::InvalidSignature(EcSigInvalid {})
        );
    }

    #[cfg(feature = "ec25519")]
    #[test]
    #[should_panic(expected = "should not generate")]
    fn ec25519_pk_invalid_panics_on_unexpected_variant() {
        let _ = EcPkInvalid::from(ec25519::Error::ParseError);
    }

    #[cfg(feature = "ec25519")]
    #[test]
    #[should_panic(expected = "should not generate")]
    fn ec25519_sk_invalid_panics_on_unexpected_variant() {
        let _ = EcSkInvalid::from(ec25519::Error::ParseError);
    }

    #[cfg(feature = "ec25519")]
    #[test]
    #[should_panic(expected = "should not generate")]
    fn ec25519_ecdh_error_panics_on_unexpected_variant() {
        let _ = EcdhError::from(ec25519::Error::ParseError);
    }

    #[cfg(feature = "ec25519")]
    #[test]
    #[should_panic(expected = "should not generate")]
    fn ec25519_verify_error_panics_on_unexpected_variant() {
        let _ = EcVerifyError::from(ec25519::Error::ParseError);
    }
}
