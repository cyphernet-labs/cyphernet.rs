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

//! Curve25519 keys and ECDH algorithm implementation for X25519 scheme.

use std::cmp::Ordering;
use std::fmt;
use std::ops::Deref;

use amplify::Bytes32;

use crate::*;

// ============================================================================
// ed25519_compact keys

impl MultiDisplay<Encoding> for ec25519::x25519::PublicKey {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> String { f.encode(self.as_slice()) }
}

impl EcPk for ec25519::x25519::PublicKey {
    const COMPRESSED_LEN: usize = 32;
    const CURVE_NAME: &'static str = "Curve25519";
    type Compressed = Bytes32;

    fn base_point() -> Self { ec25519::x25519::PublicKey::base_point() }

    fn to_pk_compressed(&self) -> Self::Compressed { Bytes32::from_byte_array(*self.deref()) }

    fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
        Ok(ec25519::x25519::PublicKey::new(pk.to_byte_array()))
    }

    fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
        Bytes32::from_slice(slice).map_err(|_| EcPkInvalid {}).and_then(Self::from_pk_compressed)
    }
}

impl EcSk for ec25519::x25519::SecretKey {
    type Pk = ec25519::x25519::PublicKey;

    fn generate_keypair() -> (Self, Self::Pk)
    where Self: Sized {
        let pair = ec25519::x25519::KeyPair::generate();
        (pair.sk, pair.pk)
    }

    fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> {
        self.recover_public_key().map_err(EcSkInvalid::from)
    }
}

// ============================================================================
// Key newtypes

/// 32-byte shared secret output produced by X25519 Diffie-Hellman key agreement.
///
/// Equality (including [`Self::is_empty`]) is evaluated in constant time and [`fmt::Debug`] output
/// is redacted so shared key material cannot leak into logs.
#[derive(Wrapper, Copy, Clone, From)]
#[wrapper(Deref, AsSlice)]
pub struct SharedSecret([u8; 32]);

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool { ct_eq(&self.0, &other.0) }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

impl SharedSecret {
    /// Returns an all-zero 32-byte [`SharedSecret`].
    pub const fn empty() -> Self { SharedSecret([0u8; 32]) }

    /// Checks in constant time whether this [`SharedSecret`] consists entirely of zero bytes.
    pub fn is_empty(self) -> bool { self == Self::empty() }
}

/// Curve25519 Montgomery public key used for X25519 Diffie-Hellman key exchange.
#[derive(Wrapper, Copy, Clone, PartialEq, Eq, Hash, Debug, From)]
#[wrapper(Deref)]
pub struct PublicKey(#[from] ec25519::x25519::PublicKey);

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> Ordering { self.0.as_ref().cmp(other.0.as_ref()) }
}

impl EcPk for PublicKey {
    const COMPRESSED_LEN: usize = 32;
    const CURVE_NAME: &'static str = "Curve25519";
    type Compressed = Bytes32;

    fn base_point() -> Self { Self(ec25519::x25519::PublicKey::base_point()) }

    fn to_pk_compressed(&self) -> Self::Compressed { self.0.to_pk_compressed() }

    fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
        ec25519::x25519::PublicKey::from_pk_compressed(pk).map(Self)
    }

    fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
        ec25519::x25519::PublicKey::from_pk_compressed_slice(slice).map(Self)
    }
}

impl MultiDisplay<Encoding> for PublicKey {
    type Display = String;
    fn display_fmt(&self, f: &Encoding) -> Self::Display { self.0.display_fmt(f) }
}

/// Curve25519 secret key used for X25519 Diffie-Hellman key exchange.
///
/// Equality is evaluated in constant time and [`fmt::Debug`] output is redacted so key material
/// cannot leak into logs.
#[derive(Wrapper, Clone, From)]
#[wrapper(Deref)]
pub struct PrivateKey(#[from] ec25519::x25519::SecretKey);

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
        let (sk, pk) = ec25519::x25519::SecretKey::generate_keypair();
        (sk.into(), pk.into())
    }

    fn to_pk(&self) -> Result<PublicKey, EcSkInvalid> { self.0.to_pk().map(PublicKey::from) }
}

// ============================================================================
// ECDH

impl Ecdh for ec25519::x25519::SecretKey {
    type SharedSecret = [u8; 32];

    fn ecdh(&self, pk: &Self::Pk) -> Result<Self::SharedSecret, EcdhError> { Ok(*pk.dh(self)?) }
}

impl Ecdh for PrivateKey {
    type SharedSecret = SharedSecret;

    fn ecdh(&self, pk: &PublicKey) -> Result<SharedSecret, EcdhError> {
        self.0.ecdh(&pk.0).map(SharedSecret::from)
    }
}

#[cfg(test)]
mod test {
    use amplify::hex::{FromHex, ToHex};

    use super::*;

    #[test]
    fn rfc7748_section_5_2_x25519() {
        for (scalar, u, output) in [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ] {
            let scalar = Vec::<u8>::from_hex(scalar).unwrap();
            let sk = PrivateKey::from(ec25519::x25519::SecretKey::from_slice(&scalar).unwrap());
            let pk = PublicKey::from_pk_compressed_slice(&Vec::<u8>::from_hex(u).unwrap()).unwrap();
            assert_eq!(sk.ecdh(&pk).unwrap().to_hex(), output);
        }
    }

    // RFC 7748 section 5.2 updates (k, u) to (X25519(k, u), k) at each step.
    fn iterated_x25519(iterations: usize) -> [u8; 32] {
        let mut k = [0; 32];
        k[0] = 9;
        let mut u = k;
        for _ in 0..iterations {
            let sk = PrivateKey::from(ec25519::x25519::SecretKey::new(k));
            let pk = PublicKey::from_pk_compressed(u.into()).unwrap();
            u = k;
            k = *sk.ecdh(&pk).unwrap();
        }
        k
    }

    #[test]
    fn rfc7748_iterated_x25519() {
        assert_eq!(
            iterated_x25519(1).to_hex(),
            "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
        );
        assert_eq!(
            iterated_x25519(1_000).to_hex(),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the million-iteration vector with --release")]
    fn rfc7748_million_iterations() {
        assert_eq!(
            iterated_x25519(1_000_000).to_hex(),
            "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424"
        );
    }

    #[test]
    fn x25519_keys_rfc7748_ecdh_and_ordering() {
        assert_eq!(PublicKey::COMPRESSED_LEN, 32);
        assert_eq!(PublicKey::CURVE_NAME, "Curve25519");
        assert_eq!(ec25519::x25519::PublicKey::COMPRESSED_LEN, 32);
        assert_eq!(ec25519::x25519::PublicKey::CURVE_NAME, "Curve25519");

        let bp = PublicKey::base_point();
        let mut expected_bp = [0u8; 32];
        expected_bp[0] = 9;
        assert_eq!(bp, PublicKey::from(<ec25519::x25519::PublicKey as EcPk>::base_point()));
        assert_eq!(bp.to_pk_compressed().as_slice(), &expected_bp);
        assert_eq!(PublicKey::from_pk_compressed(bp.to_pk_compressed()).unwrap(), bp);
        assert_eq!(PublicKey::from_pk_compressed_slice(&expected_bp).unwrap(), bp);
        assert_eq!(PublicKey::from_pk_compressed_slice(&[0u8; 31]), Err(EcPkInvalid {}));
        assert_eq!(PublicKey::from_pk_compressed_slice(&[0u8; 33]), Err(EcPkInvalid {}));
        assert_eq!(
            ec25519::x25519::PublicKey::from_pk_compressed_slice(&[0u8; 31]),
            Err(EcPkInvalid {})
        );

        // RFC 7748 §6.1 test vector.
        let alice_raw =
            Vec::<u8>::from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let bob_raw =
            Vec::<u8>::from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap();
        let alice_sk =
            PrivateKey::from(ec25519::x25519::SecretKey::from_slice(&alice_raw).unwrap());
        let bob_sk = PrivateKey::from(ec25519::x25519::SecretKey::from_slice(&bob_raw).unwrap());

        let alice_pk = alice_sk.to_pk().unwrap();
        let bob_pk = bob_sk.to_pk().unwrap();
        assert_eq!(
            alice_pk.display_fmt(&Encoding::Base16),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            (*bob_pk).display_fmt(&Encoding::Base16),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared_ab = alice_sk.ecdh(&bob_pk).unwrap();
        let shared_ba = bob_sk.ecdh(&alice_pk).unwrap();
        assert_eq!(shared_ab, shared_ba);
        assert!(!shared_ab.is_empty());
        assert_eq!(
            <SharedSecret as AsRef<[u8]>>::as_ref(&shared_ab).to_hex(),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        assert_eq!(<SharedSecret as AsRef<[u8]>>::as_ref(&SharedSecret::empty()), &[0u8; 32]);

        // Weak low-order public key is rejected.
        let weak_pk = PublicKey::from_pk_compressed_slice(&[0u8; 32]).unwrap();
        assert_eq!(alice_sk.ecdh(&weak_pk), Err(EcdhError::WeakPk));

        // Keypair generation, ordering on public keys, and redacted Debug / constant-time Eq on
        // secrets.
        let (k1_sk, k1_pk) = PrivateKey::generate_keypair();
        let (k2_sk, k2_pk) = PrivateKey::generate_keypair();
        assert_eq!(k1_sk.to_pk().unwrap(), k1_pk);
        assert_eq!(k1_pk.partial_cmp(&k2_pk), Some(k1_pk.cmp(&k2_pk)));
        assert_eq!(k1_sk, k1_sk.clone());
        assert_ne!(k1_sk, k2_sk);
        assert_eq!(format!("{k1_sk:?}"), "PrivateKey(<redacted>)");
        assert_eq!(format!("{shared_ab:?}"), "SharedSecret(<redacted>)");
    }
}
