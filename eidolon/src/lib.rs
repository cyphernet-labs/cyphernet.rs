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

//! Eidolon: binary authentication protocol for network connections decoupled
//! from the underlying transport encryption layer.
//!
//! Note that while the Cargo package is named `eidolon-auth`, the library crate
//! name is `eidolon` (`use eidolon::*;`). It is also re-exported as
//! `cyphernet::auth::eidolon` when the `eidolon` feature is enabled on the
//! `cyphernet` crate.
//!
//! ## Protocol overview
//!
//! Traditional secure transport protocols (such as TLS, SSH, or interactive
//! Noise patterns with static keys) entangle identity authentication with
//! session encryption. Eidolon separates these layers: an encrypted transport
//! channel can first be established with purely ephemeral keys (for instance
//! `Noise_NN`), and peers subsequently authenticate over that channel by
//! signing a session-unique binding `nonce` (such as the Noise handshake hash).
//!
//! Each authentication message has a fixed binary length of
//! `S::Pk::COMPRESSED_LEN + 2 * S::COMPRESSED_LEN` bytes consisting of:
//! 1. The sender's compressed identity public key (`S::Pk`).
//! 2. The self-signature from the sender's [`Cert`] proving key ownership.
//! 3. A signature over the session `nonce` binding the identity to the underlying channel.
//!
//! [`EidolonState`] drives this exchange as a SANS-IO state machine using
//! [`EidolonState::next_read_len`] and [`EidolonState::advance`].

#[macro_use]
extern crate amplify;

use std::fmt::Debug;

use amplify::confined::{SmallBlob, SmallVec};
use cypher::{Cert, EcPk, EcSig, EcSign};

/// Errors occurring while advancing the [`EidolonState`] authentication state machine.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error)]
#[display(doc_comments)]
pub enum Error<Id: EcPk> {
    /// authorization message has invalid length {0}
    InvalidLen(usize),

    /// the provided identity certificate doesn't contain a valid signature
    InvalidCert,

    /// the provided credentials has invalid nonce signature
    SigMismatch,

    /// remote id {0:?} is not authorized
    Unauthorized(Id),

    /// authentication is complete and cant advance anymore
    Completed,
}

/// SANS-IO state machine for the Eidolon mutual peer authentication handshake.
#[derive(Debug)]
pub enum EidolonState<S: EcSig> {
    /// Uninitialized state holding local credentials, a confined allowlist of remote peer IDs
    /// (empty allows any valid peer), and whether this peer acts as the initiator (`true`) or
    /// responder (`false`).
    Uninit(Cert<S>, SmallVec<S::Pk>, bool),
    /// Initiator initialized with the confined session nonce and ready to transmit its
    /// credentials.
    Initiator(Cert<S>, SmallVec<S::Pk>, SmallBlob),
    /// Responder initialized with the confined session nonce and waiting to receive the
    /// initiator's credentials.
    ResponderAwaits(Cert<S>, SmallVec<S::Pk>, SmallBlob),
    /// Initiator has sent its credentials and is waiting to receive and verify the responder's
    /// credentials.
    CredentialsSent(SmallVec<S::Pk>, SmallBlob),
    /// Mutual authentication succeeded; stores the verified [`Cert`] of the remote peer.
    Complete(Cert<S>),
}

impl<S: EcSig> EidolonState<S> {
    const MESSAGE_LEN: usize = S::Pk::COMPRESSED_LEN + S::COMPRESSED_LEN * 2;

    /// Constructs a new uninitialized [`EidolonState`] in the **initiator** role.
    ///
    /// If `allowed_ids` is non-empty, only remote peers whose public key is contained in
    /// `allowed_ids` will be accepted; an empty collection accepts any peer with a valid
    /// certificate and nonce signature.
    pub fn initiator(creds: Cert<S>, allowed_ids: impl IntoIterator<Item = S::Pk>) -> Self {
        Self::Uninit(creds, SmallVec::from_iter_checked(allowed_ids), true)
    }

    /// Constructs a new uninitialized [`EidolonState`] in the **responder** role.
    ///
    /// If `allowed_ids` is non-empty, only remote peers whose public key is contained in
    /// `allowed_ids` will be accepted; an empty collection accepts any peer with a valid
    /// certificate and nonce signature.
    pub fn responder(creds: Cert<S>, allowed_ids: impl IntoIterator<Item = S::Pk>) -> Self {
        Self::Uninit(creds, SmallVec::from_iter_checked(allowed_ids), false)
    }

    /// Initializes the authentication handshake with a channel-binding `nonce` (for example, the
    /// handshake hash of the underlying encrypted session), confined to at most `65,535` bytes.
    ///
    /// # Panics
    ///
    /// Panics if [`Self::init`] has already been called on this state machine or if `nonce`
    /// exceeds `65,535` bytes.
    pub fn init(&mut self, nonce: impl AsRef<[u8]>) {
        let nonce = SmallBlob::from_slice_checked(nonce.as_ref());
        *self = match self {
            Self::Uninit(cert, allowed_ids, true) => {
                Self::Initiator(cert.clone(), allowed_ids.clone(), nonce)
            }
            Self::Uninit(cert, allowed_ids, false) => {
                Self::ResponderAwaits(cert.clone(), allowed_ids.clone(), nonce)
            }
            _ => panic!("repeated call to init method"),
        };
    }

    /// Returns `true` once [`Self::init`] has been called on this state machine.
    pub fn is_init(&self) -> bool { !matches!(self, Self::Uninit(..)) }

    /// Advances the Eidolon state machine by processing `input` bytes read from the remote peer
    /// (of length [`Self::next_read_len`]) and signing outgoing credentials with `signer`.
    ///
    /// Returns the outgoing credential frame to transmit to the remote peer, or an empty vector
    /// when no further bytes need to be sent.
    ///
    /// # Errors
    ///
    /// Returns [`enum@Error`] if `input` has an invalid length, contains an invalid certificate or
    /// nonce signature, belongs to an unauthorized peer ID, or if the handshake was already
    /// [`Self::Complete`].
    ///
    /// # Panics
    ///
    /// Panics if called before [`Self::init`].
    pub fn advance<P: EcSign<Sig = S>>(
        &mut self,
        input: &[u8],
        signer: &P,
    ) -> Result<Vec<u8>, Error<S::Pk>> {
        match self {
            EidolonState::Uninit(_, _, _) => panic!("advancing uninitialized state machine"),
            EidolonState::Initiator(creds, allowed_ids, nonce) => {
                if !input.is_empty() {
                    return Err(Error::InvalidLen(input.len()));
                }
                let data = Self::serialize_creds(creds, nonce, signer);
                let allowed_ids = std::mem::take(allowed_ids);
                let nonce = std::mem::take(nonce);
                *self = EidolonState::CredentialsSent(allowed_ids, nonce);
                Ok(data)
            }
            EidolonState::ResponderAwaits(creds, allowed_ids, nonce) => {
                let cert = Self::verify_input(input, nonce, allowed_ids)?;
                let data = Self::serialize_creds(creds, nonce, signer);
                *self = EidolonState::Complete(cert);
                Ok(data)
            }
            EidolonState::CredentialsSent(allowed_ids, nonce) => {
                let cert = Self::verify_input(input, nonce, allowed_ids)?;
                *self = EidolonState::Complete(cert);
                Ok(vec![])
            }
            EidolonState::Complete(_) => Err(Error::Completed),
        }
    }

    /// Returns `true` if authentication has finished and reached [`EidolonState::Complete`].
    pub fn is_complete(&self) -> bool { matches!(self, Self::Complete(_)) }

    /// Returns the verified [`Cert`] of the remote peer once authentication is complete, or `None`
    /// while the handshake is still in progress.
    pub fn remote_cert(&self) -> Option<&Cert<S>> {
        if let Self::Complete(cert) = self {
            Some(cert)
        } else {
            None
        }
    }

    /// Returns the exact number of bytes that must be read from the transport stream and passed
    /// to the next [`Self::advance`] call (`0` when this side must write first or has completed).
    pub fn next_read_len(&self) -> usize {
        match self {
            EidolonState::Uninit(_, _, _) => 0,
            EidolonState::Initiator(_, _, _) => 0,
            EidolonState::ResponderAwaits(_, _, _) | EidolonState::CredentialsSent(_, _) => {
                S::Pk::COMPRESSED_LEN + 2 * S::COMPRESSED_LEN
            }
            EidolonState::Complete(_) => 0,
        }
    }

    fn verify_input(
        input: &[u8],
        nonce: &[u8],
        allowed_ids: &[S::Pk],
    ) -> Result<Cert<S>, Error<S::Pk>> {
        if input.len() != Self::MESSAGE_LEN {
            return Err(Error::InvalidLen(input.len()));
        }
        let pk = &input[..S::Pk::COMPRESSED_LEN];
        let next = &input[S::Pk::COMPRESSED_LEN..];
        let sig = &next[..S::COMPRESSED_LEN];
        let sig_nonce = &next[S::COMPRESSED_LEN..];

        let pk = S::Pk::from_pk_compressed_slice(pk).map_err(|_| Error::InvalidCert)?;
        let sig = S::from_sig_compressed_slice(sig).map_err(|_| Error::InvalidCert)?;
        let sig_nonce = S::from_sig_compressed_slice(sig_nonce).map_err(|_| Error::SigMismatch)?;

        sig.verify(&pk, pk.to_pk_compressed()).map_err(|_| Error::InvalidCert)?;
        sig_nonce.verify(&pk, nonce).map_err(|_| Error::SigMismatch)?;

        if !allowed_ids.is_empty() {
            for id in allowed_ids {
                if id == &pk {
                    return Ok(Cert { pk, sig });
                }
            }
        } else {
            return Ok(Cert { pk, sig });
        }

        Err(Error::Unauthorized(pk))
    }

    fn serialize_creds<P: EcSign<Sig = S>>(creds: &Cert<S>, nonce: &[u8], signer: &P) -> Vec<u8> {
        let sig = signer.sign(nonce);
        let mut data = Vec::with_capacity(Self::MESSAGE_LEN);
        data.extend_from_slice(creds.pk.to_pk_compressed().as_ref());
        data.extend_from_slice(creds.sig.to_sig_compressed().as_ref());
        data.extend_from_slice(sig.to_sig_compressed().as_ref());
        data
    }
}

#[cfg(test)]
mod test {
    use amplify::{Bytes32, Bytes64};
    use cypher::display::{Encoding, MultiDisplay};
    use cypher::{EcPkInvalid, EcSigInvalid, EcSk, EcSkInvalid, EcVerifyError};

    use super::*;

    #[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
    struct TestPk([u8; 32]);

    impl MultiDisplay<Encoding> for TestPk {
        type Display = String;
        fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(&self.0) }
    }

    impl EcPk for TestPk {
        const COMPRESSED_LEN: usize = 32;
        const CURVE_NAME: &'static str = "TestCurve";
        type Compressed = Bytes32;

        fn base_point() -> Self { Self([1u8; 32]) }

        fn to_pk_compressed(&self) -> Self::Compressed { Bytes32::from_byte_array(self.0) }

        fn from_pk_compressed(pk: Self::Compressed) -> Result<Self, EcPkInvalid> {
            let raw = pk.to_byte_array();
            if raw == [0xFF; 32] {
                Err(EcPkInvalid::default())
            } else {
                Ok(Self(raw))
            }
        }

        fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
            Bytes32::from_slice(slice)
                .map_err(|_| EcPkInvalid::default())
                .and_then(Self::from_pk_compressed)
        }
    }

    #[derive(Clone, Eq, PartialEq, Debug)]
    struct TestSk(u8);

    impl TestSk {
        fn tag(id: u8, msg: &[u8]) -> [u8; 64] {
            let mut out = [0u8; 64];
            out[0] = id;
            let mut acc = id.wrapping_mul(19);
            for (i, b) in msg.iter().enumerate() {
                acc = acc.wrapping_mul(37).wrapping_add(*b);
                out[1 + (i % 63)] ^= acc;
            }
            out[63] = msg.len() as u8 ^ acc;
            out
        }
    }

    impl EcSk for TestSk {
        type Pk = TestPk;

        fn generate_keypair() -> (Self, Self::Pk) {
            let sk = Self(1);
            let pk = sk.to_pk().unwrap();
            (sk, pk)
        }

        fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> {
            let mut pk = [0u8; 32];
            pk[0] = self.0;
            Ok(TestPk(pk))
        }
    }

    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    struct TestSig([u8; 64]);

    impl AsRef<[u8]> for TestSig {
        fn as_ref(&self) -> &[u8] { &self.0 }
    }

    impl MultiDisplay<Encoding> for TestSig {
        type Display = String;
        fn display_fmt(&self, f: &Encoding) -> Self::Display { f.encode(&self.0) }
    }

    impl EcSig for TestSig {
        const COMPRESSED_LEN: usize = 64;
        type Pk = TestPk;
        type Compressed = Bytes64;

        fn to_sig_compressed(&self) -> Self::Compressed { Bytes64::from_byte_array(self.0) }

        fn from_sig_compressed(sig: Self::Compressed) -> Result<Self, EcSigInvalid> {
            let raw = sig.to_byte_array();
            if raw == [0xFF; 64] {
                Err(EcSigInvalid::default())
            } else {
                Ok(Self(raw))
            }
        }

        fn from_sig_compressed_slice(slice: &[u8]) -> Result<Self, EcSigInvalid> {
            Bytes64::from_slice(slice)
                .map_err(|_| EcSigInvalid::default())
                .and_then(Self::from_sig_compressed)
        }

        fn verify(&self, pk: &Self::Pk, msg: impl AsRef<[u8]>) -> Result<(), EcVerifyError> {
            if self.0 == TestSk::tag(pk.0[0], msg.as_ref()) {
                Ok(())
            } else {
                Err(EcVerifyError::SignatureMismatch)
            }
        }
    }

    impl EcSign for TestSk {
        type Sig = TestSig;

        fn sign(&self, msg: impl AsRef<[u8]>) -> Self::Sig {
            TestSig(Self::tag(self.0, msg.as_ref()))
        }
    }

    fn make_identity(seed: u8) -> (TestSk, TestPk, Cert<TestSig>) {
        let sk = TestSk(seed);
        let pk = sk.to_pk().unwrap();
        let cert = sk.cert().unwrap();
        (sk, pk, cert)
    }

    #[test]
    fn mutual_authentication_open_and_allowlisted() {
        let (alice_sk, alice_pk, alice_cert) = make_identity(10);
        let (bob_sk, bob_pk, bob_cert) = make_identity(20);
        let (_, other_pk, _) = make_identity(30);
        let nonce = b"noise-handshake-hash-session-binding";

        // Open allowlists on both sides.
        let mut initiator = EidolonState::initiator(alice_cert, vec![]);
        let mut responder = EidolonState::responder(bob_cert, vec![]);

        assert!(!initiator.is_init());
        assert!(!responder.is_init());
        assert!(!initiator.is_complete());
        assert!(!responder.is_complete());
        assert_eq!(initiator.remote_cert(), None);
        assert_eq!(responder.remote_cert(), None);
        assert_eq!(initiator.next_read_len(), 0);
        assert_eq!(responder.next_read_len(), 0);

        initiator.init(nonce);
        responder.init(nonce);

        assert!(initiator.is_init());
        assert!(responder.is_init());
        assert_eq!(initiator.next_read_len(), 0);
        assert_eq!(responder.next_read_len(), 160);

        let msg1 = initiator.advance(&[], &alice_sk).unwrap();
        assert_eq!(msg1.len(), 160);
        assert!(!initiator.is_complete());
        assert_eq!(initiator.remote_cert(), None);
        assert_eq!(initiator.next_read_len(), 160);

        let msg2 = responder.advance(&msg1, &bob_sk).unwrap();
        assert_eq!(msg2.len(), 160);
        assert!(responder.is_complete());
        assert_eq!(responder.next_read_len(), 0);
        assert_eq!(responder.remote_cert(), Some(&alice_cert));

        let done = initiator.advance(&msg2, &alice_sk).unwrap();
        assert!(done.is_empty());
        assert!(initiator.is_complete());
        assert_eq!(initiator.next_read_len(), 0);
        assert_eq!(initiator.remote_cert(), Some(&bob_cert));

        // Advancing after completion returns Error::Completed.
        assert_eq!(initiator.advance(&[], &alice_sk), Err(Error::Completed));
        assert_eq!(responder.advance(&[], &bob_sk), Err(Error::Completed));

        // Explicit multi-entry allowlist where matching ID is not the first element.
        let mut init_allowed = EidolonState::initiator(alice_cert, vec![other_pk, bob_pk]);
        let mut resp_allowed = EidolonState::responder(bob_cert, vec![other_pk, alice_pk]);
        init_allowed.init(nonce);
        resp_allowed.init(nonce);
        let m1 = init_allowed.advance(&[], &alice_sk).unwrap();
        let m2 = resp_allowed.advance(&m1, &bob_sk).unwrap();
        assert!(init_allowed.advance(&m2, &alice_sk).unwrap().is_empty());
        assert_eq!(init_allowed.remote_cert(), Some(&bob_cert));
        assert_eq!(resp_allowed.remote_cert(), Some(&alice_cert));
    }

    #[test]
    fn rejects_invalid_len_invalid_cert_sig_mismatch_and_unauthorized() {
        let (alice_sk, alice_pk, alice_cert) = make_identity(1);
        let (bob_sk, _, bob_cert) = make_identity(2);
        let (_, mallory_pk, _) = make_identity(3);
        let nonce = b"session-nonce";

        let mut initiator = EidolonState::initiator(alice_cert, vec![]);
        initiator.init(nonce);
        // Initiator in write-first state must reject non-empty input instead of ignoring it.
        assert_eq!(initiator.advance(&[0xAA], &alice_sk), Err(Error::InvalidLen(1)));
        let valid_msg = initiator.advance(&[], &alice_sk).unwrap();

        // Malformed public key or signature encodings return structured errors instead of
        // panicking.
        let mut bad_pk_encoding = valid_msg.clone();
        bad_pk_encoding[..32].fill(0xFF);
        let mut resp = EidolonState::responder(bob_cert, []);
        resp.init(nonce);
        assert_eq!(resp.advance(&bad_pk_encoding, &bob_sk), Err(Error::InvalidCert));

        let mut bad_cert_sig_encoding = valid_msg.clone();
        bad_cert_sig_encoding[32..96].fill(0xFF);
        assert_eq!(resp.advance(&bad_cert_sig_encoding, &bob_sk), Err(Error::InvalidCert));

        let mut bad_nonce_sig_encoding = valid_msg.clone();
        bad_nonce_sig_encoding[96..160].fill(0xFF);
        assert_eq!(resp.advance(&bad_nonce_sig_encoding, &bob_sk), Err(Error::SigMismatch));

        // 1. Invalid lengths rejected by both responder and initiator.
        for bad_len in [0usize, 1, 159, 161] {
            let buf = vec![0u8; bad_len];
            let mut resp = EidolonState::responder(bob_cert, vec![]);
            resp.init(nonce);
            assert_eq!(resp.advance(&buf, &bob_sk), Err(Error::InvalidLen(bad_len)));
            assert_eq!(initiator.advance(&buf, &alice_sk), Err(Error::InvalidLen(bad_len)));
        }

        // 2. Corrupted self-signature inside certificate -> InvalidCert.
        let mut bad_cert_msg = valid_msg.clone();
        bad_cert_msg[40] ^= 0xff;
        let mut resp = EidolonState::responder(bob_cert, vec![]);
        resp.init(nonce);
        assert_eq!(resp.advance(&bad_cert_msg, &bob_sk), Err(Error::InvalidCert));

        // 3. Corrupted nonce signature or mismatched channel nonce -> SigMismatch.
        let mut bad_nonce_sig_msg = valid_msg.clone();
        bad_nonce_sig_msg[120] ^= 0xff;
        let mut resp = EidolonState::responder(bob_cert, vec![]);
        resp.init(nonce);
        assert_eq!(resp.advance(&bad_nonce_sig_msg, &bob_sk), Err(Error::SigMismatch));

        let mut resp_wrong_nonce = EidolonState::responder(bob_cert, vec![]);
        resp_wrong_nonce.init(b"different-nonce");
        assert_eq!(resp_wrong_nonce.advance(&valid_msg, &bob_sk), Err(Error::SigMismatch));

        // 4. Valid credentials from peer not in allowlist -> Unauthorized(pk).
        let mut resp_strict = EidolonState::responder(bob_cert, vec![mallory_pk]);
        resp_strict.init(nonce);
        assert_eq!(resp_strict.advance(&valid_msg, &bob_sk), Err(Error::Unauthorized(alice_pk)));

        // Error Display formatting.
        assert_eq!(
            Error::<TestPk>::InvalidLen(42).to_string(),
            "authorization message has invalid length 42"
        );
        assert_eq!(
            Error::<TestPk>::InvalidCert.to_string(),
            "the provided identity certificate doesn't contain a valid signature"
        );
        assert_eq!(
            Error::<TestPk>::SigMismatch.to_string(),
            "the provided credentials has invalid nonce signature"
        );
        assert!(Error::Unauthorized(alice_pk).to_string().contains("is not authorized"));
        assert_eq!(
            Error::<TestPk>::Completed.to_string(),
            "authentication is complete and cant advance anymore"
        );
        assert!(!format!("{resp_strict:?}").is_empty());
    }

    #[test]
    #[should_panic(expected = "repeated call to init method")]
    fn repeated_init_panics() {
        let (_, _, cert) = make_identity(5);
        let mut state = EidolonState::initiator(cert, vec![]);
        state.init(b"n1");
        state.init(b"n2");
    }

    #[test]
    #[should_panic(expected = "advancing uninitialized state machine")]
    fn advance_before_init_panics() {
        let (sk, _, cert) = make_identity(6);
        let mut state = EidolonState::responder(cert, vec![]);
        let _ = state.advance(&[], &sk);
    }
}
