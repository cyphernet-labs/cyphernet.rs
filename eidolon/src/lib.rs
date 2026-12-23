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

use cypher::{Cert, EcPk, EcSig, EcSign};

/// Errors occurring while advancing the [`EidolonState`] authentication state machine.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Display, Error, From)]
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
    /// Uninitialized state holding local credentials, an allowlist of remote peer IDs (empty
    /// allows any valid peer), and whether this peer acts as the initiator (`true`) or responder
    /// (`false`).
    Uninit(Cert<S>, Vec<S::Pk>, bool),
    /// Initiator initialized with the session nonce and ready to transmit its credentials.
    Initiator(Cert<S>, Vec<S::Pk>, Vec<u8>),
    /// Responder initialized with the session nonce and waiting to receive the initiator's
    /// credentials.
    ResponderAwaits(Cert<S>, Vec<S::Pk>, Vec<u8>),
    /// Initiator has sent its credentials and is waiting to receive and verify the responder's
    /// credentials.
    CredentialsSent(Vec<S::Pk>, Vec<u8>),
    /// Mutual authentication succeeded; stores the verified [`Cert`] of the remote peer.
    Complete(Cert<S>),
}

impl<S: EcSig> EidolonState<S> {
    const MESSAGE_LEN: usize = S::Pk::COMPRESSED_LEN + S::COMPRESSED_LEN * 2;

    /// Constructs a new uninitialized [`EidolonState`] in the **initiator** role.
    ///
    /// If `allowed_ids` is non-empty, only remote peers whose public key is contained in
    /// `allowed_ids` will be accepted; an empty vector accepts any peer with a valid certificate
    /// and nonce signature.
    pub fn initiator(creds: Cert<S>, allowed_ids: Vec<S::Pk>) -> Self {
        Self::Uninit(creds, allowed_ids, true)
    }

    /// Constructs a new uninitialized [`EidolonState`] in the **responder** role.
    ///
    /// If `allowed_ids` is non-empty, only remote peers whose public key is contained in
    /// `allowed_ids` will be accepted; an empty vector accepts any peer with a valid certificate
    /// and nonce signature.
    pub fn responder(creds: Cert<S>, allowed_ids: Vec<S::Pk>) -> Self {
        Self::Uninit(creds, allowed_ids, false)
    }

    /// Initializes the authentication handshake with a channel-binding `nonce` (for example, the
    /// handshake hash of the underlying encrypted session).
    ///
    /// # Panics
    ///
    /// Panics if [`Self::init`] has already been called on this state machine.
    pub fn init(&mut self, nonce: impl AsRef<[u8]>) {
        let nonce = nonce.as_ref().to_vec();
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
    pub fn advance<P: EcSign>(
        &mut self,
        input: &[u8],
        signer: &P,
    ) -> Result<Vec<u8>, Error<S::Pk>> {
        match self {
            EidolonState::Uninit(_, _, _) => panic!("advancing uninitialized state machine"),
            EidolonState::Initiator(creds, allowed_ids, nonce) => {
                debug_assert!(input.is_empty());
                let data = Self::serialize_creds(creds, nonce, signer);
                *self = EidolonState::CredentialsSent(allowed_ids.clone(), nonce.clone());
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

        let pk = S::Pk::from_pk_compressed_slice(pk).expect("fixed length");
        let sig = S::from_sig_compressed_slice(sig).expect("fixed length");
        let sig_nonce = S::from_sig_compressed_slice(sig_nonce).expect("fixed length");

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

    fn serialize_creds<P: EcSign>(creds: &Cert<S>, nonce: &[u8], signer: &P) -> Vec<u8> {
        let sig = signer.sign(nonce);
        let mut data = Vec::with_capacity(S::Pk::COMPRESSED_LEN + S::COMPRESSED_LEN * 2);
        data.extend_from_slice(creds.pk.to_pk_compressed().as_ref());
        data.extend_from_slice(creds.sig.to_sig_compressed().as_ref());
        data.extend_from_slice(sig.to_sig_compressed().as_ref());
        data
    }
}
