// Set of libraries for privacy-preserving networking apps
//
// SPDX-License-Identifier: Apache-2.0
//
// Designed and written in 2023-2026 by Dr. Maxim Orlovsky <orlovsky@cyphernet.io>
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

//! Error types returned during Noise protocol handshakes and AEAD transport encryption.

use cypher::{EcPkInvalid, EcSkInvalid, EcdhError};

/// Errors occurring during Noise ECDH key operations or AEAD encryption/decryption.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum EncryptionError {
    /// message length {0} exceeds maximum size allowed for the encryption
    /// protocol frame.
    ExceedingMaxLength(usize),

    /// invalid keys for ECDH: {0}
    #[from]
    Ecdh(EcdhError),

    /// invalid remote public key
    #[from]
    InvalidPk(EcPkInvalid),

    /// invalid local secret key
    #[from]
    InvalidSk(EcSkInvalid),

    /// ChaCha20Poly1305 AEAD encryptor error.
    #[from]
    ChaCha(chacha20poly1305::aead::Error),
}

/// Errors occurring when validating wire framing or acts of a Noise handshake protocol.
#[derive(Debug, Clone, PartialEq, Eq, Display, Error, From)]
#[display(doc_comments)]
pub enum HandshakeError {
    /// unexpected version of noise protocol {version} in act {act} of handshake.
    UnexpectedVersion {
        /// Version byte encountered in the handshake act.
        version: u8,
        /// Handshake act number in which the unexpected version appeared.
        act: u8,
    },

    /// invalid remote ephemeral pubkey provided during noise handshake.
    InvalidEphemeralPubkey,

    /// the initiator has provided an invalid pubkey
    InvalidInitiatorPubkey,

    /// invalid length of handshake act {act}: expected {expected}, provided {found}
    InvalidActLen {
        /// Handshake act number with invalid byte length.
        act: u8,
        /// Expected byte length for this handshake act.
        expected: usize,
        /// Actual byte length received.
        found: usize,
    },

    /// underlying ECDH or AEAD error during the handshake
    #[from]
    #[from(chacha20poly1305::aead::Error)]
    #[display(inner)]
    Encryption(EncryptionError),

    /// noise handshake is complete, nothing to process.
    Complete,
}

/// Error indicating an attempt to use transport keys or session state before the Noise handshake
/// has completed.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display("incomplete Noise handshake")]
pub struct IncompleteHandshake;

/// Errors returned while advancing [`crate::NoiseState`].
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum NoiseError {
    /// received a non-empty payload from the remote peer when an empty payload
    /// was expected
    PayloadNotEmpty,

    /// unexpected input of {0} bytes received when waiting to write a handshake message
    UnexpectedInput(usize),

    /// outgoing payload is not allowed when reading the final handshake act
    PayloadNotAllowed,

    /// handshake is complete, no further advance is possible
    HandshakeComplete,

    /// handshake failed and cannot be resumed
    HandshakeFailed,

    /// cryptographic or framing error encountered during handshake processing
    #[display(inner)]
    #[from]
    Encryption(EncryptionError),
}
