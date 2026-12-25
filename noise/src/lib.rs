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

#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure-Rust SANS-IO implementation of the [Noise Protocol Framework]
//! parameterized over generic elliptic-curve and digest traits from
//! `cyphergraphy` (`cypher`).
//!
//! Note that while the Cargo package is named `noise-framework`, the library
//! crate name is `noise` (`use noise::*;`). It is also re-exported as
//! `cyphernet::encrypt::noise` when the `noise-framework` (or `noise_*`)
//! feature is enabled on the `cyphernet` crate.
//!
//! ## Supported primitives and patterns
//!
//! - **Interactive fundamental handshake patterns**: `NN`, `NK`, `NX`, `XN`, `XK`, `XX`, `KN`,
//!   `KK`, `KX`, `IN`, `IK`, and `IX` constructed via [`HandshakePattern`], [`InitiatorPattern`],
//!   and [`OneWayPattern`].
//! - **AEAD cipher**: `ChaChaPoly` (`ChaCha20-Poly1305` per RFC 8439, maximum Noise message size of
//!   65,535 bytes).
//! - **Diffie-Hellman curves**: any [`cypher::Ecdh`] implementation whose curve is `"Curve25519"`
//!   (`25519`), `"Secp256k1"` (`secp256k1`), or `"Edwards25519"`.
//! - **Hash functions**: any [`cypher::Digest`] implementation with a 32-byte or 64-byte output
//!   (such as `SHA256`).
//!
//! ## Feature flags
//!
//! - `x25519`: enables X25519 ECDH and key generation in `cyphergraphy`.
//! - `secp256k1`: enables Secp256k1 support and key generation in `cyphergraphy`.
//! - `sha2`: enables SHA-2 (`Sha256`) digest support in `cyphergraphy` via `cypherhash`.
//! - `ripemd`: enables `Ripemd160` digest support in `cyphergraphy` via `cypherhash`.
//!
//! ## Example
//!
//! ```
//! use cypher::{x25519, Sha256};
//! use noise::{HandshakePattern, Keyset, NoiseState};
//!
//! let mut initiator = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
//!     HandshakePattern::nn(),
//!     true,
//!     b"prologue",
//!     Keyset::noise_nn(),
//! );
//! let mut responder = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
//!     HandshakePattern::nn(),
//!     false,
//!     b"prologue",
//!     Keyset::noise_nn(),
//! );
//!
//! let act1 = initiator.advance(&[]).unwrap();
//! let act2 = responder.advance(&act1).unwrap();
//! let done = initiator.advance(&act2).unwrap();
//! assert!(done.is_empty());
//! assert_eq!(initiator.get_handshake_hash(), responder.get_handshake_hash());
//!
//! if let (
//!     NoiseState::Active {
//!         sending_cipher: mut tx,
//!         ..
//!     },
//!     NoiseState::Active {
//!         receiving_cipher: mut rx,
//!         ..
//!     },
//! ) = (initiator, responder)
//! {
//!     let ciphertext = tx.encrypt_with_ad(b"aad", b"hello cyphernet").unwrap();
//!     let plaintext = rx.decrypt_with_ad(b"aad", &ciphertext).unwrap();
//!     assert_eq!(plaintext, b"hello cyphernet");
//! }
//! ```
//!
//! [Noise Protocol Framework]: http://noiseprotocol.org/noise.html

#[macro_use]
extern crate amplify;

pub mod error;
mod patterns;
mod cipher;
mod hkdf;
mod state;
#[cfg(test)]
mod tests;

pub use patterns::{HandshakePattern, InitiatorPattern, Keyset, OneWayPattern};
pub use state::{CipherState, NoiseState};

/// 32-byte symmetric AEAD cipher key.
pub type SymmetricKey = [u8; 32];
/// HKDF chaining key (`ck`) whose byte length matches the output size of digest `D`.
pub type ChainingKey<D> = <D as cypher::Digest>::Output;
/// Transcript handshake hash (`h`) whose byte length matches the output size of digest `D`.
pub type HandshakeHash<D> = <D as cypher::Digest>::Output;
/// 64-bit counter nonce (`n`) used by [`CipherState`]; `u64::MAX` is reserved for rekeying.
pub type NoiseNonce = u64;
