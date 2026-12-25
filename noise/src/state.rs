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

use amplify::confined::{ConfinedDeque, U16MAX};
use cypher::{ct_eq, zeroize_bytes, Digest, EcPk, Ecdh};

use crate::cipher::{decrypt, encrypt, rekey, SharedSecret};
use crate::error::{EncryptionError, NoiseError};
use crate::hkdf::{hkdf_2, hkdf_3};
use crate::patterns::{HandshakePattern, Keyset, MessagePattern};
use crate::{ChainingKey, HandshakeHash, NoiseNonce};

pub(crate) const MAX_MSG_LEN: usize = U16MAX;
const TAG_LEN: usize = 16;

pub(crate) trait WithTruncated {
    fn with_truncated(temp_key: impl AsRef<[u8]>) -> Self;
}

impl WithTruncated for SharedSecret {
    fn with_truncated(temp_key: impl AsRef<[u8]>) -> Self {
        let mut key = [0u8; 32];
        match temp_key.as_ref().len() {
            32 => {
                key.copy_from_slice(temp_key.as_ref());
            }
            64 => {
                key.copy_from_slice(&temp_key.as_ref()[..32]);
            }
            x => {
                panic!(
                    "Noise protocol requires HASH function with output length either 32 or 64 \
                     bytes (a function outputting {x} bytes were given)"
                )
            }
        }
        key
    }
}

/// Noise `CipherState` object (Noise §5.1) managing an optional 32-byte `ChaChaPoly` symmetric key
/// `k` and 64-bit nonce counter `n`.
///
/// Key material is compared in constant time and automatically scrubbed from memory when rekeyed,
/// replaced, or dropped.
#[derive(Default)]
pub struct CipherState {
    k: Option<SharedSecret>,
    n: NoiseNonce,
}

impl PartialEq for CipherState {
    fn eq(&self, other: &Self) -> bool {
        match (&self.k, &other.k) {
            (Some(lhs), Some(rhs)) => ct_eq(lhs, rhs) && self.n == other.n,
            (None, None) => self.n == other.n,
            _ => false,
        }
    }
}

impl Eq for CipherState {}

impl Drop for CipherState {
    fn drop(&mut self) {
        if let Some(k) = &mut self.k {
            zeroize_bytes(k);
        }
    }
}

impl CipherState {
    /// Creates an unkeyed [`CipherState`] (`k = None`, `n = 0`).
    pub fn new() -> Self { CipherState { k: None, n: 0 } }

    /// Sets the symmetric cipher key `k` to `key` (zeroizing any prior key) and resets the nonce
    /// counter `n` to `0`.
    pub fn initialize_key(&mut self, key: SharedSecret) {
        if let Some(old) = &mut self.k {
            zeroize_bytes(old);
        }
        self.k = Some(key);
        self.n = 0;
    }

    /// Returns `true` if a symmetric cipher key has been initialized on this [`CipherState`].
    pub fn has_key(&self) -> bool { self.k.is_some() }

    /// Returns the current 64-bit nonce counter `n`.
    pub fn nonce(&self) -> NoiseNonce { self.n }

    /// Explicitly sets the 64-bit nonce counter `n` (for instance, for out-of-order transport
    /// protocols).
    pub fn set_nonce(&mut self, nonce: NoiseNonce) { self.n = nonce; }

    /// Encrypts `plaintext` with associated data `ad` using the current key and nonce, incrementing
    /// the nonce on success.
    ///
    /// If no key is initialized (`!self.has_key()`), `plaintext` is returned unencrypted without
    /// modifying the nonce. Returns [`EncryptionError::ExceedingMaxLength`] if the resulting frame
    /// exceeds 65,535 bytes, or [`EncryptionError::ChaCha`] if the nonce has reached `u64::MAX`.
    pub fn encrypt_with_ad(
        &mut self,
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        let msg_len = plaintext.len().saturating_add(if self.k.is_some() { TAG_LEN } else { 0 });
        if msg_len > MAX_MSG_LEN {
            return Err(EncryptionError::ExceedingMaxLength(msg_len));
        }
        if let Some(k) = &self.k {
            if self.n == u64::MAX {
                return Err(EncryptionError::ChaCha(chacha20poly1305::aead::Error));
            }
            // If k is non-empty returns ENCRYPT(k, n++, ad, plaintext).
            let ciphertext = encrypt(k, self.n, ad, plaintext)?;
            self.n += 1;
            Ok(ciphertext)
        } else {
            Ok(plaintext.to_vec())
        }
    }

    /// Decrypts and authenticates `ciphertext` with associated data `ad` using the current key and
    /// nonce, incrementing the nonce only upon successful authentication.
    ///
    /// If no key is initialized (`!self.has_key()`), `ciphertext` is returned as-is without
    /// modifying the nonce. Returns [`EncryptionError::ExceedingMaxLength`] if `ciphertext`
    /// exceeds 65,535 bytes, or [`EncryptionError::ChaCha`] if authentication fails or the nonce
    /// has reached `u64::MAX`.
    pub fn decrypt_with_ad(
        &mut self,
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        if ciphertext.len() > MAX_MSG_LEN {
            return Err(EncryptionError::ExceedingMaxLength(ciphertext.len()));
        }
        if let Some(k) = &self.k {
            if self.n == u64::MAX {
                return Err(EncryptionError::ChaCha(chacha20poly1305::aead::Error));
            }
            // If k is non-empty returns DECRYPT(k, n++, ad, ciphertext).
            // If an authentication failure occurs in DECRYPT() then n is not incremented and an
            // error is signaled to the caller.
            let plaintext = decrypt(k, self.n, ad, ciphertext)?;
            self.n += 1;
            Ok(plaintext)
        } else {
            Ok(ciphertext.to_vec())
        }
    }

    /// Replaces the current cipher key `k` with a one-way pseudorandomly derived key per Noise
    /// §4.2 / §11.3 (`REKEY(k)`), scrubbing the previous key and leaving the nonce counter
    /// unchanged.
    ///
    /// # Panics
    ///
    /// Panics if the key was not initialized, i.e. `self.has_key() == false`.
    pub fn rekey(&mut self) {
        let k = self.k.as_mut().expect("rekeying un-initialized key is prohibited");
        let next = rekey(k);
        zeroize_bytes(k);
        *k = next;
    }
}

/// Noise `SymmetricState` object (Noise §5.2) maintaining a [`CipherState`], chaining key `ck`,
/// and transcript hash `h` during a handshake.
pub struct SymmetricState<D: Digest> {
    cipher: CipherState,
    ck: ChainingKey<D>,
    h: HandshakeHash<D>,
    was_split: bool,
}

impl<D: Digest> PartialEq for SymmetricState<D> {
    fn eq(&self, other: &Self) -> bool {
        self.cipher == other.cipher
            && ct_eq(self.ck.as_ref(), other.ck.as_ref())
            && self.h == other.h
            && self.was_split == other.was_split
    }
}

impl<D: Digest> Eq for SymmetricState<D> {}

impl<D: Digest> Drop for SymmetricState<D> {
    fn drop(&mut self) { zeroize_bytes(self.ck.as_mut()); }
}

impl<D: Digest> SymmetricState<D> {
    /// Initializes a [`SymmetricState`] from the ASCII `protocol_name` per Noise §5.2
    /// (`InitializeSymmetric`).
    pub fn with<const HASHLEN: usize>(protocol_name: String) -> Self {
        debug_assert_eq!(HASHLEN, D::DIGEST_SIZE);
        let len = protocol_name.len();
        let h = if len <= HASHLEN {
            let mut h = [0u8; HASHLEN];
            h[..len].copy_from_slice(protocol_name.as_bytes());
            D::output_from_slice(&h).unwrap_or_else(|| unreachable!())
        } else {
            D::digest(protocol_name.as_bytes())
        };
        let cipher = CipherState::new();
        Self {
            cipher,
            h,
            ck: h,
            was_split: false,
        }
    }

    /// Mixes `input_key_material` into the chaining key `ck` via HKDF and initializes the inner
    /// [`CipherState`] key (`MixKey`).
    pub fn mix_key(&mut self, input_key_material: impl AsRef<[u8]>) {
        let (ck, mut temp_key) = hkdf_2::<D>(&self.ck, input_key_material);
        zeroize_bytes(self.ck.as_mut());
        self.ck = ck;
        let truncated = SharedSecret::with_truncated(temp_key.as_ref());
        zeroize_bytes(temp_key.as_mut());
        self.cipher.initialize_key(truncated);
    }

    /// Mixes `data` into the handshake transcript hash `h = HASH(h || data)` (`MixHash`).
    pub fn mix_hash(&mut self, data: impl AsRef<[u8]>) {
        self.h = D::digest_concat([self.h.as_ref(), data.as_ref()]);
    }

    /// Mixes pre-shared key material into `ck`, `h`, and the inner [`CipherState`] via 3-output
    /// HKDF (`MixKeyAndHash`).
    // TODO: Use in PSK
    #[allow(dead_code)]
    pub fn mix_key_and_hash(&mut self, input_key_material: impl AsRef<[u8]>) {
        // Sets ck, temp_h, temp_k = HKDF(ck, input_key_material, 3).
        let (ck, temp_h, mut temp_k) = hkdf_3::<D>(&self.ck, input_key_material);
        zeroize_bytes(self.ck.as_mut());
        self.ck = ck;

        // Calls MixHash(temp_h).
        self.mix_hash(temp_h);

        // If HASHLEN is 64, then truncates temp_k to 32 bytes.
        // Calls InitializeKey(temp_k).
        let truncated = SharedSecret::with_truncated(temp_k.as_ref());
        zeroize_bytes(temp_k.as_mut());
        self.cipher.initialize_key(truncated);
    }

    /// Returns the finalized handshake transcript hash `h` for channel binding.
    ///
    /// # Panics
    ///
    /// Panics if called before [`Self::split`].
    pub fn get_handshake_hash(&self) -> HandshakeHash<D> {
        if !self.was_split {
            panic!(
                "SymmetricState::get_handshake_hash must be called only after \
                 SymmetricState::split"
            )
        }
        self.h
    }

    /// Encrypts `plaintext` using the current handshake hash `h` as associated data and mixes the
    /// resulting ciphertext into `h` (`EncryptAndHash`).
    pub fn encrypt_and_hash(
        &mut self,
        plaintext: impl AsRef<[u8]>,
    ) -> Result<Vec<u8>, EncryptionError> {
        // ciphertext = EncryptWithAd(h, plaintext), calls MixHash(ciphertext), and returns
        // ciphertext. Note that if k is empty, the EncryptWithAd() call will set ciphertext equal
        // to plaintext.
        let ciphertext = self.cipher.encrypt_with_ad(self.h.as_ref(), plaintext.as_ref())?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    /// Decrypts `ciphertext` using the current handshake hash `h` as associated data and mixes
    /// `ciphertext` into `h` on success (`DecryptAndHash`).
    pub fn decrypt_and_hash(
        &mut self,
        ciphertext: impl AsRef<[u8]>,
    ) -> Result<Vec<u8>, EncryptionError> {
        // plaintext = DecryptWithAd(h, ciphertext), calls MixHash(ciphertext), and returns
        // plaintext. Note that if k is empty, the DecryptWithAd() call will set plaintext equal to
        // ciphertext.
        let plaintext = self.cipher.decrypt_with_ad(self.h.as_ref(), ciphertext.as_ref())?;
        self.mix_hash(&ciphertext);
        Ok(plaintext)
    }

    /// Derives a pair of directional transport [`CipherState`] instances `(c1, c2)` from the final
    /// chaining key `ck` (`Split`).
    pub fn split(&mut self) -> (CipherState, CipherState) {
        // Sets temp_k1, temp_k2 = HKDF(ck, zerolen, 2).
        let (mut temp_k1, mut temp_k2) = hkdf_2::<D>(&self.ck, []);
        zeroize_bytes(self.ck.as_mut());

        // If HASHLEN is 64, then truncates temp_k1 and temp_k2 to 32 bytes.
        let k1 = SharedSecret::with_truncated(temp_k1.as_ref());
        let k2 = SharedSecret::with_truncated(temp_k2.as_ref());
        zeroize_bytes(temp_k1.as_mut());
        zeroize_bytes(temp_k2.as_mut());

        // Creates two new CipherState objects c1 and c2.
        let mut c1 = CipherState::new();
        let mut c2 = CipherState::new();

        // Calls c1.InitializeKey(temp_k1) and c2.InitializeKey(temp_k2).
        c1.initialize_key(k1);
        c2.initialize_key(k2);

        self.was_split = true;

        // Returns the pair (c1, c2).
        (c1, c2)
    }
}

/// Noise `HandshakeState` object (Noise §5.3) tracking message patterns, key material, and
/// `SymmetricState` across handshake acts.
#[derive(Eq, PartialEq)]
pub struct HandshakeState<E: Ecdh, D: Digest> {
    state: SymmetricState<D>,
    is_initiator: bool,
    keyset: Keyset<E>,
    handshake_pattern: HandshakePattern,
    read_message_patterns: ConfinedDeque<&'static [MessagePattern], 0, 2>,
    write_message_patterns: ConfinedDeque<&'static [MessagePattern], 0, 2>,
}

impl<E: Ecdh, D: Digest> HandshakeState<E, D> {
    /// Initialize(handshake_pattern, initiator, prologue, s, e, rs, re): Takes a valid
    /// handshake_pattern (see Section 7) and an initiator boolean specifying this party's role
    /// as either initiator or responder.
    ///
    /// Takes a prologue byte sequence which may be zero-length, or which may contain context
    /// information that both parties want to confirm is identical (see Section 6).
    ///
    /// Takes a set of DH key pairs (s, e) and public keys (rs, re) for initializing local
    /// variables, any of which may be empty. Public keys are only passed in if the
    /// handshake_pattern uses pre-messages (see Section 7). The ephemeral values (e, re) are
    /// typically left empty, since they are created and exchanged during the handshake; but
    /// there are exceptions (see Section 10).
    ///
    /// Performs the following steps:
    ///
    /// Derives a protocol_name byte sequence by combining the names for the handshake pattern
    /// and crypto functions, as specified in Section 8.
    ///
    /// Calls InitializeSymmetric(protocol_name).
    ///
    /// Calls MixHash(prologue).
    ///
    /// Sets the initiator, s, e, rs, and re variables to the corresponding arguments.
    ///
    /// Calls MixHash() once for each public key listed in the pre-messages from
    /// handshake_pattern, with the specified public key as input (see Section 7 for an
    /// explanation of pre-messages). If both initiator and responder have pre-messages, the
    /// initiator's public keys are hashed first. If multiple public keys are listed in either
    /// party's pre-message, the public keys are hashed in the order that they are listed.
    ///
    /// Sets message_patterns to the message patterns from handshake_pattern.
    pub fn initialize<const HASHLEN: usize>(
        handshake_pattern: HandshakePattern,
        is_initiator: bool,
        prologue: &[u8],
        keyset: Keyset<E>,
    ) -> Self {
        debug_assert_eq!(HASHLEN, D::DIGEST_SIZE);
        let mut name_components = vec![s!("Noise")];
        let curve_name = match E::Pk::CURVE_NAME {
            "Curve25519" => "25519",
            "Secp256k1" => "secp256k1",
            "Edwards25519" => "Edwards25519", // ECDH over Edwards-coordinate version of Curve25519
            unsupported => {
                unimplemented!("curve {unsupported} is not supported by the Noise library")
            }
        };
        let hash_name = match D::NAME {
            "SHA-256" => "SHA256",
            "SHA-512" => "SHA512",
            "BLAKE2s-256" => "BLAKE2s",
            "BLAKE2b-512" => "BLAKE2b",
            other => other,
        };
        name_components.push(handshake_pattern.to_string());
        name_components.push(curve_name.to_owned());
        name_components.push("ChaChaPoly".to_owned());
        name_components.push(hash_name.to_owned());
        let protocol_name = name_components.join("_");

        let mut state = SymmetricState::<D>::with::<HASHLEN>(protocol_name);
        state.mix_hash(prologue);

        for pre_msg in handshake_pattern.pre_messages() {
            if let Some(key) = keyset.pre_message_key(*pre_msg, is_initiator) {
                state.mix_hash(key.to_pk_compressed().as_ref())
            }
        }

        let write_message_patterns = ConfinedDeque::from_iter_checked(
            handshake_pattern.message_patterns(is_initiator).iter().copied(),
        );
        let read_message_patterns = ConfinedDeque::from_iter_checked(
            handshake_pattern.message_patterns(!is_initiator).iter().copied(),
        );

        Self {
            handshake_pattern,
            read_message_patterns,
            write_message_patterns,
            is_initiator,
            keyset,
            state,
        }
    }

    /// Takes a payload byte sequence which may be zero-length
    ///
    /// # Errors
    ///
    /// If any EncryptAndHash() call returns an error
    fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        match self.write_message_patterns.pop_front() {
            Some(seq) => {
                let msg_len = self.pattern_overhead_len(seq).saturating_add(payload.len());
                if msg_len > MAX_MSG_LEN {
                    return Err(EncryptionError::ExceedingMaxLength(msg_len));
                }
                let mut message_buffer = Vec::<u8>::new();
                // 1. Fetches and deletes the next message pattern from message_patterns, then
                // sequentially processes each token from the message pattern:
                //   - For "e": Sets e (which must be empty) to GENERATE_KEYPAIR(). Appends
                //     e.public_key to the buffer. Calls MixHash(e.public_key).
                //   - For "s": Appends EncryptAndHash(s.public_key) to the buffer.
                //   - For "ee": Calls MixKey(DH(e, re)).
                //   - For "es": Calls MixKey(DH(e, rs)) if initiator, MixKey(DH(s, re)) if
                //     responder.
                //   - For "se": Calls MixKey(DH(s, re)) if initiator, MixKey(DH(e, rs)) if
                //     responder.
                //   - For "ss": Calls MixKey(DH(s, rs)).

                for pat in seq {
                    match pat {
                        MessagePattern::E => {
                            debug_assert!(self.keyset.e.is_none());

                            let (e, pubkey) = E::generate_keypair();
                            let pk = pubkey.to_pk_compressed();
                            message_buffer.extend(pk.as_ref());

                            self.state.mix_hash(pk);
                            self.keyset.e = Some(e);
                        }
                        MessagePattern::S => {
                            let s = self.keyset.expect_s().to_pk()?.to_pk_compressed();
                            let enc = self.state.encrypt_and_hash(s)?;
                            message_buffer.extend(&enc)
                        }
                        MessagePattern::EE => self
                            .state
                            .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_re())?),
                        MessagePattern::ES if self.is_initiator => self
                            .state
                            .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_rs())?),
                        MessagePattern::ES => self
                            .state
                            .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_re())?),
                        MessagePattern::SE if self.is_initiator => self
                            .state
                            .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_re())?),
                        MessagePattern::SE => self
                            .state
                            .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_rs())?),
                        MessagePattern::SS => self
                            .state
                            .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_rs())?),
                    };
                }

                // 2. Appends EncryptAndHash(payload) to the buffer.
                message_buffer.extend(self.state.encrypt_and_hash(payload)?);
                Ok(message_buffer)
            }
            None => unreachable!("no handshake message left to write"),
        }
    }

    /// Returns the plaintext payload of a Noise handshake message.
    ///
    /// # Errors
    ///
    /// If any DecryptAndHash() call returns an error
    fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        match self.read_message_patterns.pop_front() {
            Some(seq) => {
                if message.len() > MAX_MSG_LEN {
                    return Err(EncryptionError::ExceedingMaxLength(message.len()));
                }
                let mut pos = 0usize;

                // Performs the following steps:
                //
                // 1. Fetches and deletes the next message pattern from message_patterns, then
                // sequentially processes each token from the message pattern:
                //   - For "e": Sets re (which must be empty) to the next DHLEN bytes from the
                //     message. Calls MixHash(re.public_key).
                //   - For "s": Sets temp to the next DHLEN + 16 bytes of the message if HasKey() ==
                //     True, or to the next DHLEN bytes otherwise. Sets rs (which must be empty) to
                //     DecryptAndHash(temp).
                //   - For "ee": Calls MixKey(DH(e, re)).
                //   - For "es": Calls MixKey(DH(e, rs)) if initiator, MixKey(DH(s, re)) if
                //     responder.
                //   - For "se": Calls MixKey(DH(s, re)) if initiator, MixKey(DH(e, rs)) if
                //     responder.
                //   - For "ss": Calls MixKey(DH(s, rs)).
                for pat in seq {
                    match pat {
                        MessagePattern::E => {
                            debug_assert!(self.keyset.re.is_none());

                            let next_pos = pos + E::Pk::COMPRESSED_LEN;
                            let slice = message
                                .get(pos..next_pos)
                                .ok_or_else(cypher::EcPkInvalid::default)?;
                            let re = E::Pk::from_pk_compressed_slice(slice)?;
                            pos = next_pos;

                            self.state.mix_hash(re.to_pk_compressed());
                            self.keyset.re = Some(re);
                        }
                        MessagePattern::S => {
                            debug_assert!(self.keyset.rs.is_none());
                            let has_key = self.state.cipher.has_key();
                            let len = match has_key {
                                true => E::Pk::COMPRESSED_LEN + 16,
                                false => E::Pk::COMPRESSED_LEN,
                            };
                            let next_pos = pos + len;
                            let slice =
                                message.get(pos..next_pos).ok_or_else(|| match has_key {
                                    true => EncryptionError::ChaCha(chacha20poly1305::aead::Error),
                                    false => {
                                        EncryptionError::InvalidPk(cypher::EcPkInvalid::default())
                                    }
                                })?;
                            let temp = self.state.decrypt_and_hash(slice)?;
                            self.keyset.rs = Some(E::Pk::from_pk_compressed_slice(&temp)?);
                            pos = next_pos;
                        }
                        MessagePattern::EE => {
                            self.state
                                .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_re())?);
                        }
                        MessagePattern::ES if self.is_initiator => {
                            self.state
                                .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_rs())?);
                        }
                        MessagePattern::ES => {
                            self.state
                                .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_re())?);
                        }
                        MessagePattern::SE if self.is_initiator => {
                            self.state
                                .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_re())?);
                        }
                        MessagePattern::SE => {
                            self.state
                                .mix_key(self.keyset.expect_e().ecdh(self.keyset.expect_rs())?);
                        }
                        MessagePattern::SS => {
                            self.state
                                .mix_key(self.keyset.expect_s().ecdh(self.keyset.expect_rs())?);
                        }
                    }
                }

                // 2. Calls DecryptAndHash() on the remaining bytes of the message.
                self.state.decrypt_and_hash(&message[pos..])
            }
            None => unreachable!("no handshake message left to read"),
        }
    }

    /// Provides information about next message length which should be read from a network stream.
    fn next_read_len(&self) -> usize {
        self.read_message_patterns.front().map_or(0, |seq| self.pattern_overhead_len(seq))
    }

    fn pattern_overhead_len(&self, seq: &[MessagePattern]) -> usize {
        let mut pos = 0;
        let mut had_key = self.state.cipher.has_key();
        for pat in seq {
            match pat {
                MessagePattern::E => {
                    pos += E::Pk::COMPRESSED_LEN;
                }
                MessagePattern::S if had_key => {
                    pos += E::Pk::COMPRESSED_LEN + TAG_LEN;
                }
                MessagePattern::S => {
                    pos += E::Pk::COMPRESSED_LEN;
                }
                MessagePattern::EE
                | MessagePattern::ES
                | MessagePattern::SE
                | MessagePattern::SS => {
                    had_key = true;
                }
            }
        }
        if had_key {
            pos += TAG_LEN;
        }
        pos
    }

    fn into_next_state(mut self) -> NoiseState<E, D> {
        if !self.read_message_patterns.is_empty() || !self.write_message_patterns.is_empty() {
            return NoiseState::Handshake(self);
        }

        // 3. Split after the final payload, whether we read it or wrote it.
        let (c1, c2) = self.state.split();
        let (sending_cipher, receiving_cipher) =
            if self.is_initiator { (c1, c2) } else { (c2, c1) };
        NoiseState::Active {
            sending_cipher,
            receiving_cipher,
            handshake_hash: self.state.get_handshake_hash(),
            remote_static_pubkey: self.keyset.rs,
        }
    }
}

/// High-level SANS-IO state machine driving a Noise handshake through to split transport
/// [`CipherState`]s.
#[derive(Eq, PartialEq)]
pub enum NoiseState<E: Ecdh, D: Digest> {
    /// Initiator's initial state prior to writing the first handshake message.
    AwaitWrite(HandshakeState<E, D>),
    /// Handshake in progress awaiting the next incoming message from the remote peer.
    Handshake(HandshakeState<E, D>),
    /// Terminal state entered after any cryptographic or framing failure during the handshake.
    Failed,
    /// Handshake completed and split into directional transport ciphers.
    Active {
        /// [`CipherState`] used to encrypt outgoing transport messages.
        sending_cipher: CipherState,
        /// [`CipherState`] used to decrypt incoming transport messages.
        receiving_cipher: CipherState,
        /// Finalized handshake transcript hash `h` suitable for channel binding (e.g. Eidolon).
        handshake_hash: HandshakeHash<D>,
        /// Remote peer's static public key, if exchanged or known during the handshake.
        remote_static_pubkey: Option<E::Pk>,
    },
}

impl<E: Ecdh, D: Digest> NoiseState<E, D> {
    /// Initializes a new [`NoiseState`] machine for `handshake_pattern` as initiator
    /// (`is_initiator == true`) or responder (`is_initiator == false`), mixing in `prologue` and
    /// any pre-message keys from `keyset`.
    ///
    /// `HASHLEN` must equal `D::DIGEST_SIZE` (`32` or `64`).
    pub fn initialize<const HASHLEN: usize>(
        handshake_pattern: HandshakePattern,
        is_initiator: bool,
        prologue: &[u8],
        keyset: Keyset<E>,
    ) -> Self {
        debug_assert_eq!(HASHLEN, D::DIGEST_SIZE);

        let handshake = HandshakeState::initialize::<HASHLEN>(
            handshake_pattern,
            is_initiator,
            prologue,
            keyset,
        );
        match is_initiator {
            true => Self::AwaitWrite(handshake),
            false => Self::Handshake(handshake),
        }
    }

    /// Advances the handshake with empty payloads. Returns the next message
    /// to send, or an empty vector if no reply is required.
    pub fn advance(&mut self, input: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let (output, payload) = self.advance_with_payload(input, &[])?;
        if !payload.is_empty() {
            Err(NoiseError::PayloadNotEmpty)
        } else {
            Ok(output)
        }
    }

    /// Returns the outgoing handshake message and the received payload.
    /// After completion, further calls return [`NoiseError::HandshakeComplete`].
    /// A read or write error discards the handshake and further calls return
    /// [`NoiseError::HandshakeFailed`].
    pub fn advance_with_payload(
        &mut self,
        input: &[u8],
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), NoiseError> {
        // Moving the handshake out lets each `?` discard it on failure (Noise §5).
        let (mut handshake, read_payload) = match std::mem::replace(self, Self::Failed) {
            Self::AwaitWrite(handshake) => {
                if !input.is_empty() {
                    return Err(NoiseError::UnexpectedInput(input.len()));
                }
                (handshake, vec![])
            }
            Self::Handshake(mut handshake) => {
                let read_payload = handshake.read_message(input)?;
                (handshake, read_payload)
            }
            active @ Self::Active { .. } => {
                *self = active;
                return Err(NoiseError::HandshakeComplete);
            }
            Self::Failed => return Err(NoiseError::HandshakeFailed),
        };
        let output = if handshake.write_message_patterns.is_empty() {
            if !payload.is_empty() {
                return Err(NoiseError::PayloadNotAllowed);
            }
            vec![]
        } else {
            handshake.write_message(payload)?
        };
        *self = handshake.into_next_state();
        Ok((output, read_payload))
    }

    /// Provides information about next message length which should be read from a network stream.
    pub fn next_read_len(&self) -> usize {
        match self {
            NoiseState::AwaitWrite(_) => 0,
            NoiseState::Handshake(handshake) => handshake.next_read_len(),
            NoiseState::Active { .. } | NoiseState::Failed => 0,
        }
    }

    /// Returns the finalized [`HandshakeHash`] once the handshake has reached
    /// [`NoiseState::Active`], or `None` otherwise.
    pub fn get_handshake_hash(&self) -> Option<HandshakeHash<D>> {
        match self {
            NoiseState::AwaitWrite(_) | NoiseState::Handshake(_) | NoiseState::Failed => None,
            NoiseState::Active { handshake_hash, .. } => Some(*handshake_hash),
        }
    }

    /// Returns the remote peer's static public key once the handshake has reached
    /// [`NoiseState::Active`] (if the handshake pattern included a remote static key), or `None`
    /// otherwise.
    pub fn get_remote_static_key(&self) -> Option<E::Pk> {
        match self {
            NoiseState::AwaitWrite(_) | NoiseState::Handshake(_) | NoiseState::Failed => None,
            NoiseState::Active {
                remote_static_pubkey,
                ..
            } => remote_static_pubkey.clone(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn nn(initiator: bool) -> NoiseState<cypher::x25519::PrivateKey, cypher::Sha256> {
        NoiseState::initialize::<32>(HandshakePattern::nn(), initiator, &[], Keyset::noise_nn())
    }

    // Noise §5.3 consumes each message pattern once. NN has one write and one read per
    // party. Check the internal guards separately from the public transition to Active.
    #[test]
    #[should_panic(expected = "no handshake message left to write")]
    fn nn_initiator_cannot_write_a_second_handshake_message() {
        let mut initiator = nn(true);
        let first = initiator.advance(&[]).unwrap();
        assert_eq!(first.len(), 32);
        let NoiseState::Handshake(mut handshake) = initiator else {
            panic!("expected to be waiting for the responder");
        };
        let _ = handshake.write_message(&[]);
    }

    #[test]
    #[should_panic(expected = "no handshake message left to read")]
    fn nn_responder_cannot_read_the_first_message_twice() {
        let (first, _) = nn(true).advance_with_payload(&[], b"ping").unwrap();
        let NoiseState::Handshake(mut handshake) = nn(false) else {
            panic!("expected to be waiting for the initiator");
        };
        assert_eq!(handshake.read_message(&first).unwrap(), b"ping");
        assert_eq!(handshake.next_read_len(), 0);
        let _ = handshake.read_message(&first);
    }

    #[test]
    fn nn_splits_on_the_last_message() {
        let (mut initiator, mut responder) = (nn(true), nn(false));
        let (first, _) = initiator.advance_with_payload(&[], b"ping").unwrap();
        let (last, request) = responder.advance_with_payload(&first, b"pong").unwrap();
        assert_eq!(request, b"ping");
        let hash = responder.get_handshake_hash().expect("final write must finish the handshake");
        let (output, reply) = initiator.advance_with_payload(&last, &[]).unwrap();
        assert!(output.is_empty());
        assert_eq!(reply, b"pong");
        assert_eq!(initiator.get_handshake_hash(), Some(hash));
        assert_eq!(responder.advance(&[]), Err(NoiseError::HandshakeComplete));
        assert_eq!(responder.get_handshake_hash(), Some(hash));
    }

    #[test]
    fn nn_crypto_failure_is_terminal() {
        use NoiseError::Encryption;

        let (mut initiator, mut responder) = (nn(true), nn(false));
        let first = initiator.advance(&[]).unwrap();
        let mut reply = nn(false).advance(&first).unwrap();

        *reply.last_mut().unwrap() ^= 1;
        assert!(matches!(initiator.advance(&reply), Err(Encryption(EncryptionError::ChaCha(_)))));
        *reply.last_mut().unwrap() ^= 1;
        assert!(matches!(responder.advance(&[0; 32]), Err(Encryption(EncryptionError::Ecdh(_)))));

        for (mut state, valid_message) in [(initiator, reply), (responder, first)] {
            assert!(matches!(state, NoiseState::Failed));
            assert_eq!(state.advance(&valid_message), Err(NoiseError::HandshakeFailed));
        }
    }

    #[test]
    fn static_key_is_parsed_after_ephemeral() {
        use cypher::x25519::PrivateKey;
        use cypher::EcSk;

        use crate::{InitiatorPattern, OneWayPattern};

        // `s` follows `e` in one message: unkeyed in IN (`e, s`), keyed in XX (`e, ee, s, es`).
        for (initiator, responder) in [
            (InitiatorPattern::Immediately, OneWayPattern::No),
            (InitiatorPattern::Xmitted, OneWayPattern::Xmitted),
        ] {
            let pattern = HandshakePattern {
                initiator,
                responder,
            };
            let (alice_s, alice_pk) = PrivateKey::generate_keypair();
            let (bob_s, bob_pk) = PrivateKey::generate_keypair();
            let party = |is_initiator, s| -> NoiseState<PrivateKey, cypher::Sha256> {
                let keyset = Keyset {
                    e: None,
                    s: Some(s),
                    re: None,
                    rs: None,
                };
                NoiseState::initialize::<32>(pattern, is_initiator, &[], keyset)
            };
            let (mut alice, mut bob) = (party(true, alice_s), party(false, bob_s));

            // Each side reads exactly `next_read_len()` bytes, as a stream transport does.
            let mut message = alice.advance(&[]).unwrap();
            let (mut reader, mut writer) = (&mut bob, &mut alice);
            while !message.is_empty() {
                assert_eq!(reader.next_read_len(), message.len());
                message = reader.advance(&message).unwrap();
                std::mem::swap(&mut reader, &mut writer);
            }

            assert!(alice.get_handshake_hash().is_some());
            assert_eq!(alice.get_handshake_hash(), bob.get_handshake_hash());
            assert_eq!(bob.get_remote_static_key(), Some(alice_pk));
            let bob_sent_static = responder == OneWayPattern::Xmitted;
            assert_eq!(alice.get_remote_static_key(), bob_sent_static.then_some(bob_pk));
        }
    }

    #[test]
    fn unexpected_input_or_disallowed_payload_fails_handshake_cleanly() {
        let mut initiator = nn(true);
        assert_eq!(initiator.advance(&[0x01, 0x02]), Err(NoiseError::UnexpectedInput(2)));
        assert!(matches!(initiator, NoiseState::Failed));
        assert_eq!(initiator.advance(&[]), Err(NoiseError::HandshakeFailed));

        let (mut initiator, mut responder) = (nn(true), nn(false));
        let act1 = initiator.advance(&[]).unwrap();
        let act2 = responder.advance(&act1).unwrap();
        assert_eq!(
            initiator.advance_with_payload(&act2, b"unexpected-trailing-payload"),
            Err(NoiseError::PayloadNotAllowed)
        );
        assert!(matches!(initiator, NoiseState::Failed));
    }
}
