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

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use cypher::zeroize_bytes;

use crate::error::EncryptionError;
use crate::NoiseNonce;

pub type SharedSecret = [u8; 32];

fn _nonce(nonce: NoiseNonce) -> Nonce {
    let mut chacha_nonce = [0u8; 12];
    chacha_nonce[4..].copy_from_slice(&nonce.to_le_bytes());
    *Nonce::from_slice(&chacha_nonce[..])
}

fn _cypher(key: &[u8]) -> ChaCha20Poly1305 {
    let key = Key::from_slice(key);
    ChaCha20Poly1305::new(key)
}

/// Encrypt a plaintext with associated data using the key and nonce.
///
/// # Returns
///
/// Returns the encrypted msg.
pub(crate) fn encrypt(
    key: &SharedSecret,
    nonce: NoiseNonce,
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let payload = Payload {
        msg: plaintext,
        aad: associated_data,
    };
    _cypher(key.as_ref()).encrypt(&_nonce(nonce), payload).map_err(EncryptionError::from)
}

/// Decrypts the ciphertext with key, nonce and associated data.
///
/// # Returns
///
/// Returns the decrypted msg.
pub(crate) fn decrypt(
    key: &SharedSecret,
    nonce: NoiseNonce,
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let payload = Payload {
        msg: ciphertext,
        aad: associated_data,
    };
    _cypher(key.as_ref()).decrypt(&_nonce(nonce), payload).map_err(EncryptionError::from)
}

pub(crate) fn rekey(k: &SharedSecret) -> SharedSecret {
    // Returns a new 32-byte cipher key as a pseudorandom function of k. If this function is not
    // specifically defined for some set of cipher functions, then it defaults to returning the
    // first 32 bytes from ENCRYPT(k, maxnonce, zerolen, zeros), where maxnonce equals 2^64-1,
    // zerolen is a zero-length byte sequence, and zeros is a sequence of 32 bytes filled with
    // zeros.
    let mut key_stream = encrypt(k, u64::MAX, &[], &[0u8; 32]).expect("error re-keying");
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&key_stream[..32]);
    zeroize_bytes(&mut key_stream);
    buf
}

#[cfg(test)]
mod test {
    use amplify::hex::FromHex;

    use super::*;

    #[test]
    fn chacha_nonce_follows_noise_spec_le64_layout() {
        // Noise §12.3 specifies 32 zero bits followed by the little-endian 64-bit counter.
        assert_eq!(_nonce(0).as_slice(), &[0u8; 12]);
        assert_eq!(_nonce(1).as_slice(), &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(_nonce(0x0102_0304_0506_0708).as_slice(), &[
            0, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
        ]);
        assert_eq!(_nonce(u64::MAX).as_slice(), &[
            0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ]);
    }

    #[test]
    fn chachapoly_rfc8439_appendix_a5() {
        // This vector's 96-bit nonce starts with the four zero bytes required by Noise.
        let key =
            Vec::<u8>::from_hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce = 0x0807_0605_0403_0201;
        let aad = Vec::<u8>::from_hex("f33388860000000000004e91").unwrap();
        // The two slashes preceding the UTF-8 quotes are part of the RFC plaintext.
        let plaintext = "Internet-Drafts are draft documents valid for a maximum of six months \
                         and may be updated, replaced, or obsoleted by other documents at any \
                         time. It is inappropriate to use Internet-Drafts as reference material \
                         or to cite them other than as /“work in progress./”";
        let ciphertext_and_tag = Vec::<u8>::from_hex(concat!(
            "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2",
            "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf",
            "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855",
            "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4",
            "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e",
            "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a",
            "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10",
            "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29",
            "a6ad5cb4022b02709b",
            "eead9d67890cbb22392336fea1851f38",
        ))
        .unwrap();
        assert_eq!(encrypt(&key, nonce, &aad, plaintext.as_bytes()).unwrap(), ciphertext_and_tag);
        assert_eq!(decrypt(&key, nonce, &aad, &ciphertext_and_tag).unwrap(), plaintext.as_bytes());
    }

    #[test]
    fn chachapoly_empty_message() {
        let key: SharedSecret = core::array::from_fn(|i| i as u8);
        // Known deterministic vector for k = [0..32], n = 0, ad = b"", pt = b""
        let empty_ct = encrypt(&key, 0, &[], &[]).unwrap();
        assert_eq!(empty_ct, Vec::<u8>::from_hex("10324f800a160bd9a1794255be7ec29d").unwrap());
        assert!(decrypt(&key, 0, &[], &empty_ct).unwrap().is_empty());
    }

    #[test]
    fn chachapoly_authenticates_key_nonce_ad_ciphertext_and_tag() {
        let key = [0x55; 32];
        let nonce = 7;
        let aad = b"associated-data";
        let plaintext = b"authenticated payload";
        let ct = encrypt(&key, nonce, aad, plaintext).unwrap();

        // Wrong key
        let mut wrong_key = key;
        wrong_key[0] ^= 1;
        assert!(matches!(decrypt(&wrong_key, nonce, aad, &ct), Err(EncryptionError::ChaCha(_))));

        // Wrong nonce
        assert!(matches!(decrypt(&key, nonce + 1, aad, &ct), Err(EncryptionError::ChaCha(_))));

        // Wrong or empty AD
        assert!(matches!(
            decrypt(&key, nonce, b"associated-datb", &ct),
            Err(EncryptionError::ChaCha(_))
        ));
        assert!(matches!(decrypt(&key, nonce, &[], &ct), Err(EncryptionError::ChaCha(_))));

        // 1-bit flip in ciphertext body and in 16-byte Poly1305 tag
        for idx in [0, plaintext.len() / 2, plaintext.len() - 1, plaintext.len(), ct.len() - 1] {
            let mut tampered = ct.clone();
            tampered[idx] ^= 0x80;
            assert!(matches!(
                decrypt(&key, nonce, aad, &tampered),
                Err(EncryptionError::ChaCha(_))
            ));
        }

        // Truncated ciphertexts (including shorter than 16-byte tag) and trailing byte
        for len in [0, 1, 15, ct.len() - 1] {
            assert!(matches!(
                decrypt(&key, nonce, aad, &ct[..len]),
                Err(EncryptionError::ChaCha(_))
            ));
        }
        let mut extended = ct;
        extended.push(0);
        assert!(matches!(decrypt(&key, nonce, aad, &extended), Err(EncryptionError::ChaCha(_))));
    }

    #[test]
    fn rekey_truncates_aead_tag_to_32_bytes() {
        let k = [0x42; 32];
        let full = encrypt(&k, u64::MAX, &[], &[0u8; 32]).unwrap();
        assert_eq!(full.len(), 48);
        let k1 = rekey(&k);
        assert_eq!(k1, full[..32]);
        assert_ne!(k1, k);
        assert_eq!(rekey(&k), k1);
        let k2 = rekey(&k1);
        assert_ne!(k2, k1);
        assert_ne!(k2, k);
    }
}
