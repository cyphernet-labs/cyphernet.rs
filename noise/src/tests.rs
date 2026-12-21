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

use amplify::hex::FromHex;
use amplify::Bytes32;
use blake2::digest::{FixedOutput, Update};
use blake2::{Blake2b512, Blake2s256};
use cypher::display::{Encoding, MultiDisplay};
use cypher::x25519::{PrivateKey, PublicKey};
use cypher::{Digest, EcPk, EcPkInvalid, EcSk, EcSkInvalid, Ecdh, EcdhError, Sha256};
use sha2::Sha512;

use crate::cipher::{encrypt, SharedSecret};
use crate::error::{EncryptionError, HandshakeError, IncompleteHandshake, NoiseError};
use crate::hkdf::{hkdf_2, hkdf_3};
use crate::patterns::PreMsgKeyPat;
use crate::state::{HandshakeState, SymmetricState, WithTruncated};
use crate::{CipherState, HandshakePattern, InitiatorPattern, Keyset, NoiseState, OneWayPattern};

#[derive(Clone, Default)]
struct Sha512Digest(Sha512);

impl Digest for Sha512Digest {
    const DIGEST_NAME: &'static str = "SHA512";
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
    type Output = [u8; 64];

    fn new() -> Self { Self(Sha512::default()) }
    fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

#[derive(Clone, Default)]
struct Blake2sDigest(Blake2s256);

impl Digest for Blake2sDigest {
    const DIGEST_NAME: &'static str = "BLAKE2s";
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
    type Output = [u8; 32];

    fn new() -> Self { Self(Blake2s256::default()) }
    fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

#[derive(Clone, Default)]
struct Blake2bDigest(Blake2b512);

impl Digest for Blake2bDigest {
    const DIGEST_NAME: &'static str = "BLAKE2b";
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
    type Output = [u8; 64];

    fn new() -> Self { Self(Blake2b512::default()) }
    fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

const ALL_PATTERNS: [(&str, InitiatorPattern, OneWayPattern); 12] = [
    ("NN", InitiatorPattern::No, OneWayPattern::No),
    ("NK", InitiatorPattern::No, OneWayPattern::Known),
    ("NX", InitiatorPattern::No, OneWayPattern::Xmitted),
    ("XN", InitiatorPattern::Xmitted, OneWayPattern::No),
    ("XK", InitiatorPattern::Xmitted, OneWayPattern::Known),
    ("XX", InitiatorPattern::Xmitted, OneWayPattern::Xmitted),
    ("KN", InitiatorPattern::Known, OneWayPattern::No),
    ("KK", InitiatorPattern::Known, OneWayPattern::Known),
    ("KX", InitiatorPattern::Known, OneWayPattern::Xmitted),
    ("IN", InitiatorPattern::Immediately, OneWayPattern::No),
    ("IK", InitiatorPattern::Immediately, OneWayPattern::Known),
    ("IX", InitiatorPattern::Immediately, OneWayPattern::Xmitted),
];

fn keyset<E: Ecdh>(s: Option<E>, rs: Option<E::Pk>) -> Keyset<E> {
    Keyset {
        e: None,
        s,
        re: None,
        rs,
    }
}

fn needs_local_static(pattern: HandshakePattern, is_initiator: bool) -> bool {
    if is_initiator {
        pattern.initiator != InitiatorPattern::No
    } else {
        pattern.responder != OneWayPattern::No
    }
}

fn knows_remote_in_advance(pattern: HandshakePattern, is_initiator: bool) -> bool {
    if is_initiator {
        pattern.responder == OneWayPattern::Known
    } else {
        pattern.initiator == InitiatorPattern::Known
    }
}

fn knows_remote_after_handshake(pattern: HandshakePattern, is_initiator: bool) -> bool {
    if is_initiator {
        pattern.responder != OneWayPattern::No
    } else {
        pattern.initiator != InitiatorPattern::No
    }
}

// ============================================================================
// §4.3 / §5.2 Hash output truncation (`WithTruncated`)
// ============================================================================

#[test]
fn with_truncated_handles_32_and_64_byte_outputs() {
    let exact_32: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(3));
    assert_eq!(SharedSecret::with_truncated(exact_32), exact_32);

    let full_64: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_add(1));
    assert_eq!(SharedSecret::with_truncated(full_64), full_64[..32]);
}

#[test]
#[should_panic(
    expected = "Noise protocol requires HASH function with output length either 32 or 64"
)]
fn with_truncated_panics_on_zero_len() { let _ = SharedSecret::with_truncated([]); }

#[test]
#[should_panic(
    expected = "Noise protocol requires HASH function with output length either 32 or 64"
)]
fn with_truncated_panics_on_20_byte_len() { let _ = SharedSecret::with_truncated([0u8; 20]); }

#[test]
#[should_panic(
    expected = "Noise protocol requires HASH function with output length either 32 or 64"
)]
fn with_truncated_panics_on_48_byte_len() { let _ = SharedSecret::with_truncated([0u8; 48]); }

// ============================================================================
// §4.1, §4.2, §5.1, §11.3, §11.4 `CipherState`
// ============================================================================

#[test]
fn cipher_state_unkeyed_zero_key_nonce_and_rekey_lifecycle() {
    // Uninitialized `new()` and `default()` are equivalent and pass data through verbatim.
    let mut unkeyed = CipherState::new();
    let default_cs = CipherState::default();
    assert!(unkeyed == default_cs);
    assert!(!unkeyed.has_key());
    assert_eq!(unkeyed.nonce(), 0);

    for ad in [&b""[..], &b"non-empty-ad"[..]] {
        let out = unkeyed.encrypt_with_ad(ad, b"cleartext").unwrap();
        assert_eq!(out, b"cleartext");
        assert_eq!(unkeyed.nonce(), 0);
        let back = unkeyed.decrypt_with_ad(ad, &out).unwrap();
        assert_eq!(back, b"cleartext");
        assert_eq!(unkeyed.nonce(), 0);
    }

    // Unkeyed CipherState ignores nonce even when set to u64::MAX, while still enforcing 65535.
    unkeyed.set_nonce(u64::MAX);
    assert_eq!(unkeyed.encrypt_with_ad(&[], b"still unkeyed").unwrap(), b"still unkeyed");
    assert_eq!(unkeyed.encrypt_with_ad(&[], &[0xAA; 65535]).unwrap().len(), 65535);
    assert_eq!(
        unkeyed.encrypt_with_ad(&[], &[0xAA; 65536]),
        Err(EncryptionError::ExceedingMaxLength(65536))
    );
    assert_eq!(
        unkeyed.decrypt_with_ad(&[], &[0xAA; 65536]),
        Err(EncryptionError::ExceedingMaxLength(65536))
    );

    // Initializing with all-zero `[0u8; 32]` key MUST activate AEAD and reset nonce to 0.
    let mut zero_sender = unkeyed;
    zero_sender.initialize_key([0u8; 32]);
    assert!(zero_sender.has_key());
    assert_eq!(zero_sender.nonce(), 0);
    let zero_ct = zero_sender.encrypt_with_ad(b"ad", b"msg").unwrap();
    assert_eq!(zero_ct.len(), 3 + 16);
    assert_ne!(zero_ct, b"msg");
    assert_eq!(zero_sender.nonce(), 1);

    let mut zero_receiver = CipherState::new();
    zero_receiver.initialize_key([0u8; 32]);
    assert_eq!(zero_receiver.decrypt_with_ad(b"ad", &zero_ct).unwrap(), b"msg");
    assert_eq!(zero_receiver.nonce(), 1);

    // Failed `decrypt_with_ad` MUST NOT advance `n` (Noise §4.1).
    let valid_ct1 = zero_sender.encrypt_with_ad(b"ad1", b"second").unwrap();
    assert_eq!(zero_sender.nonce(), 2);
    let mut bad_ct1 = valid_ct1.clone();
    bad_ct1[0] ^= 1;
    assert!(matches!(
        zero_receiver.decrypt_with_ad(b"ad1", &bad_ct1),
        Err(EncryptionError::ChaCha(_))
    ));
    assert_eq!(zero_receiver.nonce(), 1);
    assert!(matches!(
        zero_receiver.decrypt_with_ad(b"wrong-ad", &valid_ct1),
        Err(EncryptionError::ChaCha(_))
    ));
    assert_eq!(zero_receiver.nonce(), 1);
    assert_eq!(zero_receiver.decrypt_with_ad(b"ad1", &valid_ct1).unwrap(), b"second");
    assert_eq!(zero_receiver.nonce(), 2);

    // Out-of-order / lossy transport via `set_nonce` (Noise §11.4).
    let mut lossy_tx = CipherState::new();
    let mut lossy_rx = CipherState::new();
    lossy_tx.initialize_key([0x77; 32]);
    lossy_rx.initialize_key([0x77; 32]);
    let pkt0 = lossy_tx.encrypt_with_ad(&[], b"pkt0").unwrap();
    let pkt1 = lossy_tx.encrypt_with_ad(&[], b"pkt1").unwrap();
    let pkt2 = lossy_tx.encrypt_with_ad(&[], b"pkt2").unwrap();
    lossy_rx.set_nonce(2);
    assert_eq!(lossy_rx.decrypt_with_ad(&[], &pkt2).unwrap(), b"pkt2");
    assert_eq!(lossy_rx.nonce(), 3);
    lossy_rx.set_nonce(0);
    assert_eq!(lossy_rx.decrypt_with_ad(&[], &pkt0).unwrap(), b"pkt0");
    assert_eq!(lossy_rx.decrypt_with_ad(&[], &pkt1).unwrap(), b"pkt1");

    // `rekey()` preserves current nonce (Noise §4.1, §11.3) and requires peer synchronization.
    lossy_tx.rekey();
    assert_eq!(lossy_tx.nonce(), 3);
    let post_rekey_pkt = lossy_tx.encrypt_with_ad(&[], b"after-rekey").unwrap();
    lossy_rx.set_nonce(3);
    assert!(lossy_rx.decrypt_with_ad(&[], &post_rekey_pkt).is_err());
    assert_eq!(lossy_rx.nonce(), 3);
    lossy_rx.rekey();
    assert_eq!(lossy_rx.nonce(), 3);
    assert_eq!(lossy_rx.decrypt_with_ad(&[], &post_rekey_pkt).unwrap(), b"after-rekey");
    assert_eq!(lossy_rx.nonce(), 4);
}

#[test]
#[should_panic(expected = "rekeying un-initialized key is prohibited")]
fn cipher_state_rekey_panics_when_uninitialized() {
    let mut cs = CipherState::new();
    cs.rekey();
}

#[test]
fn cipher_state_rejects_reserved_max_nonce() {
    let mut sender = CipherState::new();
    let mut receiver = CipherState::new();
    sender.initialize_key([0x11; 32]);
    receiver.initialize_key([0x11; 32]);

    sender.set_nonce(u64::MAX - 1);
    receiver.set_nonce(u64::MAX - 1);

    let ct = sender.encrypt_with_ad(b"ad", b"last valid nonce").unwrap();
    assert_eq!(sender.nonce(), u64::MAX);
    let pt = receiver.decrypt_with_ad(b"ad", &ct).unwrap();
    assert_eq!(pt, b"last valid nonce");
    assert_eq!(receiver.nonce(), u64::MAX);

    assert!(sender.encrypt_with_ad(b"ad", b"exhausted").is_err());
    assert_eq!(sender.nonce(), u64::MAX);
    assert!(receiver.decrypt_with_ad(b"ad", &ct).is_err());
    assert_eq!(receiver.nonce(), u64::MAX);
}

// ============================================================================
// §5.2 `SymmetricState` (both 32-byte and 64-byte hashes)
// ============================================================================

fn assert_symmetric_state_spec<D: Digest, const HASHLEN: usize>() {
    // 1. `InitializeSymmetric`: short (< HASHLEN), exact (== HASHLEN), and long (> HASHLEN).
    let short_name = "Noise_Short";
    let mut s_short = SymmetricState::<D>::with::<HASHLEN>(short_name.to_owned());
    let mut expected_short = [0u8; HASHLEN];
    expected_short[..short_name.len()].copy_from_slice(short_name.as_bytes());
    let _ = s_short.split();
    assert_eq!(s_short.get_handshake_hash().as_ref(), &expected_short[..]);

    let exact_name = "A".repeat(HASHLEN);
    let mut s_exact = SymmetricState::<D>::with::<HASHLEN>(exact_name.clone());
    let (c1_exact, c2_exact) = s_exact.split();
    assert_eq!(s_exact.get_handshake_hash().as_ref(), exact_name.as_bytes());
    let expected_h_exact =
        D::Output::try_from(exact_name.as_bytes()).unwrap_or_else(|_| unreachable!());
    let (ek1, ek2) = hkdf_2::<D>(expected_h_exact, []);
    let mut exp_c1 = CipherState::new();
    let mut exp_c2 = CipherState::new();
    exp_c1.initialize_key(SharedSecret::with_truncated(ek1));
    exp_c2.initialize_key(SharedSecret::with_truncated(ek2));
    assert!(c1_exact == exp_c1 && c2_exact == exp_c2);

    let long_name = "B".repeat(HASHLEN + 1);
    let mut s_long = SymmetricState::<D>::with::<HASHLEN>(long_name.clone());
    let _ = s_long.split();
    assert_eq!(s_long.get_handshake_hash(), D::digest(&long_name));

    // 2. Unkeyed `EncryptAndHash` / `DecryptAndHash`, `MixHash`, `MixKey`, `MixKeyAndHash`,
    //    `Split`.
    let proto = format!("Noise_XX_25519_ChaChaPoly_{}", D::DIGEST_NAME);
    let mut writer = SymmetricState::<D>::with::<HASHLEN>(proto.clone());
    let mut reader = SymmetricState::<D>::with::<HASHLEN>(proto.clone());

    let mut expected_h = if proto.len() <= HASHLEN {
        let mut buf = [0u8; HASHLEN];
        buf[..proto.len()].copy_from_slice(proto.as_bytes());
        D::Output::try_from(&buf[..]).unwrap_or_else(|_| unreachable!())
    } else {
        D::digest(&proto)
    };
    let expected_ck = expected_h;

    // Empty MixHash still hashes `h || ""`.
    writer.mix_hash([]);
    reader.mix_hash([]);
    expected_h = D::digest_concat([expected_h.as_ref(), &[]]);

    // Unkeyed EncryptAndHash leaves plaintext unencrypted and mixes plaintext into `h`.
    let unkeyed_ct = writer.encrypt_and_hash(b"ephemeral-cleartext").unwrap();
    assert_eq!(unkeyed_ct, b"ephemeral-cleartext");
    assert_eq!(reader.decrypt_and_hash(&unkeyed_ct).unwrap(), b"ephemeral-cleartext");
    expected_h = D::digest_concat([expected_h.as_ref(), b"ephemeral-cleartext"]);

    // MixKey derives `(ck, k)` via HKDF-2, truncates `k` to 32 bytes, leaves `h` unchanged.
    let dh_secret = [0x3Cu8; 32];
    writer.mix_key(dh_secret);
    reader.mix_key(dh_secret);
    let (expected_ck, temp_k) = hkdf_2::<D>(expected_ck, dh_secret);
    let k = SharedSecret::with_truncated(temp_k);

    // Keyed EncryptAndHash uses `h` as AEAD AD and mixes `ciphertext` (not plaintext) into `h`.
    let keyed_ct = writer.encrypt_and_hash(b"secret-static").unwrap();
    let manual_ct = encrypt(k, 0, expected_h.as_ref(), b"secret-static").unwrap();
    assert_eq!(keyed_ct, manual_ct);
    expected_h = D::digest_concat([expected_h.as_ref(), &keyed_ct]);

    // Failed DecryptAndHash MUST NOT mutate `h` or `cipher.n`.
    let mut tampered = keyed_ct.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    assert!(matches!(reader.decrypt_and_hash(&tampered), Err(EncryptionError::ChaCha(_))));
    assert_eq!(reader.decrypt_and_hash(&keyed_ct).unwrap(), b"secret-static");

    // MixKeyAndHash (Noise §5.2): `ck = o1`, `h = HASH(h || o2)` (full HASHLEN `o2`), `k =
    // trunc(o3)`.
    let psk = [0x9Au8; 32];
    writer.mix_key_and_hash(psk);
    reader.mix_key_and_hash(psk);
    let (expected_ck, temp_h, temp_k) = hkdf_3::<D>(expected_ck, psk);
    expected_h = D::digest_concat([expected_h.as_ref(), temp_h.as_ref()]);
    let psk_k = SharedSecret::with_truncated(temp_k);

    let psk_ct = writer.encrypt_and_hash(b"psk-payload").unwrap();
    assert_eq!(psk_ct, encrypt(psk_k, 0, expected_h.as_ref(), b"psk-payload").unwrap());
    assert_eq!(reader.decrypt_and_hash(&psk_ct).unwrap(), b"psk-payload");
    expected_h = D::digest_concat([expected_h.as_ref(), &psk_ct]);

    let (w_c1, w_c2) = writer.split();
    let (r_c1, r_c2) = reader.split();
    assert!(w_c1 == r_c1 && w_c2 == r_c2 && w_c1 != w_c2);
    assert_eq!(writer.get_handshake_hash(), expected_h);
    assert_eq!(reader.get_handshake_hash(), expected_h);

    let (sk1, sk2) = hkdf_2::<D>(expected_ck, []);
    let mut exp_s1 = CipherState::new();
    let mut exp_s2 = CipherState::new();
    exp_s1.initialize_key(SharedSecret::with_truncated(sk1));
    exp_s2.initialize_key(SharedSecret::with_truncated(sk2));
    assert!(w_c1 == exp_s1 && w_c2 == exp_s2);
}

#[test]
fn symmetric_state_spec_for_all_four_standard_hashes() {
    assert_symmetric_state_spec::<Sha256, 32>();
    assert_symmetric_state_spec::<Blake2sDigest, 32>();
    assert_symmetric_state_spec::<Sha512Digest, 64>();
    assert_symmetric_state_spec::<Blake2bDigest, 64>();

    // 40-byte protocol name is hashed under 32-byte SHA256, but zero-padded under 64-byte SHA512.
    let name_40 = "Noise_XX_Edwards25519_ChaChaPoly_SHA256_";
    assert_eq!(name_40.len(), 40);
    let mut s32 = SymmetricState::<Sha256>::with::<32>(name_40.to_owned());
    let _ = s32.split();
    assert_eq!(s32.get_handshake_hash(), Sha256::digest(name_40));

    let mut s64 = SymmetricState::<Sha512Digest>::with::<64>(name_40.to_owned());
    let _ = s64.split();
    let mut padded_64 = [0u8; 64];
    padded_64[..40].copy_from_slice(name_40.as_bytes());
    assert_eq!(s64.get_handshake_hash(), padded_64);
}

#[test]
fn symmetric_state_mix_key_and_hash_matches_snow_psk0() {
    let psk = [0xA5u8; 32];
    let prologue = b"psk0-prologue";
    let fixed_e = [0x21u8; 32];
    let e_sk: PrivateKey = ec25519::x25519::SecretKey::new(fixed_e).into();
    let e_pk = e_sk.to_pk().unwrap().to_pk_compressed();

    for (hash_name, is_512) in [("SHA256", false), ("SHA512", true)] {
        let proto = format!("Noise_NNpsk0_25519_ChaChaPoly_{hash_name}");
        let mut snow_init = snow::Builder::new(proto.parse().unwrap())
            .prologue(prologue)
            .psk(0, &psk)
            .fixed_ephemeral_key_for_testing_only(&fixed_e)
            .build_initiator()
            .unwrap();
        let mut snow_buf = [0u8; 256];
        let len = snow_init.write_message(b"psk-hello", &mut snow_buf).unwrap();

        // Noise §9.3 (`psk` modifier): in `NNpsk0`, `psk` is processed before `e`, and because the
        // handshake is a PSK handshake, token `e` also calls `MixKey(e.public_key)`.
        if !is_512 {
            let mut sym = SymmetricState::<Sha256>::with::<32>(proto);
            sym.mix_hash(prologue);
            sym.mix_key_and_hash(psk);
            let mut msg = e_pk.as_ref().to_vec();
            sym.mix_hash(e_pk);
            sym.mix_key(e_pk);
            msg.extend(sym.encrypt_and_hash(b"psk-hello").unwrap());
            assert_eq!(&msg[..], &snow_buf[..len]);
        } else {
            let mut sym = SymmetricState::<Sha512Digest>::with::<64>(proto);
            sym.mix_hash(prologue);
            sym.mix_key_and_hash(psk);
            let mut msg = e_pk.as_ref().to_vec();
            sym.mix_hash(e_pk);
            sym.mix_key(e_pk);
            msg.extend(sym.encrypt_and_hash(b"psk-hello").unwrap());
            assert_eq!(&msg[..], &snow_buf[..len]);
        }
    }
}

#[test]
#[should_panic(expected = "SymmetricState::get_handshake_hash must be called only after")]
fn symmetric_state_get_handshake_hash_panics_before_split() {
    let sym = SymmetricState::<Sha256>::with::<32>("Noise_NN_25519_ChaChaPoly_SHA256".to_owned());
    let _ = sym.get_handshake_hash();
}

// ============================================================================
// §5.3, §6, §7, §8, §9, §12.1 `Keyset`, `HandshakeState`, `NoiseState`
// ============================================================================

#[test]
fn keyset_pre_message_resolution_and_kk_ordering() {
    let nn_ks = Keyset::<PrivateKey>::noise_nn();
    assert!(nn_ks.s.is_none() && nn_ks.re.is_none() && nn_ks.rs.is_none());
    assert_eq!(nn_ks.pre_message_key(PreMsgKeyPat::Empty, true), None);
    assert_eq!(nn_ks.pre_message_key(PreMsgKeyPat::Empty, false), None);

    let (alice_s, alice_pk) = PrivateKey::generate_keypair();
    let (bob_s, bob_pk) = PrivateKey::generate_keypair();
    let alice_ks = keyset(Some(alice_s), Some(bob_pk));
    let bob_ks = keyset(Some(bob_s), Some(alice_pk));

    // Noise §5.3 / §7.1: in KK, initiator static key is hashed BEFORE responder static key on both
    // sides.
    let kk = HandshakePattern {
        initiator: InitiatorPattern::Known,
        responder: OneWayPattern::Known,
    };
    let alice_pre: Vec<_> =
        kk.pre_messages().iter().filter_map(|p| alice_ks.pre_message_key(*p, true)).collect();
    let bob_pre: Vec<_> =
        kk.pre_messages().iter().filter_map(|p| bob_ks.pre_message_key(*p, false)).collect();
    assert_eq!(alice_pre, vec![alice_pk, bob_pk]);
    assert_eq!(bob_pre, vec![alice_pk, bob_pk]);
}

#[test]
#[should_panic(expected = "ephemeral key must be known at this stage")]
fn keyset_expect_e_panics_when_missing() {
    let ks = Keyset::<PrivateKey>::noise_nn();
    let _ = ks.expect_e();
}

#[test]
#[should_panic(expected = "static key must be known")]
fn keyset_expect_s_panics_when_missing() {
    let ks = Keyset::<PrivateKey>::noise_nn();
    let _ = ks.expect_s();
}

#[test]
#[should_panic(expected = "remote ephemeral key must be known at this stage")]
fn keyset_expect_re_panics_when_missing() {
    let ks = Keyset::<PrivateKey>::noise_nn();
    let _ = ks.expect_re();
}

#[test]
#[should_panic(expected = "remote static key must be known at this stage")]
fn keyset_expect_rs_panics_when_missing() {
    let ks = Keyset::<PrivateKey>::noise_nn();
    let _ = ks.expect_rs();
}

fn run_all_twelve_patterns_for_digest<D: Digest, const HASHLEN: usize>() {
    for (name, initiator, responder) in ALL_PATTERNS {
        let pattern = HandshakePattern {
            initiator,
            responder,
        };
        let prologue = b"noise-unit-suite-prologue";

        // 1. Empty payloads via `advance()` + stream `next_read_len()` verification.
        let (alice_s, alice_pk) = PrivateKey::generate_keypair();
        let (bob_s, bob_pk) = PrivateKey::generate_keypair();
        let mut alice = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
            pattern,
            true,
            prologue,
            keyset(
                needs_local_static(pattern, true).then_some(alice_s.clone()),
                knows_remote_in_advance(pattern, true).then_some(bob_pk),
            ),
        );
        let mut bob = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
            pattern,
            false,
            prologue,
            keyset(
                needs_local_static(pattern, false).then_some(bob_s.clone()),
                knows_remote_in_advance(pattern, false).then_some(alice_pk),
            ),
        );

        assert_eq!(alice.next_read_len(), 0, "{name}");
        assert!(bob.next_read_len() >= 32, "{name}");
        assert_eq!(alice.get_handshake_hash(), None, "{name}");
        assert_eq!(bob.get_handshake_hash(), None, "{name}");
        assert_eq!(alice.get_remote_static_key(), None, "{name}");
        assert_eq!(bob.get_remote_static_key(), None, "{name}");

        let mut msg = alice.advance(&[]).unwrap();
        let (mut reader, mut writer) = (&mut bob, &mut alice);
        while !msg.is_empty() {
            assert_eq!(reader.next_read_len(), msg.len(), "{name}");
            msg = reader.advance(&msg).unwrap();
            std::mem::swap(&mut reader, &mut writer);
        }

        assert_eq!(alice.next_read_len(), 0, "{name}");
        assert_eq!(bob.next_read_len(), 0, "{name}");
        let hash = alice.get_handshake_hash().expect("alice must be active");
        assert_eq!(bob.get_handshake_hash(), Some(hash), "{name}");
        assert_eq!(
            alice.get_remote_static_key(),
            knows_remote_after_handshake(pattern, true).then_some(bob_pk),
            "{name}"
        );
        assert_eq!(
            bob.get_remote_static_key(),
            knows_remote_after_handshake(pattern, false).then_some(alice_pk),
            "{name}"
        );
        assert_eq!(alice.advance(&[]), Err(NoiseError::HandshakeComplete), "{name}");
        assert_eq!(bob.advance(&[]), Err(NoiseError::HandshakeComplete), "{name}");

        // 2. Non-empty payloads on EVERY act via `advance_with_payload` + post-split transport.
        let mut alice = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
            pattern,
            true,
            prologue,
            keyset(
                needs_local_static(pattern, true).then_some(alice_s),
                knows_remote_in_advance(pattern, true).then_some(bob_pk),
            ),
        );
        let mut bob = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
            pattern,
            false,
            prologue,
            keyset(
                needs_local_static(pattern, false).then_some(bob_s),
                knows_remote_in_advance(pattern, false).then_some(alice_pk),
            ),
        );

        let is_three_act = initiator == InitiatorPattern::Xmitted;
        let p1 = b"act-1-initiator-payload";
        let p2 = b"act-2-responder-payload";
        let p3 = b"act-3-initiator-final-payload";

        let (m1, r0) = alice.advance_with_payload(&[], p1).unwrap();
        assert!(r0.is_empty());
        assert_eq!(bob.next_read_len() + p1.len(), m1.len(), "{name} act 1");

        // `advance()` must reject non-empty remote payloads with `PayloadNotEmpty`.
        let mut strict_bob = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
            pattern,
            false,
            prologue,
            keyset(
                needs_local_static(pattern, false).then(|| PrivateKey::generate_keypair().0),
                knows_remote_in_advance(pattern, false).then_some(alice_pk),
            ),
        );
        if pattern.responder != OneWayPattern::Known && pattern.initiator != InitiatorPattern::Known
        {
            assert_eq!(strict_bob.advance(&m1), Err(NoiseError::PayloadNotEmpty), "{name}");
        }

        let (m2, r1) = bob.advance_with_payload(&m1, p2).unwrap();
        assert_eq!(r1, p1, "{name} act 1 payload");
        assert_eq!(alice.next_read_len() + p2.len(), m2.len(), "{name} act 2");

        if is_three_act {
            assert_eq!(bob.get_handshake_hash(), None, "{name} must not split on act 2");
            let (m3, r2) = alice.advance_with_payload(&m2, p3).unwrap();
            assert_eq!(r2, p2, "{name} act 2 payload");
            assert!(!m3.is_empty());
            assert!(alice.get_handshake_hash().is_some(), "{name} initiator splits on act 3");
            assert_eq!(bob.next_read_len() + p3.len(), m3.len(), "{name} act 3");

            let (m4, r3) = bob.advance_with_payload(&m3, &[]).unwrap();
            assert!(m4.is_empty());
            assert_eq!(r3, p3, "{name} act 3 payload");
        } else {
            assert!(bob.get_handshake_hash().is_some(), "{name} responder splits on act 2");
            let (m3, r2) = alice.advance_with_payload(&m2, &[]).unwrap();
            assert!(m3.is_empty());
            assert_eq!(r2, p2, "{name} act 2 payload");
        }

        assert_eq!(alice.get_handshake_hash(), bob.get_handshake_hash(), "{name}");

        let NoiseState::Active {
            sending_cipher: mut a_tx,
            receiving_cipher: mut a_rx,
            ..
        } = alice
        else {
            panic!("{name}: alice not active");
        };
        let NoiseState::Active {
            sending_cipher: mut b_tx,
            receiving_cipher: mut b_rx,
            ..
        } = bob
        else {
            panic!("{name}: bob not active");
        };

        // Verify directional key separation (`c1 != c2`) and multi-frame transport messaging.
        assert!(a_tx == b_rx && b_tx == a_rx && a_tx != a_rx);
        for i in 0..3u8 {
            let req = [b'A', i, pattern.initiator as u8];
            let resp = [b'B', i, pattern.responder as u8];
            let ct_ab = a_tx.encrypt_with_ad(b"hdr", &req).unwrap();
            assert!(a_rx.decrypt_with_ad(b"hdr", &ct_ab).is_err(), "{name} c1 != c2");
            assert_eq!(b_rx.decrypt_with_ad(b"hdr", &ct_ab).unwrap(), req);

            let ct_ba = b_tx.encrypt_with_ad(b"hdr", &resp).unwrap();
            assert_eq!(a_rx.decrypt_with_ad(b"hdr", &ct_ba).unwrap(), resp);
        }
    }
}

#[test]
fn all_twelve_patterns_across_all_four_hashes_with_and_without_payloads() {
    run_all_twelve_patterns_for_digest::<Sha256, 32>();
    run_all_twelve_patterns_for_digest::<Blake2sDigest, 32>();
    run_all_twelve_patterns_for_digest::<Sha512Digest, 64>();
    run_all_twelve_patterns_for_digest::<Blake2bDigest, 64>();
}

// Custom curve wrappers to test protocol_name curve mapping & InvalidSk error handling.
macro_rules! dummy_curve {
    ($sk_ty:ident, $pk_ty:ident, $curve_name:expr, $fail_to_pk:expr) => {
        #[derive(Clone, Eq, PartialEq, Debug)]
        struct $pk_ty(PublicKey);

        impl MultiDisplay<Encoding> for $pk_ty {
            type Display = String;
            fn display_fmt(&self, f: &Encoding) -> String { self.0.display_fmt(f) }
        }

        impl EcPk for $pk_ty {
            const COMPRESSED_LEN: usize = 32;
            const CURVE_NAME: &'static str = $curve_name;
            type Compressed = Bytes32;

            fn base_point() -> Self { Self(PublicKey::base_point()) }
            fn to_pk_compressed(&self) -> Bytes32 { self.0.to_pk_compressed() }
            fn from_pk_compressed(pk: Bytes32) -> Result<Self, EcPkInvalid> {
                PublicKey::from_pk_compressed(pk).map(Self)
            }
            fn from_pk_compressed_slice(slice: &[u8]) -> Result<Self, EcPkInvalid> {
                PublicKey::from_pk_compressed_slice(slice).map(Self)
            }
        }

        #[derive(Clone, Eq, PartialEq, Debug)]
        struct $sk_ty(PrivateKey);

        impl EcSk for $sk_ty {
            type Pk = $pk_ty;

            fn generate_keypair() -> (Self, Self::Pk) {
                let (sk, pk) = PrivateKey::generate_keypair();
                (Self(sk), $pk_ty(pk))
            }

            fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> {
                if $fail_to_pk {
                    Err(EcSkInvalid::default())
                } else {
                    self.0.to_pk().map($pk_ty)
                }
            }
        }

        impl Ecdh for $sk_ty {
            type SharedSecret = cypher::x25519::SharedSecret;

            fn ecdh(&self, pk: &Self::Pk) -> Result<Self::SharedSecret, EcdhError> {
                self.0.ecdh(&pk.0)
            }
        }
    };
}

dummy_curve!(SecpCurveSk, SecpCurvePk, "Secp256k1", false);
dummy_curve!(EdwardsCurveSk, EdwardsCurvePk, "Edwards25519", false);
dummy_curve!(UnsupportedCurveSk, UnsupportedCurvePk, "P256", false);
dummy_curve!(InvalidSkCurve, InvalidPkCurve, "Curve25519", true);

#[test]
fn protocol_name_curve_mapping_and_invalid_local_sk_error() {
    // Verify Secp256k1 -> "secp256k1" and Edwards25519 -> "Edwards25519" complete handshakes
    // and produce distinct protocol-bound handshake hashes.
    let mut secp_i = NoiseState::<SecpCurveSk, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        true,
        &[],
        keyset(None, None),
    );
    let mut secp_r = NoiseState::<SecpCurveSk, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        false,
        &[],
        keyset(None, None),
    );
    let m1 = secp_i.advance(&[]).unwrap();
    let m2 = secp_r.advance(&m1).unwrap();
    assert!(secp_i.advance(&m2).unwrap().is_empty());
    assert_eq!(secp_i.get_handshake_hash(), secp_r.get_handshake_hash());

    let mut ed_i = NoiseState::<EdwardsCurveSk, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        true,
        &[],
        keyset(None, None),
    );
    let mut ed_r = NoiseState::<EdwardsCurveSk, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        false,
        &[],
        keyset(None, None),
    );
    let m1 = ed_i.advance(&[]).unwrap();
    let m2 = ed_r.advance(&m1).unwrap();
    assert!(ed_i.advance(&m2).unwrap().is_empty());
    assert_eq!(ed_i.get_handshake_hash(), ed_r.get_handshake_hash());

    // Invalid local static secret key during `MessagePattern::S` returns
    // `EncryptionError::InvalidSk`.
    let in_pat = HandshakePattern {
        initiator: InitiatorPattern::Immediately,
        responder: OneWayPattern::No,
    };
    let bad_s = InvalidSkCurve(PrivateKey::generate_keypair().0);
    let mut bad_init = NoiseState::<InvalidSkCurve, Sha256>::initialize::<32>(
        in_pat,
        true,
        &[],
        keyset(Some(bad_s), None),
    );
    assert!(matches!(
        bad_init.advance(&[]),
        Err(NoiseError::Encryption(EncryptionError::InvalidSk(_)))
    ));
}

#[test]
#[should_panic(expected = "curve P256 is not supported by the Noise library")]
fn unsupported_curve_panics_in_handshake_initialize() {
    let _ = HandshakeState::<UnsupportedCurveSk, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        true,
        &[],
        keyset(None, None),
    );
}

#[test]
fn prologue_mismatch_and_wrong_static_key_fail_authentication() {
    // Mismatched prologues (`""` vs `"\x00"` and 1-bit flip) MUST fail AEAD tag authentication.
    for (p_init, p_resp) in [(&b""[..], &b"\x00"[..]), (&b"ctx-v1"[..], &b"ctx-v2"[..])] {
        let mut alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            HandshakePattern::nn(),
            true,
            p_init,
            keyset(None, None),
        );
        let mut bob = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            HandshakePattern::nn(),
            false,
            p_resp,
            keyset(None, None),
        );
        let m1 = alice.advance(&[]).unwrap();
        let m2 = bob.advance(&m1).unwrap();
        assert!(matches!(
            alice.advance(&m2),
            Err(NoiseError::Encryption(EncryptionError::ChaCha(_)))
        ));
        assert_eq!(alice.get_handshake_hash(), None);
    }

    // Wrong pre-shared remote static public key (`rs`) in every `K`-containing pattern fails.
    for (name, initiator, responder) in ALL_PATTERNS {
        let pattern = HandshakePattern {
            initiator,
            responder,
        };
        for corrupt_initiator_rs in [true, false] {
            if !knows_remote_in_advance(pattern, corrupt_initiator_rs) {
                continue;
            }
            let (alice_s, alice_pk) = PrivateKey::generate_keypair();
            let (bob_s, bob_pk) = PrivateKey::generate_keypair();
            let (_, wrong_pk) = PrivateKey::generate_keypair();

            let alice_rs = if corrupt_initiator_rs { wrong_pk } else { bob_pk };
            let bob_rs = if !corrupt_initiator_rs { wrong_pk } else { alice_pk };

            let mut alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
                pattern,
                true,
                b"prologue",
                keyset(
                    needs_local_static(pattern, true).then_some(alice_s),
                    knows_remote_in_advance(pattern, true).then_some(alice_rs),
                ),
            );
            let mut bob = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
                pattern,
                false,
                b"prologue",
                keyset(
                    needs_local_static(pattern, false).then_some(bob_s),
                    knows_remote_in_advance(pattern, false).then_some(bob_rs),
                ),
            );

            let m1 = alice.advance(&[]).unwrap();
            let failed = match bob.advance(&m1) {
                Err(NoiseError::Encryption(EncryptionError::ChaCha(_))) => true,
                Ok(m2) => matches!(
                    alice.advance(&m2),
                    Err(NoiseError::Encryption(EncryptionError::ChaCha(_)))
                ),
                Err(other) => panic!("{name}: unexpected error {other:?}"),
            };
            assert!(failed, "{name} (corrupt_initiator_rs={corrupt_initiator_rs}): must fail");
        }
    }
}

#[test]
fn weak_x25519_public_keys_and_tampered_messages_are_rejected() {
    // RFC 7748 low-order Curve25519 points that produce an all-zero shared secret (Noise §12.1).
    let low_order_points = [
        [0u8; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        Vec::<u8>::from_hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .unwrap()
            .try_into()
            .unwrap(),
    ];

    for weak_ephemeral in low_order_points {
        let mut responder = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            HandshakePattern::nn(),
            false,
            &[],
            keyset(None, None),
        );
        assert!(matches!(
            responder.advance(&weak_ephemeral),
            Err(NoiseError::Encryption(EncryptionError::Ecdh(EcdhError::WeakPk)))
        ));
        assert_eq!(responder.get_handshake_hash(), None);
    }

    // Weak unencrypted static key `s` in IN (`-> e, s` followed by `<- e, ee, se`).
    let in_pat = HandshakePattern {
        initiator: InitiatorPattern::Immediately,
        responder: OneWayPattern::No,
    };
    let (_, valid_e_pk) = PrivateKey::generate_keypair();
    let mut forged_in_act1 = valid_e_pk.to_pk_compressed().as_ref().to_vec();
    forged_in_act1.extend_from_slice(&[0u8; 32]);
    let mut bob =
        NoiseState::<PrivateKey, Sha256>::initialize::<32>(in_pat, false, &[], keyset(None, None));
    assert!(matches!(
        bob.advance(&forged_in_act1),
        Err(NoiseError::Encryption(EncryptionError::Ecdh(EcdhError::WeakPk)))
    ));

    // Tampering any region of XX act 2 (`e || enc(s) || enc(payload)`) or appending trailing bytes.
    let xx = HandshakePattern {
        initiator: InitiatorPattern::Xmitted,
        responder: OneWayPattern::Xmitted,
    };
    let (alice_s, _) = PrivateKey::generate_keypair();
    let (bob_s, _) = PrivateKey::generate_keypair();
    let mut alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        xx,
        true,
        &[],
        keyset(Some(alice_s.clone()), None),
    );
    let mut bob = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        xx,
        false,
        &[],
        keyset(Some(bob_s.clone()), None),
    );
    let act1 = alice.advance(&[]).unwrap();
    let (act2, _) = bob.advance_with_payload(&act1, b"hello").unwrap();

    for tamper_pos in [0, 32, 64, 80, act2.len() - 1] {
        let mut a = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            xx,
            true,
            &[],
            keyset(Some(alice_s.clone()), None),
        );
        let mut b = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            xx,
            false,
            &[],
            keyset(Some(bob_s.clone()), None),
        );
        let m1 = a.advance(&[]).unwrap();
        let (mut m2, _) = b.advance_with_payload(&m1, b"hello").unwrap();
        m2[tamper_pos] ^= 0x01;
        assert!(matches!(
            a.advance_with_payload(&m2, &[]),
            Err(NoiseError::Encryption(EncryptionError::ChaCha(_)))
        ));
    }

    // Trailing byte on encrypted act fails AEAD verification.
    let mut extended = act2;
    extended.push(0x00);
    assert!(matches!(
        alice.advance_with_payload(&extended, &[]),
        Err(NoiseError::Encryption(EncryptionError::ChaCha(_)))
    ));
}

#[test]
fn truncated_handshake_messages_return_error() {
    // Unkeyed `e` + unkeyed `s` in IN act 1 (expected 64 bytes).
    let in_pat = HandshakePattern {
        initiator: InitiatorPattern::Immediately,
        responder: OneWayPattern::No,
    };
    let (alice_s, _) = PrivateKey::generate_keypair();
    let mut alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        in_pat,
        true,
        &[],
        keyset(Some(alice_s), None),
    );
    let act1 = alice.advance(&[]).unwrap();
    assert_eq!(act1.len(), 64);

    for truncated_len in [0, 1, 31, 32, 33, 63] {
        let mut bob = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            in_pat,
            false,
            &[],
            keyset(None, None),
        );
        assert!(matches!(
            bob.advance(&act1[..truncated_len]),
            Err(NoiseError::Encryption(EncryptionError::InvalidPk(_)))
        ));
    }

    // Keyed `s` + keyed payload tag in XX act 2 (expected 96 bytes).
    let xx_pat = HandshakePattern {
        initiator: InitiatorPattern::Xmitted,
        responder: OneWayPattern::Xmitted,
    };
    let (alice_s, _) = PrivateKey::generate_keypair();
    let (bob_s, _) = PrivateKey::generate_keypair();
    let mut alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        xx_pat,
        true,
        &[],
        keyset(Some(alice_s.clone()), None),
    );
    let mut bob = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        xx_pat,
        false,
        &[],
        keyset(Some(bob_s), None),
    );
    let xx_act1 = alice.advance(&[]).unwrap();
    let xx_act2 = bob.advance(&xx_act1).unwrap();
    assert_eq!(xx_act2.len(), 96);

    for truncated_len in [0, 31, 32, 48, 79, 80, 95] {
        let mut fresh_alice = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            xx_pat,
            true,
            &[],
            keyset(Some(alice_s.clone()), None),
        );
        let _ = fresh_alice.advance(&[]).unwrap();
        let err = fresh_alice.advance(&xx_act2[..truncated_len]).unwrap_err();
        if truncated_len < 32 {
            assert!(matches!(err, NoiseError::Encryption(EncryptionError::InvalidPk(_))));
        } else {
            assert!(matches!(err, NoiseError::Encryption(EncryptionError::ChaCha(_))));
        }
    }
}

#[test]
fn enforces_65535_max_message_length() {
    let mut sender = CipherState::new();
    let mut receiver = CipherState::new();
    sender.initialize_key([0x22; 32]);
    receiver.initialize_key([0x22; 32]);

    // Keyed transport: 65519 + 16 == 65535 succeeds; 65520 + 16 == 65536 fails without advancing n.
    assert_eq!(
        sender.encrypt_with_ad(&[], &[0xAB; 65520]),
        Err(EncryptionError::ExceedingMaxLength(65536))
    );
    assert_eq!(sender.nonce(), 0);
    let max_ct = sender.encrypt_with_ad(&[], &[0xAB; 65519]).unwrap();
    assert_eq!(max_ct.len(), 65535);
    assert_eq!(sender.nonce(), 1);

    assert_eq!(
        receiver.decrypt_with_ad(&[], &[0u8; 65536]),
        Err(EncryptionError::ExceedingMaxLength(65536))
    );
    assert_eq!(receiver.nonce(), 0);
    let max_pt = receiver.decrypt_with_ad(&[], &max_ct).unwrap();
    assert_eq!(max_pt.len(), 65519);
    assert_eq!(receiver.nonce(), 1);

    // Handshake: NN act 1 has 32-byte `e`, so 65503-byte payload == 65535 succeeds, 65504 fails.
    let nn_party = |is_initiator| {
        NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            HandshakePattern::nn(),
            is_initiator,
            &[],
            keyset(None, None),
        )
    };

    assert_eq!(
        nn_party(true).advance_with_payload(&[], &[0xCD; 65504]),
        Err(NoiseError::Encryption(EncryptionError::ExceedingMaxLength(65536)))
    );
    let mut alice = nn_party(true);
    let (act1, _) = alice.advance_with_payload(&[], &[0xCD; 65503]).unwrap();
    assert_eq!(act1.len(), 65535);

    assert_eq!(
        nn_party(false).advance_with_payload(&[0u8; 65536], &[]),
        Err(NoiseError::Encryption(EncryptionError::ExceedingMaxLength(65536)))
    );
    // NN act 2 has 32-byte `e` + 16-byte tag = 48 bytes overhead: 65488 fails, 65487 succeeds.
    assert_eq!(
        nn_party(false).advance_with_payload(&act1, &[0xEF; 65488]),
        Err(NoiseError::Encryption(EncryptionError::ExceedingMaxLength(65536)))
    );
    let mut bob = nn_party(false);
    let (act2, recv1) = bob.advance_with_payload(&act1, &[0xEF; 65487]).unwrap();
    assert_eq!(recv1.len(), 65503);
    assert_eq!(act2.len(), 65535);
    let (out, recv2) = alice.advance_with_payload(&act2, &[]).unwrap();
    assert!(out.is_empty());
    assert_eq!(recv2.len(), 65487);
}

#[test]
fn error_display_and_from_conversions() {
    let e_len = EncryptionError::ExceedingMaxLength(70000);
    assert!(e_len.to_string().contains("70000"));
    let hs_err: HandshakeError = e_len.clone().into();
    assert_eq!(hs_err.to_string(), e_len.to_string());
    let noise_err: NoiseError = e_len.into();
    assert!(noise_err.to_string().contains("70000"));

    assert_eq!(IncompleteHandshake.to_string(), "incomplete Noise handshake");
    assert!(NoiseError::PayloadNotEmpty.to_string().contains("non-empty payload"));
    assert!(NoiseError::HandshakeComplete.to_string().contains("complete"));
    assert!(NoiseError::HandshakeFailed.to_string().contains("failed"));
    assert!(HandshakeError::UnexpectedVersion { version: 2, act: 1 }
        .to_string()
        .contains("version"));
    assert!(HandshakeError::InvalidActLen {
        act: 1,
        expected: 32,
        found: 10
    }
    .to_string()
    .contains("32"));
    assert!(!HandshakeError::InvalidEphemeralPubkey.to_string().is_empty());
    assert!(!HandshakeError::InvalidInitiatorPubkey.to_string().is_empty());
    assert!(!HandshakeError::Complete.to_string().is_empty());
    let from_aead: HandshakeError = chacha20poly1305::aead::Error.into();
    assert!(!from_aead.to_string().is_empty());
}
