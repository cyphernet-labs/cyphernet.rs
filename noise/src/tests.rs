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

use crate::error::{EncryptionError, NoiseError};
use crate::{CipherState, HandshakePattern, InitiatorPattern, Keyset, NoiseState, OneWayPattern};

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

    assert!(matches!(sender.encrypt_with_ad(b"ad", b"exhausted"), Err(EncryptionError::ChaCha(_))));
    assert_eq!(sender.nonce(), u64::MAX);
    assert!(matches!(receiver.decrypt_with_ad(b"ad", &ct), Err(EncryptionError::ChaCha(_))));
    assert_eq!(receiver.nonce(), u64::MAX);
}

fn keyset<E: cypher::Ecdh>(s: Option<E>, rs: Option<E::Pk>) -> Keyset<E> {
    Keyset {
        e: E::generate_keypair().0,
        s,
        re: None,
        rs,
    }
}

#[test]
fn truncated_handshake_messages_return_error() {
    use cypher::x25519::PrivateKey;
    use cypher::EcSk;

    // Unkeyed `e` + unkeyed `s` in IN act 1 (expected 64 bytes).
    let in_pat = HandshakePattern {
        initiator: InitiatorPattern::Immediately,
        responder: OneWayPattern::No,
    };
    let (alice_s, _) = PrivateKey::generate_keypair();
    let mut alice = NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
        in_pat,
        true,
        &[],
        keyset(Some(alice_s), None),
    );
    let act1 = alice.advance(&[]).unwrap();
    assert_eq!(act1.len(), 64);

    for truncated_len in [0, 1, 31, 32, 33, 63] {
        let mut bob = NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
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
    let mut alice = NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
        xx_pat,
        true,
        &[],
        keyset(Some(alice_s.clone()), None),
    );
    let mut bob = NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
        xx_pat,
        false,
        &[],
        keyset(Some(bob_s), None),
    );
    let xx_act1 = alice.advance(&[]).unwrap();
    let xx_act2 = bob.advance(&xx_act1).unwrap();
    assert_eq!(xx_act2.len(), 96);

    for truncated_len in [0, 31, 32, 48, 79, 80, 95] {
        let mut fresh_alice = NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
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
    use cypher::x25519::PrivateKey;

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
        NoiseState::<PrivateKey, cypher::Sha256>::initialize::<32>(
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
