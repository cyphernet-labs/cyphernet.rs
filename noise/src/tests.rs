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

use crate::error::EncryptionError;
use crate::CipherState;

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
