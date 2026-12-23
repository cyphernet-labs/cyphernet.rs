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

use std::fmt::Debug;

/// Unified trait for cryptographic hash (digest) functions.
pub trait Digest: Clone + Sized {
    /// Canonical protocol name of the digest algorithm (e.g. `"SHA256"`).
    const DIGEST_NAME: &'static str;
    /// Length of the digest output in bytes.
    const OUTPUT_LEN: usize;
    /// Internal compression block size of the hash algorithm in bytes.
    const BLOCK_LEN: usize;

    /// Fixed-size byte array or wrapper representing a finalized hash value.
    type Output: Copy + Eq + Sized + Send + AsRef<[u8]> + for<'a> TryFrom<&'a [u8]> + Debug;

    /// Constructs a new digest engine in its initial state.
    fn new() -> Self;
    /// Constructs a digest instance pre-populated from a slice of length [`Self::OUTPUT_LEN`].
    fn with_output_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != Self::OUTPUT_LEN {
            return None;
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(slice);
        todo!()
    }

    /// Computes the digest of a single byte sequence `data` in one shot.
    fn digest(data: impl AsRef<[u8]>) -> Self::Output { Self::digest_concat([data]) }
    /// Computes the digest over the concatenation of an iterator of byte slices.
    fn digest_concat(data: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Self::Output {
        let mut engine = Self::new();
        for item in data {
            engine.input(item);
        }
        engine.finalize()
    }
    /// Feeds additional `data` bytes into the running digest state.
    fn input(&mut self, data: impl AsRef<[u8]>);
    /// Consumes the digest engine and returns the finalized digest output.
    fn finalize(self) -> Self::Output;
}

/// Marker trait for cryptographic digests producing a 32-byte (256-bit) output.
pub trait Digest32: Digest<Output = [u8; 32]> {}
/// Marker trait for cryptographic digests producing a 64-byte (512-bit) output.
pub trait Digest64: Digest<Output = [u8; 64]> {}

/// Trait for keyed cryptographic hash functions (such as keyed BLAKE3 or SIPHASH).
pub trait KeyedDigest: Digest {
    /// Key type accepted by this keyed digest.
    type Key;
    /// Initializes a new keyed digest instance with `key`.
    fn with_key(key: Self::Key) -> Self;
}

/// Trait for HMAC-based message authentication digests parameterized over an inner [`Digest`].
pub trait HmacDigest<D: Digest>: Digest {
    /// Initializes a new HMAC engine keyed with arbitrary-length `key` bytes.
    fn with_key(key: impl AsRef<[u8]>) -> Self;
}

#[cfg(feature = "sha2")]
mod sha2 {
    use ::sha2::digest::{FixedOutput, Update};

    use super::*;

    impl Digest for Sha256 {
        const DIGEST_NAME: &'static str = "SHA256";
        const OUTPUT_LEN: usize = 32;
        const BLOCK_LEN: usize = 64;
        type Output = [u8; 32];

        fn new() -> Self { Sha256::default() }

        fn input(&mut self, data: impl AsRef<[u8]>) { self.update(data.as_ref()); }

        fn finalize(self) -> Self::Output {
            let mut buf = [0u8; 32];
            let out = &*self.finalize_fixed();
            buf.copy_from_slice(out);
            buf
        }
    }
}

#[cfg(feature = "sha2")]
pub use ::sha2::Sha256;

/// Generic RFC 2104 HMAC engine constructed over any [`Digest`] implementation `D`.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct Hmac<D: Digest> {
    iengine: D,
    oengine: D,
}

impl<D: Digest> Hmac<D> {
    /// Initializes a new [`Hmac`] instance keyed with `key` according to RFC 2104.
    ///
    /// Keys longer than `D::BLOCK_LEN` are first hashed using `D::digest`.
    pub fn keyed(key: impl AsRef<[u8]>) -> Self {
        let mut ipad = [0x36u8; 128];
        let mut opad = [0x5cu8; 128];
        let mut iengine = D::new();
        let mut oengine = D::new();

        let key = key.as_ref();
        if key.len() > D::BLOCK_LEN {
            let hash = D::digest(key);
            for (b_i, b_h) in ipad.iter_mut().zip(hash.as_ref()) {
                *b_i ^= *b_h;
            }
            for (b_o, b_h) in opad.iter_mut().zip(hash.as_ref()) {
                *b_o ^= *b_h;
            }
        } else {
            for (b_i, b_h) in ipad.iter_mut().zip(key) {
                *b_i ^= *b_h;
            }
            for (b_o, b_h) in opad.iter_mut().zip(key) {
                *b_o ^= *b_h;
            }
        };

        iengine.input(&ipad[..D::BLOCK_LEN]);
        oengine.input(&opad[..D::BLOCK_LEN]);

        Self { iengine, oengine }
    }
}

impl<D: Digest> Digest for Hmac<D> {
    const DIGEST_NAME: &'static str = "HMAC";
    const OUTPUT_LEN: usize = D::OUTPUT_LEN;
    const BLOCK_LEN: usize = D::BLOCK_LEN;
    type Output = D::Output;

    fn new() -> Self { Self::keyed([]) }

    fn input(&mut self, data: impl AsRef<[u8]>) { self.iengine.input(data); }

    fn finalize(mut self) -> Self::Output {
        let ihash = self.iengine.finalize();
        self.oengine.input(ihash.as_ref());
        self.oengine.finalize()
    }
}

impl<D: Digest> HmacDigest<D> for Hmac<D> {
    fn with_key(key: impl AsRef<[u8]>) -> Self { Self::keyed(key) }
}
