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

#[cfg(test)]
mod test {
    use super::*;

    #[derive(Clone, Eq, PartialEq, Hash, Debug)]
    struct ToyDigest32([u8; 32], usize);

    impl Digest for ToyDigest32 {
        const DIGEST_NAME: &'static str = "TOY32";
        const OUTPUT_LEN: usize = 32;
        const BLOCK_LEN: usize = 64;
        type Output = [u8; 32];

        fn new() -> Self { Self([0u8; 32], 0) }

        fn input(&mut self, data: impl AsRef<[u8]>) {
            for b in data.as_ref() {
                let idx = self.1 % 32;
                self.0[idx] = self.0[idx].wrapping_mul(31).wrapping_add(*b ^ (self.1 as u8));
                self.1 += 1;
            }
        }

        fn finalize(mut self) -> Self::Output {
            self.0[31] ^= (self.1 as u8).wrapping_mul(17);
            self.0
        }
    }

    impl Digest32 for ToyDigest32 {}

    impl KeyedDigest for ToyDigest32 {
        type Key = [u8; 32];

        fn with_key(key: Self::Key) -> Self { Self(key, 0) }
    }

    #[derive(Clone, Eq, PartialEq, Hash, Debug)]
    struct ToyDigest64([u8; 64]);

    impl Digest for ToyDigest64 {
        const DIGEST_NAME: &'static str = "TOY64";
        const OUTPUT_LEN: usize = 64;
        const BLOCK_LEN: usize = 128;
        type Output = [u8; 64];

        fn new() -> Self { Self([0u8; 64]) }

        fn input(&mut self, data: impl AsRef<[u8]>) {
            for (i, b) in data.as_ref().iter().enumerate() {
                self.0[i % 64] ^= b.rotate_left((i % 8) as u32);
            }
        }

        fn finalize(self) -> Self::Output { self.0 }
    }

    impl Digest64 for ToyDigest64 {}

    fn accept_digest32<D: Digest32>(data: &[u8]) -> [u8; 32] { D::digest(data) }
    fn accept_digest64<D: Digest64>(data: &[u8]) -> [u8; 64] { D::digest(data) }

    #[test]
    fn generic_digest_keyed_and_hmac_traits() {
        assert_eq!(ToyDigest32::DIGEST_NAME, "TOY32");
        assert_eq!(ToyDigest32::OUTPUT_LEN, 32);
        assert_eq!(ToyDigest32::BLOCK_LEN, 64);
        assert_eq!(ToyDigest64::DIGEST_NAME, "TOY64");

        let d1 = accept_digest32::<ToyDigest32>(b"abcdef");
        let d2 = ToyDigest32::digest_concat([&b"ab"[..], &b"cd"[..], &b"ef"[..]]);
        assert_eq!(d1, d2);

        let d64 = accept_digest64::<ToyDigest64>(b"abcdef");
        assert_ne!(d64, [0u8; 64]);

        let mut keyed = ToyDigest32::with_key([0x55; 32]);
        keyed.input(b"msg");
        assert_ne!(keyed.finalize(), ToyDigest32::digest(b"msg"));

        // Invalid output slice lengths return None.
        assert!(ToyDigest32::with_output_slice(&[]).is_none());
        assert!(ToyDigest32::with_output_slice(&[0u8; 31]).is_none());
        assert!(ToyDigest32::with_output_slice(&[0u8; 33]).is_none());

        // HMAC with empty, short, exact-block, and over-block keys.
        assert_eq!(Hmac::<ToyDigest32>::DIGEST_NAME, "HMAC");
        assert_eq!(Hmac::<ToyDigest32>::OUTPUT_LEN, 32);
        assert_eq!(Hmac::<ToyDigest32>::BLOCK_LEN, 64);

        let empty_hmac = Hmac::<ToyDigest32>::digest(b"payload");
        let mut via_with_key = <Hmac<ToyDigest32> as HmacDigest<ToyDigest32>>::with_key([]);
        via_with_key.input(b"pay");
        let cloned = via_with_key.clone();
        assert_eq!(via_with_key, cloned);
        assert!(!format!("{via_with_key:?}").is_empty());
        via_with_key.input(b"load");
        assert_eq!(empty_hmac, via_with_key.finalize());

        let exact_key = [0x42u8; 64];
        let mut h_exact = Hmac::<ToyDigest32>::keyed(exact_key);
        h_exact.input(b"payload");
        let out_exact = h_exact.finalize();

        let long_key = [0x99u8; 100];
        let mut h_long = Hmac::<ToyDigest32>::keyed(long_key);
        h_long.input(b"payload");
        let out_long = h_long.finalize();
        assert_ne!(out_exact, out_long);

        // Long key (> BLOCK_LEN) is equivalent to keying with D::digest(long_key).
        let hashed_long_key = ToyDigest32::digest(long_key);
        let mut h_prehashed = Hmac::<ToyDigest32>::keyed(hashed_long_key);
        h_prehashed.input(b"payload");
        assert_eq!(out_long, h_prehashed.finalize());
    }

    #[test]
    #[should_panic(expected = "not yet implemented")]
    fn with_output_slice_exact_len_panics_unimplemented() {
        let _ = ToyDigest32::with_output_slice(&[0u8; 32]);
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn rfc6234_sha256_byte_aligned_vectors() {
        use amplify::hex::{FromHex, ToHex};

        // RFC 6234's SHA-256 tests 5, 7 and 9 take partial bytes. Digest accepts whole bytes.
        let million_a = Sha256::digest_concat(std::iter::repeat([b'a'; 1000]).take(1000));
        assert_eq!(
            million_a.to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(
            Sha256::digest_concat([b"01234567"; 80]).to_hex(),
            "594847328451bdfa85056225462cc1d867d877fb388df0ce35f25ab5562bfbb5"
        );
        for (data, digest) in [
            ("19", "68aa2e2ee5dff96e3355e6c7ee373e3d6a4e17f75f9518d843709c0c9bc3e3d4"),
            (
                "e3d72570dcdd787ce3887ab2cd684652",
                "175ee69b02ba9b58e2b0a5fd13819cea573f3940a94f825128cf4209beabb4e8",
            ),
            (
                concat!(
                    "8326754e2277372f4fc12b20527afef04d8a056971b11ad57123a7c137760000",
                    "d7bef6f3c1f7a9083aa39d810db310777dab8b1e7f02b84a26c773325f8b2374",
                    "de7a4b5a58cb5c5cf35bcee6fb946e5bd694fa593a8beb3f9d6592ecedaa66ca",
                    "82a29d0c51bcf9336230e5d784e4c0a43f8d79a30a165cbabe452b774b9c7109",
                    "a97d138f129228966f6c0adc106aad5a9fdd30825769b2c671af6759df28eb39",
                    "3d54d6",
                ),
                "97dbca7df46d62c8a422c941dd7e835b8ad3361763f7e9b2d95f4f0da6e1ccbc",
            ),
        ] {
            assert_eq!(Sha256::digest(Vec::<u8>::from_hex(data).unwrap()).to_hex(), digest);
        }
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn sha256_and_hmac_rfc_vectors() {
        use amplify::hex::ToHex;

        assert_eq!(Sha256::DIGEST_NAME, "SHA256");
        assert_eq!(Sha256::OUTPUT_LEN, 32);
        assert_eq!(Sha256::BLOCK_LEN, 64);

        assert_eq!(
            Sha256::digest(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Sha256::digest(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            Sha256::digest_concat([&b"ab"[..], &b""[..], &b"c"[..]]),
            Sha256::digest(b"abc")
        );

        // RFC 4231 Test Case 1 (20-byte key < 64-byte block).
        let mut h1 = Hmac::<Sha256>::keyed([0x0bu8; 20]);
        h1.input(b"Hi There");
        assert_eq!(
            h1.finalize().to_hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2 ("Jefe").
        let mut h2 = <Hmac<Sha256> as HmacDigest<Sha256>>::with_key(b"Jefe");
        h2.input(b"what do ya want for nothing?");
        assert_eq!(
            h2.finalize().to_hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 test cases 3 and 4 span a block boundary.
        let mut h3 = Hmac::<Sha256>::keyed([0xaa; 20]);
        h3.input([0xdd; 50]);
        assert_eq!(
            h3.finalize().to_hex(),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        let key4: [u8; 25] = core::array::from_fn(|i| i as u8 + 1);
        let mut h4 = Hmac::<Sha256>::keyed(key4);
        h4.input([0xcd; 50]);
        assert_eq!(
            h4.finalize().to_hex(),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // RFC 4231 test case 5 specifies the first 128 bits of the tag.
        let mut h5 = Hmac::<Sha256>::keyed([0x0c; 20]);
        h5.input(b"Test With Truncation");
        assert_eq!(h5.finalize()[..16].to_hex(), "a3b6167473100ee06e0c796c2955552b");

        // RFC 4231 Test Case 6 (131-byte key > 64-byte block).
        let mut h6 = Hmac::<Sha256>::keyed([0xaau8; 131]);
        h6.input(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            h6.finalize().to_hex(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 4231 Test Case 7 (131-byte key + multi-block message).
        let mut h7 = Hmac::<Sha256>::keyed([0xaau8; 131]);
        h7.input(
            b"This is a test using a larger than block-size key and a larger than block-size data. \
              The key needs to be hashed before being used by the HMAC algorithm.",
        );
        assert_eq!(
            h7.finalize().to_hex(),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }
}
