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

use cypher::Digest;

use crate::ChainingKey;

// Allows 1 or more inputs and "concatenates" them together using the input()
// function of HmacEngine::<Sha256>
fn hmac_hash<D: Digest>(
    key: impl AsRef<[u8]>,
    inputs: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> D::Output {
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

    for buf in inputs {
        iengine.input(buf);
    }

    let ihash = iengine.finalize();
    oengine.input(ihash.as_ref());
    oengine.finalize()
}

fn _hkdf<D: Digest>(
    chaining_key: ChainingKey<D>,
    input_material: impl AsRef<[u8]>,
) -> (D::Output, D::Output, D::Output) {
    // Sets temp_key = HMAC-HASH(chaining_key, input_key_material).
    let temp_key = hmac_hash::<D>(chaining_key, [input_material]);

    // Sets output1 = HMAC-HASH(temp_key, byte(0x01)).
    let output1 = hmac_hash::<D>(temp_key.as_ref(), [&[1]]);

    // Sets output2 = HMAC-HASH(temp_key, output1 || byte(0x02)).
    let output2 = hmac_hash::<D>(temp_key.as_ref(), [output1.as_ref(), &[2][..]]);

    (temp_key, output1, output2)
}

/// Implements HKDF defined in [RFC 5869](https://tools.ietf.org/html/rfc5869pub).
/// Returns the first 64 octets as two 32 byte arrays.
pub(crate) fn hkdf_2<D: Digest>(
    chaining_key: ChainingKey<D>,
    input_material: impl AsRef<[u8]>,
) -> (D::Output, D::Output) {
    let (_, output1, output2) = _hkdf::<D>(chaining_key, input_material);
    (output1, output2)
}

pub(crate) fn hkdf_3<D: Digest>(
    chaining_key: ChainingKey<D>,
    input_material: impl AsRef<[u8]>,
) -> (D::Output, D::Output, D::Output) {
    let (temp_key, output1, output2) = _hkdf::<D>(chaining_key, input_material);
    // Sets output3 = HMAC-HASH(temp_key, output2 || byte(0x03)).
    let output3 = hmac_hash::<D>(temp_key, [output2.as_ref(), &[3][..]]);

    (output1, output2, output3)
}

// Appendix A.  Test Vectors
#[cfg(test)]
mod test {
    use amplify::hex::{FromHex, ToHex};
    use blake2::digest::FixedOutput;
    use blake2::{Blake2b512, Blake2s256, Digest as _};
    use cypher::{Digest, Sha256};
    use sha2::Sha512;

    use super::{hkdf_2, hkdf_3, hmac_hash};

    #[derive(Clone, Default)]
    struct TestSha512(Sha512);

    impl Digest for TestSha512 {
        const DIGEST_NAME: &'static str = "SHA512";
        const OUTPUT_LEN: usize = 64;
        const BLOCK_LEN: usize = 128;
        type Output = [u8; 64];

        fn new() -> Self { Self(Sha512::new()) }
        fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
        fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
    }

    #[derive(Clone, Default)]
    struct TestBlake2s(Blake2s256);

    impl Digest for TestBlake2s {
        const DIGEST_NAME: &'static str = "BLAKE2s";
        const OUTPUT_LEN: usize = 32;
        const BLOCK_LEN: usize = 64;
        type Output = [u8; 32];

        fn new() -> Self { Self(Blake2s256::new()) }
        fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
        fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
    }

    #[derive(Clone, Default)]
    struct TestBlake2b(Blake2b512);

    impl Digest for TestBlake2b {
        const DIGEST_NAME: &'static str = "BLAKE2b";
        const OUTPUT_LEN: usize = 64;
        const BLOCK_LEN: usize = 128;
        type Output = [u8; 64];

        fn new() -> Self { Self(Blake2b512::new()) }
        fn input(&mut self, data: impl AsRef<[u8]>) { self.0.update(data.as_ref()); }
        fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
    }

    #[test]
    fn rfc5869_extract_sha256() {
        // A.1 and A.2 use non-empty info, so only Extract applies to Noise for these cases.
        let salt1: [u8; 13] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hmac_hash::<Sha256>(salt1, [[0x0b; 22]]).to_hex(),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let salt2: [u8; 80] = core::array::from_fn(|i| 0x60 + i as u8);
        let ikm2: [u8; 80] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            hmac_hash::<Sha256>(salt2, [ikm2]).to_hex(),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
    }

    // Test with SHA-256 and zero-length salt/info
    // Our implementation uses a zero-length info field and returns the first 64
    // octets. As a result, this test will be a prefix match on the vector
    // provided by the RFC which is 42 bytes.
    #[test]
    fn rfc_5869_test_vector_3() {
        let ikm = Vec::<u8>::from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let (t1, t2) = hkdf_2::<Sha256>([0u8; 32], &ikm);

        let mut calculated_okm = t1.to_vec();
        calculated_okm.extend_from_slice(&t2);
        calculated_okm.truncate(42);
        assert_eq!(
            calculated_okm,
            Vec::<u8>::from_hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
            )
            .unwrap()
        );

        let (o1, o2, o3) = hkdf_3::<Sha256>([0u8; 32], &ikm);
        assert_eq!((o1, o2), (t1, t2));
        let prk = hmac_hash::<Sha256>([0u8; 32], [&ikm]);
        assert_eq!(
            prk.to_hex(),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        assert_eq!(o3, hmac_hash::<Sha256>(prk, [&o2[..], &[3u8][..]]));
    }

    #[test]
    fn rfc_4231_hmac_sha256_and_sha512_vectors() {
        fn check<D: Digest>(key: &[u8], message: &[u8], expected: &str) {
            let tag = hmac_hash::<D>(key, [message]);
            let mut mac = cypher::Hmac::<D>::keyed(key);
            mac.input(message);
            assert_eq!(mac.finalize(), tag);

            // Section 4.6 specifies a 128-bit tag for case 5 only.
            let len = if expected.len() == 32 { 16 } else { D::OUTPUT_LEN };
            assert_eq!(tag.as_ref()[..len].to_hex(), expected);
        }

        let case = |key: &[u8], message: &[u8], sha256: &str, sha512: &str| {
            check::<Sha256>(key, message, sha256);
            check::<TestSha512>(key, message, sha512);
        };

        // RFC 4231 sections 4.2–4.8, in order.
        case(
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde",
                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
        );
        case(
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            concat!(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554",
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        );
        case(
            &[0xaa; 20],
            &[0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            concat!(
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39",
                "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ),
        );
        case(
            &core::array::from_fn::<u8, 25, _>(|i| i as u8 + 1),
            &[0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            concat!(
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db",
                "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ),
        );
        case(
            &[0x0c; 20],
            b"Test With Truncation",
            "a3b6167473100ee06e0c796c2955552b",
            "415fad6271580a531d4179bc891d87a6",
        );
        case(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            concat!(
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352",
                "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        );
        case(
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size data. \
              The key needs to be hashed before being used by the HMAC algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            concat!(
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944",
                "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ),
        );
    }

    #[test]
    fn hmac_accepts_block_sized_keys_and_chunked_messages() {
        // Exact block-size keys (64 and 128 bytes) and multi-chunk input concatenation.
        let exact_64 = [0x5au8; 64];
        let exact_128 = [0x5au8; 128];
        let single_256 = hmac_hash::<Sha256>(exact_64, [b"chunk1-chunk2-chunk3".as_slice()]);
        let split_256 = hmac_hash::<Sha256>(exact_64, [
            b"chunk1-".as_slice(),
            b"chunk2".as_slice(),
            b"-chunk3".as_slice(),
        ]);
        assert_eq!(single_256, split_256);

        let single_512 = hmac_hash::<TestSha512>(exact_128, [b"chunk1-chunk2".as_slice()]);
        let split_512 =
            hmac_hash::<TestSha512>(exact_128, [b"chunk1-".as_slice(), b"chunk2".as_slice()]);
        assert_eq!(single_512, split_512);
    }

    fn assert_noise_hkdf_spec<D: Digest>(ck: D::Output) {
        for ikm in [&b""[..], &b"shared-dh-secret-material"[..], &[0xffu8; 96][..]] {
            let (k1, k2) = hkdf_2::<D>(ck, ikm);
            let (o1, o2, o3) = hkdf_3::<D>(ck, ikm);
            assert_eq!(k1, o1);
            assert_eq!(k2, o2);
            assert!(o1 != o2);
            assert!(o2 != o3);
            assert!(o1 != o3);

            // Noise §4.3 step-by-step definition:
            let temp_key = hmac_hash::<D>(ck, [ikm]);
            assert_eq!(o1, hmac_hash::<D>(temp_key, [&[0x01u8][..]]));
            assert_eq!(o2, hmac_hash::<D>(temp_key, [o1.as_ref(), &[0x02u8][..]]));
            assert_eq!(o3, hmac_hash::<D>(temp_key, [o2.as_ref(), &[0x03u8][..]]));
        }
    }

    #[test]
    fn hkdf_matches_noise_spec_for_all_four_standard_hashes() {
        assert_noise_hkdf_spec::<Sha256>([0x11; 32]);
        assert_noise_hkdf_spec::<TestBlake2s>([0x22; 32]);
        assert_noise_hkdf_spec::<TestSha512>([0x33; 64]);
        assert_noise_hkdf_spec::<TestBlake2b>([0x44; 64]);
    }
}
