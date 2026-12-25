//! End-to-end Noise Protocol Framework compatibility testing against the `snow` crate across all
//! 12 interactive patterns, all 4 standard hash functions, transport mode, rekeying, out-of-order
//! nonces, message size limits, and negative authentication cases.

use std::cell::Cell;

use blake2::digest::{FixedOutput, Update};
use blake2::{Blake2b512, Blake2s256};
use cypher::x25519::{PrivateKey, PublicKey, SharedSecret};
use cypher::{Digest, EcSk, EcSkInvalid, Ecdh, EcdhError, Sha256};
use noise::error::{EncryptionError, NoiseError};
use noise::{HandshakePattern, InitiatorPattern, Keyset, NoiseState, OneWayPattern};
use sha2::Sha512;

const PROLOGUE: &[u8] = b"noise-framework compatibility test";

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

#[derive(Clone, Default)]
struct Sha512Digest(Sha512);

impl Digest for Sha512Digest {
    const NAME: &'static str = "SHA512";
    type Output = [u8; 64];
    type Block = [u8; 128];

    fn new() -> Self { Self(Sha512::default()) }
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

#[derive(Clone, Default)]
struct Blake2sDigest(Blake2s256);

impl Digest for Blake2sDigest {
    const NAME: &'static str = "BLAKE2s";
    type Output = [u8; 32];
    type Block = [u8; 64];

    fn new() -> Self { Self(Blake2s256::default()) }
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

#[derive(Clone, Default)]
struct Blake2bDigest(Blake2b512);

impl Digest for Blake2bDigest {
    const NAME: &'static str = "BLAKE2b";
    type Output = [u8; 64];
    type Block = [u8; 128];

    fn new() -> Self { Self(Blake2b512::default()) }
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(self) -> Self::Output { self.0.finalize_fixed().into() }
}

thread_local! {
    static NEXT_EPHEMERAL: Cell<Option<[u8; 32]>> = const { Cell::new(None) };
}

#[derive(Clone, Eq, PartialEq, Debug)]
struct DeterministicX25519(PrivateKey);

impl DeterministicX25519 {
    fn from_raw(bytes: [u8; 32]) -> Self { Self(ec25519::x25519::SecretKey::new(bytes).into()) }
}

impl EcSk for DeterministicX25519 {
    type Pk = PublicKey;

    fn generate_keypair() -> (Self, Self::Pk) {
        let raw = NEXT_EPHEMERAL
            .with(|cell| cell.take())
            .expect("deterministic ephemeral key must be staged");
        let sk = Self::from_raw(raw);
        let pk = sk.to_pk().expect("valid X25519 scalar");
        (sk, pk)
    }

    fn to_pk(&self) -> Result<Self::Pk, EcSkInvalid> { self.0.to_pk() }
}

impl Ecdh for DeterministicX25519 {
    type SharedSecret = SharedSecret;

    fn ecdh(&self, pk: &Self::Pk) -> Result<Self::SharedSecret, EcdhError> { self.0.ecdh(pk) }
}

fn make_keyset<E: Ecdh>(_e: E, s: Option<E>, rs: Option<E::Pk>) -> Keyset<E> {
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

fn knows_remote_after(pattern: HandshakePattern, is_initiator: bool) -> bool {
    if is_initiator {
        pattern.responder != OneWayPattern::No
    } else {
        pattern.initiator != InitiatorPattern::No
    }
}

fn build_snow_party(
    protocol: &str,
    is_initiator: bool,
    prologue: &[u8],
    local_s: Option<&[u8]>,
    remote_s: Option<&[u8]>,
    fixed_e: Option<&[u8]>,
) -> snow::HandshakeState {
    let mut builder = snow::Builder::new(protocol.parse().unwrap()).prologue(prologue);
    if let Some(s) = local_s {
        builder = builder.local_private_key(s);
    }
    if let Some(rs) = remote_s {
        builder = builder.remote_public_key(rs);
    }
    if let Some(e) = fixed_e {
        builder = builder.fixed_ephemeral_key_for_testing_only(e);
    }
    if is_initiator {
        builder.build_initiator().unwrap()
    } else {
        builder.build_responder().unwrap()
    }
}

fn run_snow_interop_for_digest<D: Digest, const HASHLEN: usize>() {
    let mut snow_msg = [0u8; 4096];
    let mut snow_out = [0u8; 4096];

    for (name, initiator, responder) in ALL_PATTERNS {
        let pattern = HandshakePattern {
            initiator,
            responder,
        };
        let hash_name = match D::NAME {
            "SHA-256" => "SHA256",
            other => other,
        };
        let protocol = format!("Noise_{name}_25519_ChaChaPoly_{hash_name}");
        let is_three_act = initiator == InitiatorPattern::Xmitted;

        for noise_is_initiator in [true, false] {
            for with_payloads in [false, true] {
                let (noise_s, noise_pk) = PrivateKey::generate_keypair();
                let (snow_s, snow_pk) = PrivateKey::generate_keypair();

                let noise_has_s = needs_local_static(pattern, noise_is_initiator);
                let snow_has_s = needs_local_static(pattern, !noise_is_initiator);
                let noise_knows_rs = knows_remote_in_advance(pattern, noise_is_initiator);
                let snow_knows_rs = knows_remote_in_advance(pattern, !noise_is_initiator);

                let mut noise = NoiseState::<PrivateKey, D>::initialize::<HASHLEN>(
                    pattern,
                    noise_is_initiator,
                    PROLOGUE,
                    make_keyset(
                        PrivateKey::generate_keypair().0,
                        noise_has_s.then_some(noise_s),
                        noise_knows_rs.then_some(snow_pk),
                    ),
                );
                let mut snow = build_snow_party(
                    &protocol,
                    !noise_is_initiator,
                    PROLOGUE,
                    snow_has_s.then_some(snow_s.as_slice()),
                    snow_knows_rs.then_some(noise_pk.as_slice()),
                    None,
                );

                let p1: &[u8] = if with_payloads { b"initiator-act-1" } else { b"" };
                let p2: &[u8] = if with_payloads { b"responder-act-2-reply" } else { b"" };
                let p3: &[u8] = if with_payloads { b"initiator-act-3-final" } else { b"" };

                if noise_is_initiator {
                    // Act 1: noise -> snow
                    let m1 = if with_payloads {
                        let (m, r) = noise.advance_with_payload(&[], p1).unwrap();
                        assert!(r.is_empty());
                        m
                    } else {
                        noise.advance(&[]).unwrap()
                    };
                    let n1 = snow.read_message(&m1, &mut snow_out).unwrap();
                    assert_eq!(&snow_out[..n1], p1, "{protocol}");

                    // Act 2: snow -> noise
                    let m2_len = snow.write_message(p2, &mut snow_msg).unwrap();
                    let m2 = &snow_msg[..m2_len];
                    assert_eq!(noise.next_read_len() + p2.len(), m2.len(), "{protocol}");

                    if is_three_act {
                        let m3 = if with_payloads {
                            let (m, r) = noise.advance_with_payload(m2, p3).unwrap();
                            assert_eq!(r, p2, "{protocol}");
                            m
                        } else {
                            noise.advance(m2).unwrap()
                        };
                        assert!(!m3.is_empty(), "{protocol}");
                        let n3 = snow.read_message(&m3, &mut snow_out).unwrap();
                        assert_eq!(&snow_out[..n3], p3, "{protocol}");
                    } else {
                        if with_payloads {
                            let (m, r) = noise.advance_with_payload(m2, &[]).unwrap();
                            assert!(m.is_empty(), "{protocol}");
                            assert_eq!(r, p2, "{protocol}");
                        } else {
                            assert!(noise.advance(m2).unwrap().is_empty(), "{protocol}");
                        }
                    }
                } else {
                    // Act 1: snow -> noise
                    let m1_len = snow.write_message(p1, &mut snow_msg).unwrap();
                    let m1 = &snow_msg[..m1_len];
                    assert_eq!(noise.next_read_len() + p1.len(), m1.len(), "{protocol}");

                    // Act 2: noise -> snow
                    let m2 = if with_payloads {
                        let (m, r) = noise.advance_with_payload(m1, p2).unwrap();
                        assert_eq!(r, p1, "{protocol}");
                        m
                    } else {
                        noise.advance(m1).unwrap()
                    };
                    let n2 = snow.read_message(&m2, &mut snow_out).unwrap();
                    assert_eq!(&snow_out[..n2], p2, "{protocol}");

                    if is_three_act {
                        let m3_len = snow.write_message(p3, &mut snow_msg).unwrap();
                        let m3 = &snow_msg[..m3_len];
                        assert_eq!(noise.next_read_len() + p3.len(), m3.len(), "{protocol}");
                        if with_payloads {
                            let (m, r) = noise.advance_with_payload(m3, &[]).unwrap();
                            assert!(m.is_empty(), "{protocol}");
                            assert_eq!(r, p3, "{protocol}");
                        } else {
                            assert!(noise.advance(m3).unwrap().is_empty(), "{protocol}");
                        }
                    }
                }

                assert!(snow.is_handshake_finished(), "{protocol}");
                assert_eq!(noise.advance(&[]), Err(NoiseError::HandshakeComplete), "{protocol}");
                assert_eq!(
                    noise.get_handshake_hash().unwrap().as_ref(),
                    snow.get_handshake_hash(),
                    "{protocol}"
                );

                let expected_noise_rs =
                    knows_remote_after(pattern, noise_is_initiator).then_some(snow_pk);
                let expected_snow_rs =
                    knows_remote_after(pattern, !noise_is_initiator).then_some(noise_pk);
                assert_eq!(noise.get_remote_static_key(), expected_noise_rs, "{protocol}");
                assert_eq!(
                    snow.get_remote_static(),
                    expected_snow_rs.as_ref().map(|pk| pk.as_slice()),
                    "{protocol}"
                );

                // Verify post-split bidirectional transport mode against `snow::TransportState`.
                let mut snow_tp = snow.into_transport_mode().unwrap();
                let NoiseState::Active {
                    sending_cipher: mut noise_tx,
                    receiving_cipher: mut noise_rx,
                    ..
                } = noise
                else {
                    panic!("{protocol}: noise must be active");
                };

                for msg in [&b""[..], &b"transport frame"[..], &[0x5Au8; 2048][..]] {
                    let ct = noise_tx.encrypt_with_ad(&[], msg).unwrap();
                    let n = snow_tp.read_message(&ct, &mut snow_out).unwrap();
                    assert_eq!(&snow_out[..n], msg, "{protocol} noise -> snow transport");
                    assert_eq!(noise_tx.nonce(), snow_tp.receiving_nonce(), "{protocol}");

                    let n = snow_tp.write_message(msg, &mut snow_msg).unwrap();
                    let pt = noise_rx.decrypt_with_ad(&[], &snow_msg[..n]).unwrap();
                    assert_eq!(&pt[..], msg, "{protocol} snow -> noise transport");
                    assert_eq!(noise_rx.nonce(), snow_tp.sending_nonce(), "{protocol}");
                }
            }
        }
    }
}

#[test]
fn all_patterns_and_hashes_handshake_and_transport_with_snow() {
    run_snow_interop_for_digest::<Sha256, 32>();
    run_snow_interop_for_digest::<Blake2sDigest, 32>();
    run_snow_interop_for_digest::<Sha512Digest, 64>();
    run_snow_interop_for_digest::<Blake2bDigest, 64>();
}

fn assert_deterministic_equivalence_for_digest<D: Digest, const HASHLEN: usize>() {
    let init_s_raw = [0x11u8; 32];
    let init_e_raw = [0x22u8; 32];
    let resp_s_raw = [0x33u8; 32];
    let resp_e_raw = [0x44u8; 32];

    let init_s = DeterministicX25519::from_raw(init_s_raw);
    let init_s_pk = init_s.to_pk().unwrap();
    let resp_s = DeterministicX25519::from_raw(resp_s_raw);
    let resp_s_pk = resp_s.to_pk().unwrap();

    let mut snow_buf1 = [0u8; 1024];
    let mut snow_buf2 = [0u8; 1024];

    for (name, initiator, responder) in ALL_PATTERNS {
        let pattern = HandshakePattern {
            initiator,
            responder,
        };
        let hash_name = match D::NAME {
            "SHA-256" => "SHA256",
            other => other,
        };
        let protocol = format!("Noise_{name}_25519_ChaChaPoly_{hash_name}");

        let mut noise_i = NoiseState::<DeterministicX25519, D>::initialize::<HASHLEN>(
            pattern,
            true,
            PROLOGUE,
            make_keyset(
                DeterministicX25519::from_raw(init_e_raw),
                needs_local_static(pattern, true).then(|| init_s.clone()),
                knows_remote_in_advance(pattern, true).then_some(resp_s_pk),
            ),
        );
        let mut noise_r = NoiseState::<DeterministicX25519, D>::initialize::<HASHLEN>(
            pattern,
            false,
            PROLOGUE,
            make_keyset(
                DeterministicX25519::from_raw(resp_e_raw),
                needs_local_static(pattern, false).then(|| resp_s.clone()),
                knows_remote_in_advance(pattern, false).then_some(init_s_pk),
            ),
        );

        let mut snow_i = build_snow_party(
            &protocol,
            true,
            PROLOGUE,
            needs_local_static(pattern, true).then_some(&init_s_raw[..]),
            knows_remote_in_advance(pattern, true).then_some(resp_s_pk.as_slice()),
            Some(&init_e_raw),
        );
        let mut snow_r = build_snow_party(
            &protocol,
            false,
            PROLOGUE,
            needs_local_static(pattern, false).then_some(&resp_s_raw[..]),
            knows_remote_in_advance(pattern, false).then_some(init_s_pk.as_slice()),
            Some(&resp_e_raw),
        );

        // Act 1
        NEXT_EPHEMERAL.with(|c| c.set(Some(init_e_raw)));
        let (n_m1, _) = noise_i.advance_with_payload(&[], b"det-p1").unwrap();
        NEXT_EPHEMERAL.with(|c| c.set(None));
        let s_m1_len = snow_i.write_message(b"det-p1", &mut snow_buf1).unwrap();
        assert_eq!(&n_m1[..], &snow_buf1[..s_m1_len], "{protocol} act 1 wire bytes");
        snow_r.read_message(&snow_buf1[..s_m1_len], &mut snow_buf2).unwrap();

        // Act 2
        NEXT_EPHEMERAL.with(|c| c.set(Some(resp_e_raw)));
        let (n_m2, _) = noise_r.advance_with_payload(&n_m1, b"det-p2").unwrap();
        NEXT_EPHEMERAL.with(|c| c.set(None));
        let s_m2_len = snow_r.write_message(b"det-p2", &mut snow_buf1).unwrap();
        assert_eq!(&n_m2[..], &snow_buf1[..s_m2_len], "{protocol} act 2 wire bytes");
        snow_i.read_message(&snow_buf1[..s_m2_len], &mut snow_buf2).unwrap();

        if initiator == InitiatorPattern::Xmitted {
            let (n_m3, _) = noise_i.advance_with_payload(&n_m2, b"det-p3").unwrap();
            let _ = noise_r.advance_with_payload(&n_m3, &[]).unwrap();
            let s_m3_len = snow_i.write_message(b"det-p3", &mut snow_buf1).unwrap();
            assert_eq!(&n_m3[..], &snow_buf1[..s_m3_len], "{protocol} act 3 wire bytes");
            snow_r.read_message(&snow_buf1[..s_m3_len], &mut snow_buf2).unwrap();
        } else {
            let _ = noise_i.advance_with_payload(&n_m2, &[]).unwrap();
        }

        assert_eq!(noise_i.get_handshake_hash().unwrap().as_ref(), snow_i.get_handshake_hash());
        assert_eq!(noise_r.get_handshake_hash().unwrap().as_ref(), snow_r.get_handshake_hash());

        let mut snow_i_tp = snow_i.into_transport_mode().unwrap();
        let NoiseState::Active {
            sending_cipher: mut n_i_tx,
            ..
        } = noise_i
        else {
            panic!();
        };
        let n_tp = n_i_tx.encrypt_with_ad(&[], b"det-tp").unwrap();
        let s_tp_len = snow_i_tp.write_message(b"det-tp", &mut snow_buf1).unwrap();
        assert_eq!(&n_tp[..], &snow_buf1[..s_tp_len], "{protocol} transport wire bytes");
    }
}

#[test]
fn deterministic_wire_equivalence_with_snow_across_all_48_suites() {
    assert_deterministic_equivalence_for_digest::<Sha256, 32>();
    assert_deterministic_equivalence_for_digest::<Blake2sDigest, 32>();
    assert_deterministic_equivalence_for_digest::<Sha512Digest, 64>();
    assert_deterministic_equivalence_for_digest::<Blake2bDigest, 64>();
}

#[test]
fn transport_rekey_and_out_of_order_nonces_with_snow() {
    let protocol = "Noise_XX_25519_ChaChaPoly_SHA256";
    let xx = HandshakePattern {
        initiator: InitiatorPattern::Xmitted,
        responder: OneWayPattern::Xmitted,
    };
    let (noise_s, _) = PrivateKey::generate_keypair();
    let (snow_s, _) = PrivateKey::generate_keypair();

    let mut noise = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        xx,
        true,
        PROLOGUE,
        make_keyset(PrivateKey::generate_keypair().0, Some(noise_s), None),
    );
    let mut snow = build_snow_party(protocol, false, PROLOGUE, Some(snow_s.as_slice()), None, None);

    let mut buf = [0u8; 1024];
    let mut out = [0u8; 1024];
    let m1 = noise.advance(&[]).unwrap();
    snow.read_message(&m1, &mut out).unwrap();
    let m2_len = snow.write_message(&[], &mut buf).unwrap();
    let m3 = noise.advance(&buf[..m2_len]).unwrap();
    snow.read_message(&m3, &mut out).unwrap();

    let mut snow_tp = snow.into_transport_mode().unwrap();
    let NoiseState::Active {
        sending_cipher: mut noise_tx,
        receiving_cipher: mut noise_rx,
        ..
    } = noise
    else {
        panic!("expected active state");
    };

    // Baseline message before rekey.
    let ct0 = noise_tx.encrypt_with_ad(&[], b"before-rekey").unwrap();
    let n = snow_tp.read_message(&ct0, &mut out).unwrap();
    assert_eq!(&out[..n], b"before-rekey");

    // 1. `noise` rekeys outgoing: `snow` rejects until `snow.rekey_incoming()`, then decrypts that
    //    exact ciphertext (proving identical rekey derivation and preserved nonce).
    for round in 0..3u8 {
        noise_tx.rekey();
        let rekeyed_ct = noise_tx.encrypt_with_ad(&[], &[b'R', round]).unwrap();
        let pre_nonce = snow_tp.receiving_nonce();
        assert!(snow_tp.read_message(&rekeyed_ct, &mut out).is_err());
        assert_eq!(snow_tp.receiving_nonce(), pre_nonce);

        snow_tp.rekey_incoming();
        assert_eq!(snow_tp.receiving_nonce(), pre_nonce);
        let n = snow_tp.read_message(&rekeyed_ct, &mut out).unwrap();
        assert_eq!(&out[..n], &[b'R', round]);
    }

    // 2. `snow` rekeys outgoing: `noise` rejects without advancing nonce, rekeys, then decrypts!
    for round in 0..3u8 {
        snow_tp.rekey_outgoing();
        let len = snow_tp.write_message(&[b'S', round], &mut buf).unwrap();
        let expected_nonce = noise_rx.nonce();
        assert!(noise_rx.decrypt_with_ad(&[], &buf[..len]).is_err());
        assert_eq!(noise_rx.nonce(), expected_nonce);
        noise_rx.rekey();
        assert_eq!(noise_rx.decrypt_with_ad(&[], &buf[..len]).unwrap(), &[b'S', round]);
    }

    // 3. Stateless / out-of-order explicit nonces against `snow::StatelessTransportState`.
    let mut noise2 = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        true,
        PROLOGUE,
        make_keyset(PrivateKey::generate_keypair().0, None, None),
    );
    let mut snow2 =
        build_snow_party("Noise_NN_25519_ChaChaPoly_SHA256", false, PROLOGUE, None, None, None);
    let m1 = noise2.advance(&[]).unwrap();
    snow2.read_message(&m1, &mut out).unwrap();
    let m2_len = snow2.write_message(&[], &mut buf).unwrap();
    assert!(noise2.advance(&buf[..m2_len]).unwrap().is_empty());

    let snow_stateless = snow2.into_stateless_transport_mode().unwrap();
    let NoiseState::Active {
        sending_cipher: mut n_tx,
        receiving_cipher: mut n_rx,
        ..
    } = noise2
    else {
        panic!();
    };

    for explicit_nonce in [7u64, 0, 42, 9999, u64::MAX - 1] {
        n_tx.set_nonce(explicit_nonce);
        let ct = n_tx.encrypt_with_ad(&[], b"stateless-ab").unwrap();
        let n = snow_stateless.read_message(explicit_nonce, &ct, &mut out).unwrap();
        assert_eq!(&out[..n], b"stateless-ab");

        let len = snow_stateless.write_message(explicit_nonce, b"stateless-ba", &mut buf).unwrap();
        n_rx.set_nonce(explicit_nonce);
        assert_eq!(n_rx.decrypt_with_ad(&[], &buf[..len]).unwrap(), b"stateless-ba");
    }

    // Both `noise` and `snow` reject reserved nonce `u64::MAX`.
    assert!(n_tx.encrypt_with_ad(&[], b"x").is_err());
    assert!(snow_stateless.write_message(u64::MAX, b"x", &mut buf).is_err());
}

#[test]
fn max_message_length_and_negative_interop_with_snow() {
    // 1. Exact 65535-byte handshake and transport frames interoperate with `snow`; 65536 fails.
    let mut noise = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        HandshakePattern::nn(),
        true,
        PROLOGUE,
        make_keyset(PrivateKey::generate_keypair().0, None, None),
    );
    let mut snow =
        build_snow_party("Noise_NN_25519_ChaChaPoly_SHA256", false, PROLOGUE, None, None, None);

    let mut big_wire = vec![0u8; 70000];
    let mut big_out = vec![0u8; 70000];

    let max_act1_payload = vec![0x3Au8; 65503]; // 32 + 65503 == 65535
    let (act1, _) = noise.advance_with_payload(&[], &max_act1_payload).unwrap();
    assert_eq!(act1.len(), 65535);
    let n = snow.read_message(&act1, &mut big_out).unwrap();
    assert_eq!(&big_out[..n], &max_act1_payload[..]);

    assert!(snow.write_message(&[0u8; 65488], &mut big_wire).is_err()); // 48 + 65488 == 65536
    let max_act2_payload = vec![0x7Bu8; 65487]; // 48 + 65487 == 65535
    let act2_len = snow.write_message(&max_act2_payload, &mut big_wire).unwrap();
    assert_eq!(act2_len, 65535);
    let (empty, recv2) = noise.advance_with_payload(&big_wire[..act2_len], &[]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(recv2, max_act2_payload);

    let mut snow_tp = snow.into_transport_mode().unwrap();
    let NoiseState::Active {
        sending_cipher: mut n_tx,
        receiving_cipher: mut n_rx,
        ..
    } = noise
    else {
        panic!();
    };

    assert_eq!(
        n_tx.encrypt_with_ad(&[], &[0x11; 65520]),
        Err(EncryptionError::ExceedingMaxLength(65536))
    );
    assert!(snow_tp.write_message(&[0x11; 65520], &mut big_wire).is_err());

    let max_tp = vec![0x9Cu8; 65519]; // 65519 + 16 == 65535
    let ct = n_tx.encrypt_with_ad(&[], &max_tp).unwrap();
    assert_eq!(ct.len(), 65535);
    let n = snow_tp.read_message(&ct, &mut big_out).unwrap();
    assert_eq!(&big_out[..n], &max_tp[..]);

    let len = snow_tp.write_message(&max_tp, &mut big_wire).unwrap();
    assert_eq!(len, 65535);
    assert_eq!(n_rx.decrypt_with_ad(&[], &big_wire[..len]).unwrap(), max_tp);

    // 2. Prologue mismatch and wrong pre-shared static key between `noise` and `snow` fail.
    let nk = HandshakePattern {
        initiator: InitiatorPattern::No,
        responder: OneWayPattern::Known,
    };
    let (snow_s, snow_pk) = PrivateKey::generate_keypair();
    let (_, wrong_pk) = PrivateKey::generate_keypair();

    let mut bad_prologue_noise = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        nk,
        true,
        b"wrong-prologue",
        make_keyset(PrivateKey::generate_keypair().0, None, Some(snow_pk)),
    );
    let mut snow_nk = build_snow_party(
        "Noise_NK_25519_ChaChaPoly_SHA256",
        false,
        PROLOGUE,
        Some(snow_s.as_slice()),
        None,
        None,
    );
    let m1 = bad_prologue_noise.advance(&[]).unwrap();
    assert!(snow_nk.read_message(&m1, &mut big_out).is_err());

    let mut wrong_rs_noise = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        nk,
        true,
        PROLOGUE,
        make_keyset(PrivateKey::generate_keypair().0, None, Some(wrong_pk)),
    );
    let mut fresh_snow_nk = build_snow_party(
        "Noise_NK_25519_ChaChaPoly_SHA256",
        false,
        PROLOGUE,
        Some(snow_s.as_slice()),
        None,
        None,
    );
    let m1 = wrong_rs_noise.advance(&[]).unwrap();
    assert!(fresh_snow_nk.read_message(&m1, &mut big_out).is_err());

    // 3. Tampered and truncated `snow` messages are rejected by `noise`.
    let mut snow_init = build_snow_party(
        "Noise_NK_25519_ChaChaPoly_SHA256",
        true,
        PROLOGUE,
        None,
        Some(snow_pk.as_slice()),
        None,
    );
    let len = snow_init.write_message(b"secret", &mut big_wire).unwrap();
    for bad_len in [0, 15, 32, 47] {
        let mut resp = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
            nk,
            false,
            PROLOGUE,
            make_keyset(PrivateKey::generate_keypair().0, Some(snow_s.clone()), None),
        );
        assert!(resp.advance_with_payload(&big_wire[..bad_len], &[]).is_err());
    }
    let mut tampered = big_wire[..len].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;
    let mut resp = NoiseState::<PrivateKey, Sha256>::initialize::<32>(
        nk,
        false,
        PROLOGUE,
        make_keyset(PrivateKey::generate_keypair().0, Some(snow_s), None),
    );
    assert!(matches!(
        resp.advance_with_payload(&tampered, &[]),
        Err(NoiseError::Encryption(EncryptionError::ChaCha(_)))
    ));
}
