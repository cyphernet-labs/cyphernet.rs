//! Interoperability between the libraries re-exported by `cyphernet`.

use cyphernet::addr::{HostName, NetAddr, PartialAddr};
use cyphernet::proxy::socks5::Socks5;

#[test]
fn socks5_connect_preserves_the_first_application_bytes() {
    // RFC 1928 sections 3–6. This transcript uses CONNECT to 192.0.2.1:9735.
    let target = "192.0.2.1".parse::<PartialAddr<HostName, 9735>>().unwrap();
    let mut client = Socks5::with(NetAddr::from(target), true);
    let mut incoming = &b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x38hello"[..];
    let mut sent = Vec::new();
    for expected in [0, 2, 5, 5] {
        assert_eq!(client.next_read_len(), expected);
        let (frame, rest) = incoming.split_at(client.next_read_len());
        sent.extend(client.advance(frame).unwrap());
        incoming = rest;
    }
    assert_eq!(sent, [5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0x26, 0x07]);
    assert!(matches!(client, Socks5::Active(addr) if addr == NetAddr::localhost(1080)));
    assert_eq!(incoming, b"hello");
}

#[cfg(all(feature = "eidolon", feature = "ed25519", feature = "pem"))]
#[test]
fn eidolon_ed25519_credential_wire_format() {
    use cyphernet::auth::eidolon::{EidolonState, Error};
    use cyphernet::display::Encoding;
    use cyphernet::{ed25519, EcSign};

    // RFC 8410 section 10.3 example key. The Eidolon frame is a local fixture, with both
    // signatures computed independently using Python cryptography's Ed25519PrivateKey.sign.
    let sk = ed25519::PrivateKey::from_pem(concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n",
        "-----END PRIVATE KEY-----\n",
    ))
    .unwrap();
    let cert = sk.cert().unwrap();
    let mut initiator = EidolonState::initiator(cert, vec![]);
    initiator.init(b"cyphernet");
    let frame = initiator.advance(&[], &sk).unwrap();
    // pk || Sign(pk) || Sign(session_nonce)
    assert_eq!(
        Encoding::Base16.encode(&frame),
        concat!(
            "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
            "8da0926b676b92636b6fd9f3114f161b02e8c759f4999f9589d1e2ff0008da29",
            "6c33b2bb40d89743db26078f107de3d28bd07cae524df631b73e25ceda4a1a08",
            "6d9d1c60443b0af030f45fd69c09df73f728c05aed4e95eecc1a829fba7d61b9",
            "4b31598a1b36d4a96079fe013aecfd231ce70ae5c9f4daa0c9f24948b4e99906",
        )
    );

    let mut responder = EidolonState::responder(cert, vec![cert.pk]);
    responder.init(b"cyphernet");
    assert_eq!(responder.next_read_len(), frame.len());
    for (offset, error) in [(32, Error::InvalidCert), (96, Error::SigMismatch)] {
        let mut altered = frame.clone();
        altered[offset] ^= 1;
        assert_eq!(responder.advance(&altered, &sk), Err(error));
        assert!(responder.remote_cert().is_none());
    }
    assert_eq!(responder.advance(&frame, &sk).unwrap(), frame);
    assert_eq!(responder.remote_cert(), Some(&cert));
}

#[cfg(all(feature = "p2p-ed25519", feature = "multibase"))]
#[test]
fn multibase_peer_address_distinguishes_key_and_endpoint_errors() {
    use std::net::IpAddr;

    use cyphernet::addr::{AddrParseError, PeerAddr, PeerAddrParseError};
    use cyphernet::{ed25519, EcPk};

    type Peer = PeerAddr<ed25519::PublicKey, NetAddr<IpAddr>>;
    let id = ed25519::PublicKey::base_point();
    let text = format!("{id}@127.0.0.1:9735");
    let peer = text.parse::<Peer>().unwrap();
    assert_eq!(peer, Peer::new(id, NetAddr::localhost(9735)));
    assert_eq!(peer.to_string(), text);
    assert!(matches!("127.0.0.1:9735".parse::<Peer>(), Err(PeerAddrParseError::InvalidFormat)));
    assert!(matches!("!bad@127.0.0.1:9735".parse::<Peer>(), Err(PeerAddrParseError::Key(_))));
    assert!(matches!(
        format!("{id}@127.0.0.1:65536").parse::<Peer>(),
        Err(PeerAddrParseError::Addr(AddrParseError::InvalidPort))
    ));
}

#[cfg(all(
    feature = "eidolon",
    feature = "ed25519",
    feature = "noise_x25519",
    feature = "noise_sha2"
))]
#[test]
fn eidolon_authenticates_both_peers_over_the_noise_channel() {
    use cyphernet::auth::eidolon::{EidolonState, Error};
    use cyphernet::encrypt::noise::{CipherState, HandshakePattern, Keyset, NoiseState};
    use cyphernet::{ed25519, x25519, EcSign, EcSk, Sha256};

    type Session = NoiseState<x25519::PrivateKey, Sha256>;
    fn transport(session: Session) -> (CipherState, CipherState, [u8; 32]) {
        let Session::Active {
            sending_cipher,
            receiving_cipher,
            handshake_hash,
            ..
        } = session
        else {
            panic!("expected an established Noise channel");
        };
        (sending_cipher, receiving_cipher, handshake_hash)
    }

    let start = |initiator| {
        Session::initialize::<32>(
            HandshakePattern::nn(),
            initiator,
            b"cyphernet",
            Keyset::noise_nn(),
        )
    };
    let (mut client, mut server) = (start(true), start(false));
    let first = client.advance(&[]).unwrap();
    let last = server.advance(&first).unwrap();
    assert!(client.advance(&last).unwrap().is_empty());
    let (mut alice_tx, mut alice_rx, alice_hash) = transport(client);
    let (mut bob_tx, mut bob_rx, bob_hash) = transport(server);
    assert_eq!(alice_hash, bob_hash);

    let (alice_sk, alice_id) = ed25519::PrivateKey::generate_keypair();
    let (bob_sk, bob_id) = ed25519::PrivateKey::generate_keypair();
    let alice_cert = alice_sk.cert().unwrap();
    let bob_cert = bob_sk.cert().unwrap();
    let mut alice = EidolonState::initiator(alice_cert, vec![bob_id]);
    let mut bob = EidolonState::responder(bob_cert, vec![alice_id]);
    alice.init(alice_hash);
    bob.init(bob_hash);

    let request = alice.advance(&[], &alice_sk).unwrap();
    assert_eq!(request.len(), bob.next_read_len());
    let ciphertext = alice_tx.encrypt_with_ad(&[], &request).unwrap();
    let request = bob_rx.decrypt_with_ad(&[], &ciphertext).unwrap();

    // Valid credentials must still match the receiving session's handshake hash.
    let mut other_session = EidolonState::responder(bob_cert, vec![alice_id]);
    let mut other_hash = bob_hash;
    other_hash[0] ^= 1;
    other_session.init(other_hash);
    assert_eq!(other_session.advance(&request, &bob_sk), Err(Error::SigMismatch));
    assert!(other_session.remote_cert().is_none());

    let reply = bob.advance(&request, &bob_sk).unwrap();
    assert_eq!(reply.len(), alice.next_read_len());
    let ciphertext = bob_tx.encrypt_with_ad(&[], &reply).unwrap();
    let reply = alice_rx.decrypt_with_ad(&[], &ciphertext).unwrap();
    assert!(alice.advance(&reply, &alice_sk).unwrap().is_empty());
    assert_eq!(alice.remote_cert(), Some(&bob_cert));
    assert_eq!(bob.remote_cert(), Some(&alice_cert));
}

#[cfg(all(feature = "sha2", feature = "ripemd", feature = "dns"))]
#[test]
fn cypherhash_digests_and_confined_dns_socks5_interop() {
    use cyphernet::addr::DnsName;
    use cyphernet::{Hmac, HmacRipemd160, HmacSha256, Ripemd160, Sha256};

    let payload = b"cyphernet-amplify-v5-cypherhash";
    let sha = Sha256::digest(payload);
    let ripemd = Ripemd160::digest(&sha);
    assert_eq!(ripemd.len(), 20);

    let key = b"channel-mac-key";
    let sha_tag = Hmac::<Sha256>::mac(key, payload);
    assert!(!Hmac::<Sha256>::new(key).verify_slice(&sha_tag));
    let mut mac256 = Hmac::<Sha256>::new(key);
    mac256.update(payload);
    assert!(mac256.verify(&sha_tag));
    assert!(HmacSha256::new(key).chain_update(payload).verify(&sha_tag));

    let ripemd_tag = Hmac::<Ripemd160>::mac(key, payload);
    assert!(HmacRipemd160::new(key).chain_update(payload).verify(&ripemd_tag));

    let dns: DnsName = "cyphernet.io".parse().unwrap();
    let target = NetAddr::new(HostName::Dns(dns), 9735);
    let socks_a = Socks5::with(target, true);
    let socks_b = socks_a.clone();
    assert_eq!(socks_a, socks_b);
}
