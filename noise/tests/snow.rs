//! Shallow compatibility testing against the `snow` crate.

use cypher::x25519::PrivateKey;

// Concretion of [`noise::Keyset`] for the tests in this module.
type Keyset = noise::Keyset<PrivateKey>;

// Concretion of [`noise::NoiseState`] for the tests in this module.
type NoiseState = noise::NoiseState<PrivateKey, cypher::Sha256>;

const PROLOGUE: &[u8] = b"noise-framework compatibility test";
const PROTOCOL: &str = "Noise_NN_25519_ChaChaPoly_SHA256";

#[derive(Clone, Copy, Debug)]
enum Role {
    Initiator,
    Responder,
}

impl Role {
    fn noise(self, keys: Keyset) -> NoiseState {
        NoiseState::initialize::<32>(
            noise::HandshakePattern::nn(),
            matches!(self, Role::Initiator),
            PROLOGUE,
            keys,
        )
    }

    fn snow(self, keys: Keyset) -> snow::HandshakeState {
        let builder = snow::Builder::new(PROTOCOL.parse().unwrap())
            .prologue(PROLOGUE)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(keys.e.as_slice());

        let state = match self {
            Role::Initiator => builder.build_initiator(),
            Role::Responder => builder.build_responder(),
        };

        state.unwrap()
    }
}

#[derive(Clone, Copy, Debug)]
struct Configuration {
    noise: Role,
    snow: Role,
}

impl Configuration {
    fn noise_to_snow() -> Self {
        Self {
            noise: Role::Initiator,
            snow: Role::Responder,
        }
    }

    fn snow_to_noise() -> Self {
        Self {
            noise: Role::Responder,
            snow: Role::Initiator,
        }
    }
}

#[test]
fn handshake_hash_matches_snow() {
    let initiator_keys = Keyset::noise_nn();
    let responder_keys = Keyset::noise_nn();

    let mut snow_initiator = Role::Initiator.snow(initiator_keys.clone());
    let mut snow_responder = Role::Responder.snow(responder_keys.clone());

    let mut noise_initiator = Role::Initiator.noise(initiator_keys);
    let mut noise_responder = Role::Responder.noise(responder_keys);

    let first = noise_initiator.advance(&[]).unwrap();
    let second = noise_responder.advance(&first).unwrap();

    assert!(noise_initiator.advance(&second).unwrap().is_empty());
    // One final call to enter the active state.
    assert!(noise_responder.advance(&[]).unwrap().is_empty());

    let mut message = [0u8; 1024];
    let mut payload = [0u8; 1024];

    let len = snow_initiator.write_message(&[], &mut message).unwrap();
    assert_eq!(snow_responder.read_message(&message[..len], &mut payload).unwrap(), 0);

    let len = snow_responder.write_message(&[], &mut message).unwrap();
    assert_eq!(snow_initiator.read_message(&message[..len], &mut payload).unwrap(), 0);

    assert!(snow_initiator.is_handshake_finished());
    assert!(snow_responder.is_handshake_finished());

    let hash = noise_initiator.get_handshake_hash().unwrap();
    assert_eq!(noise_responder.get_handshake_hash().unwrap(), hash);
    assert_eq!(hash.as_slice(), snow_initiator.get_handshake_hash());
    assert_eq!(hash.as_slice(), snow_responder.get_handshake_hash());
}

#[test]
fn handshake_with_snow() {
    for configuration in [Configuration::noise_to_snow(), Configuration::snow_to_noise()] {
        for payload in [&b""[..], &b"hello from the initiator"[..]] {
            let mut noise = configuration.noise.noise(Keyset::noise_nn());
            let mut snow = configuration.snow.snow(Keyset::noise_nn());
            let mut message = [0u8; 1024];
            let mut received = [0u8; 1024];

            match configuration.noise {
                Role::Initiator => {
                    let (first, read_payload) = noise.advance_with_payload(&[], payload).unwrap();
                    assert!(read_payload.is_empty());
                    let len = snow.read_message(&first, &mut received).unwrap();
                    assert_eq!(&received[..len], payload);
                    let len = snow.write_message(payload, &mut message).unwrap();
                    let (output, read_payload) =
                        noise.advance_with_payload(&message[..len], &[]).unwrap();
                    assert!(output.is_empty());
                    assert_eq!(read_payload, payload);
                }

                Role::Responder => {
                    let len = snow.write_message(payload, &mut message).unwrap();
                    let (second, read_payload) =
                        noise.advance_with_payload(&message[..len], payload).unwrap();
                    assert_eq!(read_payload, payload);
                    let len = snow.read_message(&second, &mut received).unwrap();
                    assert_eq!(&received[..len], payload);
                    assert!(noise.advance(&[]).unwrap().is_empty());
                }
            }

            assert!(snow.is_handshake_finished());
            assert_eq!(noise.get_handshake_hash().unwrap().as_slice(), snow.get_handshake_hash());
        }
    }
}
