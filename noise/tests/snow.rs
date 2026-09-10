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
        let mut builder = snow::Builder::new(PROTOCOL.parse().unwrap())
            .prologue(PROLOGUE);
        if let Some(e) = &keys.e {
            builder = builder.fixed_ephemeral_key_for_testing_only(e.as_slice());
        }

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
                }
            }

            assert_eq!(noise.advance(&[]), Err(noise::error::NoiseError::HandshakeComplete));
            assert!(snow.is_handshake_finished());
            assert_eq!(noise.get_handshake_hash().unwrap().as_slice(), snow.get_handshake_hash());
        }
    }
}
