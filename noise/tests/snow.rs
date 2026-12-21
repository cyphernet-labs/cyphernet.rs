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
        let mut builder = snow::Builder::new(PROTOCOL.parse().unwrap()).prologue(PROLOGUE);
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

/// Patterns in which the responder's static key is known to the initiator in advance.
#[test]
fn known_responder_handshake_with_snow() {
    use cypher::EcSk;
    use noise::{HandshakePattern, InitiatorPattern, OneWayPattern};

    for (name, initiator) in [
        ("NK", InitiatorPattern::No),
        ("XK", InitiatorPattern::Xmitted),
        ("KK", InitiatorPattern::Known),
        ("IK", InitiatorPattern::Immediately),
    ] {
        let pattern = HandshakePattern {
            initiator,
            responder: OneWayPattern::Known,
        };
        // The responder knows the initiator's static key in advance only in KK.
        let knows_remote = |is_initiator| is_initiator || initiator == InitiatorPattern::Known;

        for noise_is_initiator in [true, false] {
            let (noise_s, noise_pk) = PrivateKey::generate_keypair();
            let (snow_s, snow_pk) = PrivateKey::generate_keypair();

            let keyset = Keyset {
                e: None,
                s: Some(noise_s),
                re: None,
                rs: knows_remote(noise_is_initiator).then_some(snow_pk),
            };
            let mut noise =
                NoiseState::initialize::<32>(pattern, noise_is_initiator, PROLOGUE, keyset);

            let protocol = format!("Noise_{name}_25519_ChaChaPoly_SHA256");
            let mut builder = snow::Builder::new(protocol.parse().unwrap())
                .prologue(PROLOGUE)
                .local_private_key(snow_s.as_slice());
            if knows_remote(!noise_is_initiator) {
                builder = builder.remote_public_key(noise_pk.as_slice());
            }
            let mut snow = match noise_is_initiator {
                true => builder.build_responder(),
                false => builder.build_initiator(),
            }
            .unwrap();

            // The initiator writes first, then each side answers the message of the other.
            let mut message = [0u8; 1024];
            let mut input = vec![];
            if !noise_is_initiator {
                let len = snow.write_message(&[], &mut message).unwrap();
                input = message[..len].to_vec();
            }
            loop {
                let output = noise.advance(&input).unwrap();
                if output.is_empty() {
                    break;
                }
                snow.read_message(&output, &mut [0u8; 1024]).unwrap();
                if snow.is_handshake_finished() {
                    break;
                }
                let len = snow.write_message(&[], &mut message).unwrap();
                input = message[..len].to_vec();
            }

            assert!(snow.is_handshake_finished(), "{name}");
            assert_eq!(
                noise.get_handshake_hash().unwrap().as_slice(),
                snow.get_handshake_hash(),
                "{name}"
            );
        }
    }
}
