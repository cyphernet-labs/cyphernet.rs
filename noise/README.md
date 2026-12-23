# Noise protocol framework in Rust

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/noise-framework)](https://crates.io/crates/noise-framework)
[![Docs](https://docs.rs/noise-framework/badge.svg)](https://docs.rs/noise-framework)
[![Apache-2 licensed](https://img.shields.io/crates/l/noise-framework)](../LICENSE)

Pure-Rust SANS-IO implementation of the [Noise Protocol Framework][noise spec]
with minimal dependencies, parameterized generically over elliptic curves and
cryptographic digests via `cyphergraphy` (`NoiseState<E, D>`).

The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet).

> **Note:** The Cargo package is named `noise-framework`, while its Rust library
> target is named `noise` (`use noise::*;`).


## Manifest

```yaml
Name: noise-framework
Type: Library
Kind: Free software
License: Apache-2.0
Language: Rust
Compiler: 1.69
Author: Maxim Orlovsky
Maintained: Cyphernet DAO, Switzerland
Maintainers:
  Maxim Orlovsky:
    GitHub: @dr-orlovsky
    GPG: EAE730CEC0C663763F028A5860094BAF18A26EC9
    SSH: BoSGFzbyOKC7Jm28MJElFboGepihCpHop60nS8OoG/A
    EMail: dr@orlovsky.ch
  Alexis Sellier:
    GitHub: @cloudhead
    SSH: iTDjRHSIaoL8dpHbQ0mv+y0IQqPufGl2hQwk4TbXFlw
```


## Features

### Supported Noise constructions

- **All 12 interactive fundamental handshake patterns**:
  `NN`, `NK`, `NX`, `XN`, `XK`, `XX`, `KN`, `KK`, `KX`, `IN`, `IK`, `IX`
  (constructed via `HandshakePattern { initiator, responder }`).
- **AEAD cipher**: `ChaChaPoly` (`ChaCha20-Poly1305` per RFC 8439), including
  cipher state `rekey()` and strict 65,535-byte frame bounds.
- **Elliptic-curve DH (`cypher::Ecdh`)**: `Curve25519` (`25519`), `Secp256k1`
  (`secp256k1`), and `Edwards25519`.
- **Hash functions (`cypher::Digest`)**: any 32-byte or 64-byte digest
  implementation (such as `Sha256`).
- **Handshake payloads & channel binding**: supports authenticated payloads on
  handshake acts (`advance_with_payload`), exposes exact frame lengths via
  `next_read_len()` for stream transports, and provides the finalized
  `HandshakeHash` and verified remote static public key upon splitting into
  directional `CipherState`s.

### Current non-goals

The library currently **does not** provide:
- AEAD ciphers other than `ChaCha20-Poly1305`;
- Pre-shared symmetric key (`psk`) modifier tokens;
- Deferred handshake patterns.

### Cargo feature flags

| Feature | Description |
| --- | --- |
| `x25519` | Enables Curve25519 ECDH and key generation in `cyphergraphy` |
| `secp256k1` | Enables Secp256k1 support and key generation in `cyphergraphy` |
| `sha2` | Enables SHA-2 (`Sha256`) digest support in `cyphergraphy` |
| `sha3` | Enables SHA-3 feature in `cyphergraphy` |
| `blake3` | Enables BLAKE3 feature in `cyphergraphy` |


## Usage

```toml
[dependencies]
noise-framework = { version = "0.4", features = ["x25519", "sha2"] }
cyphergraphy = { version = "0.3", features = ["x25519", "sha2"] }
```

```rust
use cypher::{x25519, EcSk, Sha256};
use noise::{HandshakePattern, InitiatorPattern, Keyset, NoiseState, OneWayPattern};

let (alice_s, alice_pk) = x25519::PrivateKey::generate_keypair();
let (bob_s, bob_pk) = x25519::PrivateKey::generate_keypair();

// Noise_XK_25519_ChaChaPoly_SHA256 (initiator knows responder's static pubkey)
let pattern = HandshakePattern {
    initiator: InitiatorPattern::Xmitted,
    responder: OneWayPattern::Known,
};

let mut alice = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    pattern,
    true,
    b"",
    Keyset { e: None, s: Some(alice_s), re: None, rs: Some(bob_pk) },
);
let mut bob = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    pattern,
    false,
    b"",
    Keyset { e: None, s: Some(bob_s), re: None, rs: None },
);

let act1 = alice.advance(&[]).unwrap();
let act2 = bob.advance(&act1).unwrap();
let act3 = alice.advance(&act2).unwrap();
let done = bob.advance(&act3).unwrap();
assert!(done.is_empty());

assert_eq!(alice.get_handshake_hash(), bob.get_handshake_hash());
assert_eq!(bob.get_remote_static_key(), Some(alice_pk));
```


## Documentation

API reference documentation for the library can be accessed at
<https://docs.rs/noise-framework/>.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](../LICENSE) file for the license details.

[noise spec]: http://noiseprotocol.org/noise.html
