# Eidolon: network authentication separated from encryption

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/eidolon-auth)](https://crates.io/crates/eidolon-auth)
[![Docs](https://docs.rs/eidolon-auth/badge.svg)](https://docs.rs/eidolon-auth)
[![Apache-2 licensed](https://img.shields.io/crates/l/eidolon-auth)](../LICENSE)

Binary peer authentication protocol for network connections abstracted from the
transport encryption layer.

The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet).

> **Note:** The Cargo package is named `eidolon-auth`, while its Rust library
> target is named `eidolon` (`use eidolon::*;`).


## Overview

Most existing secure network protocols — such as TLS, SSH, or static-key Noise
handshakes — couple identity authentication directly into the encryption
handshake. In many privacy-preserving architectures, however, it is desirable
to establish transport encryption using purely ephemeral keys first (for
example `Noise_NN`), and perform identity authentication over the encrypted
channel afterward using any signature scheme (Ed25519, BIP340 Schnorr, ECDSA,
or post-quantum schemes).

Eidolon provides a compact, SANS-IO state machine (`EidolonState<S>`) that
binds peer authentication to an arbitrary session `nonce` (such as the Noise
handshake hash):

1. Both peers construct an `EidolonState` via `EidolonState::initiator` or
   `EidolonState::responder` with their self-signed `cypher::Cert<S>` and an
   optional allowlist of authorized remote public keys.
2. Once the encrypted transport handshake completes, both peers call
   `state.init(session_nonce)` with the shared channel-binding value.
3. Peers exchange fixed-size credential frames (`pk || cert_sig || nonce_sig`)
   driven by `state.next_read_len()` and `state.advance(input, &signer)` until
   `state.is_complete()` is `true`, exposing the verified remote certificate
   via `state.remote_cert()`.


## Usage

```toml
[dependencies]
eidolon-auth = "0.3"
cyphergraphy = { version = "0.3", features = ["ed25519"] }
```

```rust
use cypher::{ed25519, EcSign, EcSk};
use eidolon::EidolonState;

let (alice_sk, alice_pk) = ed25519::PrivateKey::generate_keypair();
let (bob_sk, bob_pk) = ed25519::PrivateKey::generate_keypair();

let alice_cert = alice_sk.cert().unwrap();
let bob_cert = bob_sk.cert().unwrap();

let mut alice = EidolonState::initiator(alice_cert, vec![bob_pk]);
let mut bob = EidolonState::responder(bob_cert, vec![alice_pk]);

let session_nonce = b"unique-encrypted-channel-handshake-hash";
alice.init(session_nonce);
bob.init(session_nonce);

// 1. Initiator sends credentials
let msg1 = alice.advance(&[], &alice_sk).unwrap();
// 2. Responder verifies initiator and replies with its own credentials
let msg2 = bob.advance(&msg1, &bob_sk).unwrap();
// 3. Initiator verifies responder
let done = alice.advance(&msg2, &alice_sk).unwrap();
assert!(done.is_empty());

assert!(alice.is_complete() && bob.is_complete());
assert_eq!(alice.remote_cert(), Some(&bob_cert));
assert_eq!(bob.remote_cert(), Some(&alice_cert));
```


## Manifest

```yaml
Name: eidolon-auth
Type: Library
Kind: Free software
License: Apache-2.0
Language: Rust
Compiler: 1.100.0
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


## Documentation

API reference documentation for the library can be accessed at
<https://docs.rs/eidolon-auth/>.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](../LICENSE) file for the license details.
