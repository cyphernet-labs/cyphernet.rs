# Cyphergraphy: implementation-independent abstractions for cryptographic algorithms

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/cyphergraphy)](https://crates.io/crates/cyphergraphy)
[![Docs](https://docs.rs/cyphergraphy/badge.svg)](https://docs.rs/cyphergraphy)
[![Apache-2 licensed](https://img.shields.io/crates/l/cyphergraphy)](../LICENSE)

Implementation-independent traits and wrapper types for elliptic-curve key
exchange, digital signatures, self-signed identity certificates, and
cryptographic digests used in end-to-end encrypted and authenticated networking.

The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet)
and provides the foundational cryptographic traits consumed by `cypheraddr`,
`eidolon-auth`, and `noise-framework`.

> **Note:** The Cargo package is named `cyphergraphy`, while its Rust library
> target is named `cypher` (`use cypher::*;`).


## Overview

`cyphergraphy` decouples higher-level network protocols from specific
cryptographic backend crates through a small set of core traits:

- **Elliptic-curve primitives**
  - `EcPk` and `EcSk`: public and secret keys with compressed byte conversions
    and keypair generation.
  - `Ecdh`: elliptic-curve Diffie-Hellman shared secret derivation.
  - `EcSig` and `EcSign`: cryptographic signature representation, signing, and
    verification.
  - `Cert` and `CertFormat`: self-signed public key certificates binding a
    public key to a signature over its compressed bytes.
- **Curve implementations**
  - `cypher::x25519`: ECDH key agreement over Curve25519 (`PublicKey`,
    `PrivateKey`, `SharedSecret`).
  - `cypher::ed25519`: EdDSA signatures over Edwards25519 (`PublicKey`,
    `PrivateKey`, `Signature`), including DID `did:key` Multibase/Multicodec
    human-readable encoding and optional PEM/DER support.
- **Cryptographic digests**
  - `Digest`, `Digest20`, `Digest32`, `Digest64`, `KeyedDigest`, and `HmacDigest` traits.
  - Generic RFC 2104 `Hmac<D>` construction over any `Digest` engine with constant-time tag verification and redacted debug formatting.
  - `Sha256`, `Ripemd160`, `HmacSha256`, and `HmacRipemd160` backed by `cypherhash` (behind the `sha2` and `ripemd` features).
- **Parameterized formatting**
  - `display::Encoding` and `display::MultiDisplay` for rendering keys,
    signatures, and certificates in Base16 (hex), Base32, Base58, Base64, or
    Multibase.


## Feature flags

None of the cryptographic backends are enabled by default in order to keep the
dependency footprint minimal.

| Feature | Description |
| --- | --- |
| `x25519` | Enables `cypher::x25519` Curve25519 keys and X25519 ECDH |
| `ed25519` | Enables `cypher::ed25519` Edwards25519 keys, Ed25519 signatures, and key generation |
| `keygen_25519` | Enables random key generation on Curve25519 / Edwards25519 |
| `ec25519` | Enables base `ec25519` error conversions |
| `secp256k1` | Pulls in `secp256k1` support |
| `keygen_secp256k1` | Enables random key generation with `secp256k1` |
| `bip340` | Enables `secp256k1` BIP340 Schnorr feature gate |
| `cypherhash` | Enables the pure-Rust `cypherhash` digest backend |
| `sha2` | Enables `Sha256` and `HmacSha256` implementations via `cypherhash` |
| `ripemd` | Enables `Ripemd160` and `HmacRipemd160` implementations via `cypherhash` |
| `multibase` | Enables Base32, Base58, Base64, Multibase, and `did:key`-style `Display`/`FromStr` on Ed25519 types |
| `pem` | Enables PEM and DER encoding/decoding on `ed25519::{PublicKey, PrivateKey}` |
| `serde` | Enables `serde` `Serialize`/`Deserialize` implementations |


## Usage

Add `cyphergraphy` to `Cargo.toml` with the algorithms you need:

```toml
[dependencies]
cyphergraphy = { version = "0.3", features = ["x25519", "ed25519", "sha2"] }
```

```rust
use cypher::{ed25519, x25519, Digest, EcSign, EcSk, Ecdh, Sha256};

// X25519 Diffie-Hellman key exchange
let (alice_sk, alice_pk) = x25519::PrivateKey::generate_keypair();
let (bob_sk, bob_pk) = x25519::PrivateKey::generate_keypair();
assert_eq!(alice_sk.ecdh(&bob_pk).unwrap(), bob_sk.ecdh(&alice_pk).unwrap());

// Ed25519 self-signed certificate creation and verification
let (sk, _pk) = ed25519::PrivateKey::generate_keypair();
let cert = sk.cert().unwrap();
cert.verify().unwrap();

// Unified digest calculation
let hash = Sha256::digest(b"cyphernet");
assert_eq!(hash.len(), 32);
```


## Manifest

```yaml
Name: cyphergraphy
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
<https://docs.rs/cyphergraphy/>.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](../LICENSE) file for the license details.
