# Cyphernet: privacy-preserving networking & internet applications

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/cyphernet)](https://crates.io/crates/cyphernet)
[![Docs](https://docs.rs/cyphernet/badge.svg)](https://docs.rs/cyphernet)
[![Apache-2 licensed](https://img.shields.io/crates/l/cyphernet)](./LICENSE)

`rust-cyphernet` is a modular Rust workspace providing libraries for
privacy-preserving networking and internet applications.

The suite supports mix networks (Tor, I2P, Nym), SOCKS5 proxies, end-to-end
encryption without central authorities or PKI (Noise-based protocols such as
the Lightning wire protocol, NTLS, etc.), and transport-independent peer
authentication (Eidolon).


## Workspace crates

All components can be used individually or through the `cyphernet` umbrella
crate, with minimal non-optional dependencies and fast compile times:

| Crate | Path in `cyphernet` | Docs | Description |
| --- | --- | --- | --- |
| [`cyphernet`](https://crates.io/crates/cyphernet) | `cyphernet` | [docs.rs](https://docs.rs/cyphernet) | Umbrella crate re-exporting cryptography, addresses, encryption, authentication, and proxy modules |
| [`cyphergraphy`](./cyphergraphy) | `cyphernet::*` (`cypher`) | [docs.rs](https://docs.rs/cyphergraphy) | Implementation-independent traits and wrappers for ECDH (`X25519`), signatures (`Ed25519`), certificates, and `cypherhash` digests (`SHA256`, `RIPEMD160`, `HMAC`) |
| [`cypheraddr`](./addr) | `cyphernet::addr` | [docs.rs](https://docs.rs/cypheraddr) | Strongly typed network addresses for IP, optional DNS, Tor, I2P, Nym, proxies, and P2P public keys |
| [`noise-framework`](./noise) | `cyphernet::encrypt::noise` | [docs.rs](https://docs.rs/noise-framework) | Pure-Rust SANS-IO Noise Protocol Framework state machine supporting all 12 interactive fundamental handshake patterns |
| [`eidolon-auth`](./eidolon) | `cyphernet::auth::eidolon` | [docs.rs](https://docs.rs/eidolon-auth) | Binary peer authentication protocol decoupled from the underlying encryption layer |
| [`socks5-client`](./socks5-client) | `cyphernet::proxy::socks5` | [docs.rs](https://docs.rs/socks5-client) | Minimalistic SANS-IO SOCKS5 client state machine with Tor extended error code support |


## Overview

### Network addresses (`cyphernet::addr`)

Network addresses provided by `cypheraddr` let applications handle overlay
networks and peer identities uniformly while optionally forbidding clearnet DNS
at compile time (by omitting the `dns` feature):

- `DnsName` *(feature `dns`)* — RFC 1123 graphic ASCII DNS name confined to `1..=255` octets.
- `InetHost` *(feature `dns`)* — IP address or OS-resolved `DnsName`.
- `HostName` — IP, DNS, Tor (`.onion`), I2P (`.i2p` / `.b32.i2p` / `.i2p.alt`),
  or Nym host name without port or proxy metadata.
- `NetAddr<H>` — any `Host` paired with a mandatory `u16` port.
- `PartialAddr<H, DEFAULT_PORT>` — any `Host` paired with an optional port
  defaulting to `DEFAULT_PORT`.
- `PeerAddr<Id, A>` *(feature `p2p-ed25519` or `p2p-secp256k1`)* — any `Addr`
  paired with a peer's cryptographic public key (`<id>@<addr>`).
- `ProxiedHost<P>` — host accessed either directly or via a proxy `P`.
- `ProxiedAddr<A>` — destination address `A` paired with a mandatory proxy
  endpoint.

### SANS-IO protocol state machines

`noise-framework`, `eidolon-auth`, and `socks5-client` are all implemented as
transport-agnostic SANS-IO state machines (`next_read_len()` + `advance(...)`),
making them usable with standard blocking sockets (`std::net::TcpStream`),
non-blocking reactor loops (`mio`, `popol`), or async runtimes without tying the
crate graph to any specific I/O runtime.


## Feature flags

`cyphernet` enables no optional features by default. Enable only what your
application requires:

| Category | Features | Description |
| --- | --- | --- |
| Everything | `all` | Enables all features across all sub-crates |
| Authentication | `eidolon` | Enables `cyphernet::auth::eidolon` |
| Mixnets & DNS | `tor`, `i2p`, `nym`, `mixnets`, `dns` | Enables Tor, I2P, Nym (`mixnets` enables all three), and DNS address/SOCKS5 support |
| P2P addresses | `p2p-ed25519`, `p2p-secp256k1` | Enables `addr::PeerAddr` with Ed25519 or Secp256k1 node keys |
| Elliptic curves | `x25519`, `ed25519`, `secp256k1`, `bip340` | Enables elliptic-curve primitives in `cyphergraphy` |
| Digests | `sha2`, `ripemd` | Enables `cypherhash`-backed `Sha256`, `Ripemd160`, and `Hmac` backends in `cyphergraphy` |
| Noise protocol | `noise-framework`, `noise_all`, `noise_x25519`, `noise_secp256k1`, `noise_sha2` | Enables `cyphernet::encrypt::noise` with the chosen curves and digests |
| Encodings | `pem`, `multibase`, `serde` | Enables PEM/DER keys, Multibase formatting, and `serde` support |


## Usage

```toml
[dependencies]
cyphernet = { version = "0.5", features = ["tor", "eidolon", "ed25519", "noise_x25519", "noise_sha2"] }
```

```rust
use cyphernet::addr::{Addr, Host, HostName, NetAddr};
use cyphernet::encrypt::noise::{HandshakePattern, Keyset, NoiseState};
use cyphernet::{ed25519, x25519, EcSign, EcSk, Sha256};

// 1. Parse a Tor v3 hidden service address
let endpoint: NetAddr<HostName> =
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:9735"
        .parse()
        .unwrap();
assert!(endpoint.requires_proxy());
assert_eq!(endpoint.port(), 9735);

// 2. Establish an ephemeral Noise_NN encrypted session
let mut alice = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    HandshakePattern::nn(),
    true,
    b"",
    Keyset::noise_nn(),
);
let mut bob = NoiseState::<x25519::PrivateKey, Sha256>::initialize::<32>(
    HandshakePattern::nn(),
    false,
    b"",
    Keyset::noise_nn(),
);
let msg1 = alice.advance(&[]).unwrap();
let msg2 = bob.advance(&msg1).unwrap();
alice.advance(&msg2).unwrap();
let session_hash = alice.get_handshake_hash().unwrap();

// 3. Authenticate peers over the session hash using Eidolon
let (sk, _) = ed25519::PrivateKey::generate_keypair();
let cert = sk.cert().unwrap();
let mut auth = cyphernet::auth::eidolon::EidolonState::initiator(cert, vec![]);
auth.init(session_hash);
```

Minimum Supported Rust Version (MSRV): **1.100.0**.


## Documentation

API reference documentation for the umbrella crate and sub-crates can be
accessed on docs.rs:
- <https://docs.rs/cyphernet/>
- <https://docs.rs/cyphergraphy/>
- <https://docs.rs/cypheraddr/>
- <https://docs.rs/noise-framework/>
- <https://docs.rs/eidolon-auth/>
- <https://docs.rs/socks5-client/>


## About Cyphernet

Cyphernet is a conceptual approach for privacy-preserving networking based on
the following stack of layers:

![Cyphernet stack](https://raw.githubusercontent.com/Cyphernet-DAO/rust-cyphernet/master/assets/cyphernet-stack.svg)


## Contributing & Security

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and
coding conventions, and [SECURITY.md](SECURITY.md) for responsible
vulnerability disclosure.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](LICENSE) file for the license details.
