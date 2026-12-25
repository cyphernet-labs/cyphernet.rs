# Cypheraddr: network addresses supporting SOCKS5, Tor, I2P, Nym and P2P pubkeys

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/cypheraddr)](https://crates.io/crates/cypheraddr)
[![Docs](https://docs.rs/cypheraddr/badge.svg)](https://docs.rs/cypheraddr)
[![Apache-2 licensed](https://img.shields.io/crates/l/cypheraddr)](../LICENSE)

Rust library providing strongly typed network address representations with
minimal dependencies for:
- Tor, I2P, Nym, and other mix networks and SOCKS proxies;
- peer-to-peer endpoints authenticated with cryptographic node public keys.

Because DNS support is gated behind an explicit `dns` feature flag, applications
can statically guarantee that clearnet DNS names are never resolved outside a
mixnet or proxy context.

The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet).


## Manifest

```yaml
Name: cypheraddr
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


## Overview

### Address types

- `DnsName` *(feature `dns`)* — validated RFC 1123 graphic ASCII DNS name
  confined to `1..=255` octets.
- `InetHost` *(feature `dns`)* — IPv4/IPv6 address or `DnsName` resolvable
  by the operating system.
- `HostName` — IP, DNS, Tor (`.onion`), I2P (`.i2p` / `.b32.i2p` / `.i2p.alt`),
  or Nym host name (without port or proxy information).
- `NetAddr<H>` — any `Host` combined with a mandatory `u16` port.
- `PartialAddr<H, DEFAULT_PORT>` — any `Host` combined with an optional port
  that defaults to the const generic `DEFAULT_PORT`.
- `PeerAddr<Id, A>` *(feature `p2p-ed25519` or `p2p-secp256k1`)* — any `Addr`
  combined with a peer's cryptographic public key (`<id>@<addr>`).
- `ProxiedHost<P>` — a host accessed either natively or through a proxy `P`.
- `ProxiedAddr<A>` — a destination address `A` paired with an explicit proxy
  address.

### Core traits

- `Host` — implemented for all host and address types; exposes
  `requires_proxy(&self) -> bool`.
- `Localhost` — constructs a localhost representation for a given host/address
  type.
- `Addr` — implemented for types carrying a TCP/UDP service `port(&self) -> u16`.
- `ToSocketAddr` — converts an address reference into a `std::net::SocketAddr`
  without cloning.


## Feature flags

By default `cypheraddr` depends only on `amplify`. Optional overlays, peer keys,
and serialization are enabled via feature flags:

| Feature | Description |
| --- | --- |
| `dns` | Enables `InetHost` and DNS variants in `HostName` and `ProxiedHost` |
| `tor` | Enables Tor v3 `.onion` address parsing and validation (`tor::OnionAddrV3`) |
| `i2p` | Enables I2P `.i2p`, `.b32.i2p`, and `.i2p.alt` addresses (`i2p::I2pAddr`) |
| `nym` | Enables Nym mixnet addresses (`nym::NymAddr`) |
| `p2p-ed25519` | Enables `PeerAddr` with Ed25519 public keys |
| `p2p-secp256k1` | Enables `PeerAddr` with Secp256k1 public keys |
| `serde` | Enables `serde` `Serialize`/`Deserialize` implementations |


## Usage

```toml
[dependencies]
cypheraddr = { version = "0.4", features = ["dns", "tor", "i2p"] }
```

```rust
use std::str::FromStr;
use cypheraddr::{Addr, Host, HostName, NetAddr, PartialAddr};

// Parse a Tor v3 hidden service endpoint with a default port fallback
let onion: PartialAddr<HostName, 9735> =
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion"
        .parse()
        .unwrap();
assert!(onion.requires_proxy());
assert_eq!(onion.port(), 9735);

// Convert into a full NetAddr
let net_addr: NetAddr<HostName> = onion.into();
assert_eq!(net_addr.port, 9735);
```


## Documentation

API reference documentation for the library can be accessed at
<https://docs.rs/cypheraddr/>.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](../LICENSE) file for the license details.
