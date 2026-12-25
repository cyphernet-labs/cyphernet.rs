# Minimalistic Rust SOCKS5 client library

![Build](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Build/badge.svg)
![Tests](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Tests/badge.svg)
![Lints](https://github.com/Cyphernet-DAO/rust-cyphernet/workflows/Lints/badge.svg)
[![codecov](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet/branch/master/graph/badge.svg)](https://codecov.io/gh/Cyphernet-DAO/rust-cyphernet)

[![crates.io](https://img.shields.io/crates/v/socks5-client)](https://crates.io/crates/socks5-client)
[![Docs](https://docs.rs/socks5-client/badge.svg)](https://docs.rs/socks5-client)
[![Apache-2 licensed](https://img.shields.io/crates/l/socks5-client)](../LICENSE)

Minimalistic pure-Rust SANS-IO SOCKS5 client protocol implementation.

The library is part of the [Rust Cyphernet suite](https://github.com/Cyphernet-DAO/rust-cyphernet).


## Overview

`socks5-client` implements the client side of the SOCKS5 `CONNECT` handshake
(RFC 1928) as a transport-agnostic state machine (`Socks5`) built on top of
`cypheraddr`:

- **SANS-IO state machine**: `Socks5::with`, `Socks5::next_read_len`, and
  `Socks5::advance` let callers integrate SOCKS5 handshakes into blocking
  sockets, non-blocking event loops (`mio`, `popol`), or async runtimes without
  pulling in any I/O runtime dependency.
- **Mixnet & overlay awareness**: automatically bypasses the proxy when
  `force_proxy` is `false` and the destination `HostName` does not require
  proxying, while seamlessly tunneling Tor (`.onion`), I2P (`.i2p`), Nym, and
  proxied IP/DNS addresses.
- **Tor extended error codes**: `ServerError` decodes both standard RFC 1928
  reply codes (`0x01..=0x08`) and Tor hidden-service SOCKS5 error codes
  (`0xF0..=0xF7`, such as `HsDescNotFound` and `HsIntroTimeout`).


## Feature flags

| Feature | Description |
| --- | --- |
| `dns` | Enables encoding/decoding of DNS domain names (`cypheraddr/dns`) |
| `tor` | Enables encoding/decoding of Tor v3 `.onion` addresses (`cypheraddr/tor`) |
| `i2p` | Enables encoding/decoding of I2P addresses (`cypheraddr/i2p`) |
| `nym` | Enables encoding/decoding of Nym mixnet addresses (`cypheraddr/nym`) |


## Usage

```toml
[dependencies]
socks5-client = { version = "0.4", features = ["tor", "dns"] }
cypheraddr = { version = "0.4", features = ["tor", "dns"] }
```

```rust,no_run
use std::io::{Read, Write};
use std::net::TcpStream;
use cypheraddr::{HostName, NetAddr};
use socks5_client::Socks5;

let target: NetAddr<HostName> =
    "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:80"
        .parse()
        .unwrap();

let mut stream = TcpStream::connect("127.0.0.1:9050").unwrap();
let mut state = Socks5::with(target, true);

while !matches!(state, Socks5::Active(_)) {
    let mut buf = vec![0u8; state.next_read_len()];
    if !buf.is_empty() {
        stream.read_exact(&mut buf).unwrap();
    }
    let out = state.advance(&buf).unwrap();
    if !out.is_empty() {
        stream.write_all(&out).unwrap();
    }
}
```


## Manifest

```yaml
Name: socks5-client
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
<https://docs.rs/socks5-client/>.


## Licensing

The libraries are distributed on the terms of the Apache 2.0 open source
license. See [LICENSE](../LICENSE) file for the license details.
