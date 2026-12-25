// Set of libraries for privacy-preserving networking apps
//
// SPDX-License-Identifier: Apache-2.0
//
// Designed and written in 2019-2026 by Dr. Maxim Orlovsky <orlovsky@cyphernet.io>
//
// Copyright 2022-2026 Cyphernet Labs, Institute for Distributed and Cognitive Computing.
// All rights reserved.
//
// Copyright (C) 2021-2025 Dr Maxim Orlovsky.
// All rights under the above copyrights are reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
//        http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::str::FromStr;

use amplify::ascii::{AsciiError, AsciiGraphic, AsciiStr};
use amplify::io::traits::{Read, Write};
use amplify::io::IoError;
use cypheraddr::{AddrParseError, HostName};

use super::*;

/// Errors occurring during binary SOCKS5 wire encoding or decoding.
#[derive(Clone, Eq, PartialEq, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum EncodingError {
    /// I/O error while reading or writing SOCKS5 frame
    #[from]
    #[from(std::io::Error)]
    #[display(inner)]
    Io(IoError),

    /// not supported version of host information ({0:#04x})
    UnknownHostCode(u8),

    /// used address type is not supported
    AddrNotSupported,

    /// the provided domain name has length {0} exceeding max length of 255 bytes
    DomainNameTooLong(usize),

    /// invalid graphic ASCII domain name in SOCKS5 frame
    #[from]
    #[display(inner)]
    InvalidDomainName(AsciiError),

    /// invalid server response version {0}
    InvalidVersion(u8),

    /// invalid reserve byte value in server response
    InvalidReserveByte,

    /// invalid network address in SOCKS5 frame
    #[from]
    #[display(inner)]
    InvalidAddress(AddrParseError),
}

/// Binary wire encoding and decoding over [`amplify::io::traits::Read`] and [`Write`] streams.
pub trait Encoding: Sized {
    /// Decodes a value from `reader`.
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError>;
    /// Encodes `self` into `writer`.
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError>;
}

impl Encoding for u8 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let mut buf = [0; 1];
        reader.read_exact(&mut buf)?;
        Ok(buf[0])
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        writer.write_all(&[*self][..])?;
        Ok(())
    }
}

impl Encoding for u16 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let mut buf = [0; 2];
        reader.read_exact(&mut buf)?;
        Ok(u16::from_be_bytes(buf))
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        writer.write_all(&self.to_be_bytes())?;
        Ok(())
    }
}

impl Encoding for u32 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let mut buf = [0; 4];
        reader.read_exact(&mut buf)?;
        Ok(u32::from_be_bytes(buf))
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        writer.write_all(&self.to_be_bytes())?;
        Ok(())
    }
}

impl Encoding for u128 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let mut buf = [0; 16];
        reader.read_exact(&mut buf)?;
        Ok(u128::from_be_bytes(buf))
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        writer.write_all(&self.to_be_bytes())?;
        Ok(())
    }
}

impl Encoding for Ipv4Addr {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        u32::decode(reader).map(Ipv4Addr::from)
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        u32::from(*self).encode(writer)
    }
}

impl Encoding for Ipv6Addr {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        u128::decode(reader).map(Ipv6Addr::from)
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        u128::from(*self).encode(writer)
    }
}

impl Encoding for SocketAddrV4 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let ip = Ipv4Addr::decode(reader)?;
        let port = u16::decode(reader)?;
        Ok(SocketAddrV4::new(ip, port))
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        self.ip().encode(writer)?;
        self.port().encode(writer)
    }
}

impl Encoding for SocketAddrV6 {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let ip = Ipv6Addr::decode(reader)?;
        let port = u16::decode(reader)?;
        Ok(SocketAddrV6::new(ip, port, 0, 0))
    }
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        self.ip().encode(writer)?;
        self.port().encode(writer)
    }
}

pub(crate) const IPV4: u8 = 1;
pub(crate) const IPV6: u8 = 4;
pub(crate) const DOMAIN: u8 = 3;

impl Encoding for HostName {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        match u8::decode(reader)? {
            IPV4 => Ok(HostName::Ip(Ipv4Addr::decode(reader)?.into())),
            IPV6 => Ok(HostName::Ip(Ipv6Addr::decode(reader)?.into())),
            DOMAIN => {
                let len = u8::decode(reader)?;
                let mut domain = vec![0; len as usize];
                reader.read_exact(&mut domain)?;
                let domain = AsciiStr::<AsciiGraphic>::try_from_bytes(&domain)?;
                HostName::from_str(domain.as_str()).map_err(EncodingError::from)
            }
            unknown => Err(EncodingError::UnknownHostCode(unknown)),
        }
    }

    #[allow(unreachable_code, unused_variables)] // Due to feature gates
    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        let name: String = match self {
            HostName::Ip(IpAddr::V4(ip)) => {
                IPV4.encode(writer)?;
                return ip.encode(writer);
            }
            HostName::Ip(IpAddr::V6(ip)) => {
                IPV6.encode(writer)?;
                return ip.encode(writer);
            }
            #[cfg(feature = "dns")]
            HostName::Dns(name) => {
                DOMAIN.encode(writer)?;
                name.len_u8().encode(writer)?;
                return writer.write_all(name.as_bytes()).map_err(EncodingError::from);
            }
            #[cfg(feature = "tor")]
            HostName::Tor(addr) => addr.to_string(),
            #[cfg(feature = "i2p")]
            HostName::I2p(addr) => addr.to_string(),
            #[cfg(feature = "nym")]
            HostName::Nym(addr) => addr.to_string(),
            _ => return Err(EncodingError::AddrNotSupported),
        };
        let len =
            u8::try_from(name.len()).map_err(|_| EncodingError::DomainNameTooLong(name.len()))?;
        DOMAIN.encode(writer)?;
        len.encode(writer)?;
        writer.write_all(name.as_bytes()).map_err(EncodingError::from)
    }
}

impl Encoding for NetAddr<HostName> {
    fn decode(reader: &mut impl Read) -> Result<Self, EncodingError> {
        let host = HostName::decode(reader)?;
        let port = u16::decode(reader)?;
        Ok(NetAddr::new(host, port))
    }

    fn encode(&self, writer: &mut impl Write) -> Result<(), EncodingError> {
        self.host.encode(writer)?;
        self.port.encode(writer)
    }
}

#[cfg(test)]
mod test {
    use amplify::io::Cursor;

    use super::*;

    fn roundtrip<T: Encoding + PartialEq + std::fmt::Debug>(val: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        val.encode(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = T::decode(&mut cursor).unwrap();
        assert_eq!(&decoded, val);
        assert!(cursor.is_eof());
        buf
    }

    #[test]
    fn primitive_and_socket_addr_encoding_roundtrips() {
        assert_eq!(roundtrip(&0xABu8), vec![0xAB]);
        assert_eq!(roundtrip(&0x1234u16), vec![0x12, 0x34]);
        assert_eq!(roundtrip(&0x0102_0304u32), vec![0x01, 0x02, 0x03, 0x04]);
        assert_eq!(roundtrip(&0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128), vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10
        ]);

        let v4 = Ipv4Addr::new(192, 168, 1, 42);
        assert_eq!(roundtrip(&v4), vec![192, 168, 1, 42]);

        let v6 = Ipv6Addr::LOCALHOST;
        let mut expected_v6 = vec![0u8; 15];
        expected_v6.push(1);
        assert_eq!(roundtrip(&v6), expected_v6);

        let sock4 = SocketAddrV4::new(v4, 9050);
        assert_eq!(roundtrip(&sock4), vec![192, 168, 1, 42, 0x23, 0x5A]);

        let sock6 = SocketAddrV6::new(v6, 8080, 0, 0);
        let mut expected_sock6 = expected_v6.clone();
        expected_sock6.extend_from_slice(&[0x1F, 0x90]);
        assert_eq!(roundtrip(&sock6), expected_sock6);

        // HostName and NetAddr<HostName> for IPv4 and IPv6.
        let net4 = NetAddr::new(HostName::Ip(IpAddr::V4(v4)), 443);
        assert_eq!(roundtrip(&net4), vec![IPV4, 192, 168, 1, 42, 0x01, 0xBB]);

        let net6 = NetAddr::new(HostName::Ip(IpAddr::V6(v6)), 80);
        let mut expected_net6 = vec![IPV6];
        expected_net6.extend_from_slice(&expected_v6);
        expected_net6.extend_from_slice(&[0x00, 0x50]);
        assert_eq!(roundtrip(&net6), expected_net6);
    }

    #[test]
    fn encoding_error_cases_and_display() {
        // Truncated reads fail with EncodingError::Io.
        assert!(matches!(u8::decode(&mut Cursor::new(&[])), Err(EncodingError::Io(_))));
        assert!(matches!(u16::decode(&mut Cursor::new(&[1])), Err(EncodingError::Io(_))));
        assert!(matches!(u32::decode(&mut Cursor::new(&[1, 2, 3])), Err(EncodingError::Io(_))));
        assert!(matches!(u128::decode(&mut Cursor::new(&[0u8; 15])), Err(EncodingError::Io(_))));

        // Failing writer propagates EncodingError::Io.
        let mut tiny_buf = [0u8; 1];
        let mut limited = &mut tiny_buf[..];
        assert!(matches!(0x1234u16.encode(&mut limited), Err(EncodingError::Io(_))));

        // Unknown ATYP code.
        let err = HostName::decode(&mut Cursor::new(&[0x99])).unwrap_err();
        assert_eq!(err, EncodingError::UnknownHostCode(0x99));
        assert!(err.to_string().contains("not supported version"));

        // Non-ASCII and ASCII control/whitespace bytes in domain name are rejected.
        for bad_domain in [&[DOMAIN, 2, 0xFF, 0xFE][..], &[DOMAIN, 3, b'a', b' ', b'b'][..]] {
            let err = HostName::decode(&mut Cursor::new(bad_domain)).unwrap_err();
            assert!(matches!(err, EncodingError::InvalidDomainName(_)));
            assert!(!err.to_string().is_empty());
        }

        // Truncated domain payload.
        assert!(matches!(
            HostName::decode(&mut Cursor::new(&[DOMAIN, 5, b'a', b'b'])),
            Err(EncodingError::Io(_))
        ));

        // Exercise remaining EncodingError display variants.
        assert!(!EncodingError::AddrNotSupported.to_string().is_empty());
        assert!(!EncodingError::DomainNameTooLong(300).to_string().is_empty());
        assert!(!EncodingError::InvalidVersion(4).to_string().is_empty());
        assert!(!EncodingError::InvalidReserveByte.to_string().is_empty());
        assert!(!EncodingError::InvalidAddress(AddrParseError::UnknownAddressFormat)
            .to_string()
            .is_empty());
    }

    #[cfg(not(feature = "dns"))]
    #[test]
    fn domain_decode_rejected_when_dns_disabled() {
        let mut wire = vec![DOMAIN, b"example.org".len() as u8];
        wire.extend_from_slice(b"example.org");
        let err = HostName::decode(&mut Cursor::new(&wire)).unwrap_err();
        assert!(matches!(err, EncodingError::InvalidAddress(AddrParseError::UnknownAddressFormat)));
    }

    #[cfg(not(any(feature = "tor", feature = "dns")))]
    #[test]
    fn unsupported_onion_address_writes_no_bytes() {
        // A downstream crate can enable cypheraddr/tor without enabling socks5-client/tor.
        // In that configuration parsing succeeds, but the encoder must reject the address.
        let name = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let mut output = Vec::new();
        let result = HostName::from_str(name)
            .map_err(EncodingError::from)
            .and_then(|host| host.encode(&mut output));
        assert!(matches!(
            result,
            Err(EncodingError::InvalidAddress(AddrParseError::UnknownAddressFormat)
                | EncodingError::AddrNotSupported)
        ));
        assert!(output.is_empty());
    }

    #[cfg(feature = "dns")]
    #[test]
    fn dns_domain_encoding_and_max_length_limit() {
        let addr = NetAddr::new(HostName::Dns("cyphernet.io".parse().unwrap()), 9735);
        let mut expected = vec![DOMAIN, 12];
        expected.extend_from_slice(b"cyphernet.io");
        expected.extend_from_slice(&9735u16.to_be_bytes());
        assert_eq!(roundtrip(&addr), expected);

        // Over-255 DNS names are rejected at the type boundary by `DnsName`.
        assert!("a".repeat(256).parse::<cypheraddr::DnsName>().is_err());
    }

    #[cfg(feature = "i2p")]
    #[test]
    fn i2p_address_encoding_roundtrip_and_oversized_ext_b32() {
        use amplify::confined::ConfinedBlob;
        use amplify::Bytes;
        use cypheraddr::i2p::I2pAddr;

        let addr: NetAddr<HostName> =
            "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p:4444".parse().unwrap();
        let bytes = roundtrip(&addr);
        assert_eq!(bytes[0], DOMAIN);

        // RSA-4096 ExtendedBase32 I2P destination exceeds SOCKS5's 255-byte domain limit without
        // writing partial frame bytes.
        let oversized = HostName::I2p(I2pAddr::ExtendedBase32 {
            checksum: Bytes::from_array([0x00, 0x06, 0x0b]),
            payload: ConfinedBlob::try_from(vec![0x42u8; 512]).unwrap(),
            alt: false,
        });
        let mut out = Vec::new();
        assert_eq!(oversized.encode(&mut out), Err(EncodingError::DomainNameTooLong(832)));
        assert!(out.is_empty());
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tor_onion_encoding_roundtrip_and_invalid_onion_decode() {
        let addr: NetAddr<HostName> =
            "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:9735".parse().unwrap();
        let bytes = roundtrip(&addr);
        assert_eq!(bytes[0], DOMAIN);
        assert_eq!(bytes[1], 62);

        let mut bad = vec![DOMAIN, b"invalid.onion".len() as u8];
        bad.extend_from_slice(b"invalid.onion");
        assert!(matches!(
            HostName::decode(&mut Cursor::new(&bad)),
            Err(EncodingError::InvalidAddress(AddrParseError::Tor(_)))
        ));
    }
}
