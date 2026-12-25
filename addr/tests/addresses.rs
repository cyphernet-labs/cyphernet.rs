//! Address parsing, conversion and routing through the public API.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};

use cypheraddr::{
    Addr, AddrParseError, Host, HostName, Localhost, NetAddr, PartialAddr, ProxiedAddr,
    ProxiedHost, ToSocketAddr,
};
#[cfg(feature = "dns")]
use cypheraddr::{DnsName, InetHost, InvalidDnsName};

fn check_socket(addr: impl Addr + ToSocketAddr, expected: SocketAddr) {
    assert!(!addr.requires_proxy());
    assert_eq!(addr.port(), expected.port());
    assert_eq!(addr.to_socket_addr(), expected);
}

#[test]
fn localhost_uses_the_requested_address_family() {
    assert_eq!(Ipv4Addr::localhost(), Ipv4Addr::LOCALHOST);
    assert_eq!(Ipv6Addr::localhost(), Ipv6Addr::LOCALHOST);
    assert_eq!(IpAddr::localhost(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(HostName::localhost(), HostName::Ip(IpAddr::localhost()));
    assert!(!Ipv4Addr::localhost().requires_proxy());
    assert!(!Ipv6Addr::localhost().requires_proxy());
    assert!(!IpAddr::localhost().requires_proxy());
    assert_eq!(NetAddr::<HostName>::localhost(9050).to_string(), "127.0.0.1:9050");
}

#[test]
fn socket_conversions_preserve_ip_and_port() {
    let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 17), 0);
    let v6 = SocketAddrV6::new("2001:db8::1".parse().unwrap(), u16::MAX, 0, 0);
    check_socket(v4, v4.into());
    check_socket(v6, v6.into());
    check_socket(NetAddr::<Ipv4Addr>::from(v4), v4.into());
    check_socket(NetAddr::<Ipv6Addr>::from(v6), v6.into());

    for socket in [SocketAddr::V4(v4), SocketAddr::V6(v6)] {
        check_socket(socket, socket);
        let addr = NetAddr::<IpAddr>::from(socket);
        assert_eq!(addr.to_socket_addrs().unwrap().collect::<Vec<_>>(), [socket]);
        assert_eq!(addr.to_string().parse::<NetAddr<IpAddr>>().unwrap(), addr);
        let host = socket.ip().to_string().parse::<HostName>().unwrap();
        assert_eq!(host, HostName::Ip(socket.ip()));
        assert_eq!(NetAddr::<HostName>::from(socket), NetAddr::new(host, socket.port()));
        check_socket(addr, socket);
    }
}

#[test]
fn rfc5952_ipv6_host_text() {
    // Sections 4 and 5 cover leading zeros, run selection, case and IPv4-mapped hosts.
    for (input, canonical) in [
        ("2001:0DB8::0001", "2001:db8::1"),
        ("2001:db8:0:0:0:0:2:1", "2001:db8::2:1"),
        ("2001:db8::1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
        ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        ("0:0:0:0:0:ffff:192.0.2.1", "::ffff:192.0.2.1"),
    ] {
        let host = input.parse::<HostName>().unwrap();
        assert_eq!(host, HostName::Ip(canonical.parse().unwrap()));
        assert_eq!(host.to_string(), canonical);
    }
}

#[test]
fn optional_port_preserves_whether_a_port_was_written() {
    type Partial = PartialAddr<IpAddr, 9735>;
    assert_eq!(<Partial as Localhost>::localhost(), Partial::localhost(None));
    for (input, explicit, effective) in [
        ("127.0.0.1", None, 9735),
        ("127.0.0.1:9735", Some(9735), 9735),
        ("127.0.0.1:0", Some(0), 0),
        ("127.0.0.1:65535", Some(65535), 65535),
    ] {
        let addr = input.parse::<Partial>().unwrap();
        assert_eq!(addr, Partial::localhost(explicit));
        assert!(!addr.requires_proxy());
        assert_eq!(addr.port(), effective);
        assert_eq!(addr.to_string(), input);
        assert_eq!(NetAddr::from(addr), NetAddr::localhost(effective));
    }
}

#[test]
fn required_and_optional_addresses_distinguish_host_and_port_errors() {
    type Full = NetAddr<IpAddr>;
    type Partial = PartialAddr<IpAddr, 80>;
    assert!(matches!("127.0.0.1".parse::<Full>(), Err(AddrParseError::PortAbsent)));
    for input in ["127.0.0.1:", "127.0.0.1:-1", "127.0.0.1:http", "127.0.0.1:65536"] {
        assert!(matches!(input.parse::<Full>(), Err(AddrParseError::InvalidPort)));
        assert!(matches!(input.parse::<Partial>(), Err(AddrParseError::InvalidPort)));
    }
    for input in [":80", "256.0.0.1:80"] {
        assert!(matches!(input.parse::<Full>(), Err(AddrParseError::InvalidSocketAddr(_))));
        assert!(matches!(input.parse::<Partial>(), Err(AddrParseError::InvalidSocketAddr(_))));
    }
    assert!(matches!("bad".parse::<Partial>(), Err(AddrParseError::InvalidSocketAddr(_))));
}

#[test]
fn explicit_proxy_keeps_the_destination_port() {
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let native = ProxiedHost::<SocketAddr>::from(ip);
    assert!(!native.requires_proxy());
    assert_eq!(native.proxy(), None);

    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 9050));
    let proxied = ProxiedHost::with_proxy(ip.into(), proxy);
    assert_eq!(proxied, ProxiedHost::Ip(ip.into(), proxy));
    assert!(proxied.requires_proxy());
    assert_eq!(proxied.proxy(), Some(&proxy));
    let addr = ProxiedAddr {
        proxy_addr: "127.0.0.1:9050".parse().unwrap(),
        remote_addr: NetAddr::new(proxied, 443),
    };
    assert!(addr.requires_proxy());
    assert_eq!(addr.port(), 443);
    assert_eq!(addr.proxy_addr.port(), 9050);
}

#[cfg(not(feature = "dns"))]
#[test]
fn ordinary_domain_names_are_rejected_without_dns() {
    assert!(matches!(
        "example.org:443".parse::<NetAddr<HostName>>(),
        Err(AddrParseError::UnknownAddressFormat)
    ));
}

#[cfg(feature = "dns")]
#[test]
fn internet_hosts_connect_directly_unless_explicitly_proxied() {
    let proxy = NetAddr::<InetHost>::localhost(9050);
    for input in ["127.0.0.1:443", "example.org:443"] {
        let inet = input.parse::<NetAddr<InetHost>>().unwrap();
        let addr = input.parse::<NetAddr<HostName>>().unwrap();
        assert_eq!(addr, NetAddr::from(inet.clone()));
        assert!(!inet.requires_proxy());
        assert!(!addr.requires_proxy());
        assert_eq!(addr.connection_addr(proxy.clone()), inet);
        assert_eq!(addr.to_string(), input);
    }

    let dns_name = "example.org".parse::<DnsName>().unwrap();
    assert_eq!(dns_name, "example.org");
    assert_eq!(dns_name.len_u8(), 11);
    let dns = "example.org".parse::<InetHost>().unwrap();
    assert_eq!(dns, InetHost::Dns(dns_name.clone()));
    let native = ProxiedHost::<NetAddr<InetHost>>::from(dns.clone());
    assert_eq!(native.proxy(), None);
    let proxied = ProxiedHost::with_proxy(dns.into(), proxy.clone());
    assert_eq!(proxied.proxy(), Some(&proxy));
    assert_eq!(proxied, ProxiedHost::Dns(dns_name, proxy));
}

#[cfg(feature = "dns")]
#[test]
fn dns_names_enforce_rfc1123_charset_labels_and_255_octet_confinement() {
    let max_ok = "a".repeat(255).parse::<DnsName>().unwrap();
    assert_eq!(max_ok.len_u8(), 255);
    assert!(!max_ok.requires_proxy());

    assert_eq!("".parse::<DnsName>(), Err(InvalidDnsName::Empty));
    assert_eq!("a".repeat(256).parse::<DnsName>(), Err(InvalidDnsName::TooLong(256)));
    for malformed in [
        ".example.org",
        "example.org.",
        "a..b",
        "-leading.example.org",
        "trailing-.example.org",
        "user@example.org",
        "example.org/path",
        "example.org:80",
    ] {
        assert_eq!(malformed.parse::<DnsName>(), Err(InvalidDnsName::Malformed(malformed.into())));
    }
    for non_graphic in ["bad host.org", "evil\r\nHost:x", "ünicode.org"] {
        assert!(matches!(non_graphic.parse::<DnsName>(), Err(InvalidDnsName::Ascii(_))));
    }
    assert_eq!(":80".parse::<NetAddr<HostName>>(), Err(AddrParseError::Dns(InvalidDnsName::Empty)));
}

#[cfg(feature = "dns")]
#[test]
fn inet_socket_resolution_preserves_the_port() {
    // Use a numeric string to exercise the string resolver without an external DNS lookup.
    let expected = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    for host in [InetHost::localhost(), InetHost::Dns("127.0.0.1".parse().unwrap())] {
        let addr = NetAddr::new(host, 8080);
        assert_eq!(addr.to_socket_addrs().unwrap().collect::<Vec<_>>(), [expected]);
    }
}

#[cfg(any(feature = "tor", feature = "i2p"))]
fn check_overlay(name: &str, expected: HostName) -> ProxiedHost<SocketAddr> {
    let partial = name.parse::<PartialAddr<HostName, 9735>>().unwrap();
    assert_eq!(partial.host, expected);
    assert!(partial.requires_proxy());
    let full = NetAddr::from(partial);
    assert_eq!(full.to_string(), format!("{name}:9735"));
    assert!(full.requires_proxy());

    #[cfg(feature = "dns")]
    {
        let gateway = NetAddr::<InetHost>::localhost(9050);
        assert_eq!(full.connection_addr(gateway.clone()), gateway);
    }
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, 9050));
    let proxied = ProxiedHost::with_proxy(full.host, proxy);
    assert!(proxied.requires_proxy());
    assert_eq!(proxied.proxy(), Some(&proxy));
    proxied
}

#[cfg(feature = "tor")]
#[test]
fn onion_names_are_routed_or_rejected_as_tor() {
    use cypheraddr::tor::{OnionAddrParseError, OnionAddrV3};

    let name = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";
    let onion = name.parse::<OnionAddrV3>().unwrap();
    let proxied = check_overlay(name, onion.into());
    assert!(matches!(proxied, ProxiedHost::Tor(addr, _) if addr == onion));
    assert!(matches!(
        "abc.onion".parse::<HostName>(),
        Err(AddrParseError::Tor(OnionAddrParseError::InvalidLen(_)))
    ));
}

#[cfg(feature = "i2p")]
#[test]
fn i2p_names_and_alt_suffixes_do_not_fall_back_to_dns() {
    use cypheraddr::i2p::{I2pAddr, I2pAddrParseError};

    for name in ["example.i2p", "example.i2p.alt"] {
        let i2p = name.parse::<I2pAddr>().unwrap();
        let proxied = check_overlay(name, i2p.clone().into());
        assert!(matches!(proxied, ProxiedHost::I2p(addr, _) if addr == i2p));
    }
    for invalid in ["short.b32.i2p", "short.b32.i2p.alt"] {
        assert!(matches!(
            invalid.parse::<HostName>(),
            Err(AddrParseError::I2p(I2pAddrParseError::InvalidLen(_)))
        ));
    }
}

#[cfg(feature = "p2p-ed25519")]
#[test]
fn peer_conversions_preserve_identity_and_delegate_socket_operations() {
    use std::borrow::Borrow;

    use cypher::ed25519::PublicKey;
    use cypher::EcPk;
    use cypheraddr::PeerAddr;

    let id = PublicKey::base_point();
    let v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9735);
    let socket = SocketAddr::V4(v4);
    let peer = PeerAddr::<PublicKey, SocketAddr>::with(id, v4);
    assert_eq!(Borrow::<PublicKey>::borrow(&peer), &id);
    check_socket(peer, socket);
    assert_eq!(SocketAddr::from(peer), socket);
    assert_eq!(NetAddr::<IpAddr>::from(peer), NetAddr::localhost(9735));

    let partial = PeerAddr::new(id, PartialAddr::<IpAddr, 9735>::localhost(None));
    let full: PeerAddr<_, NetAddr<IpAddr>> = partial.into();
    assert_eq!(full, PeerAddr::new(id, NetAddr::localhost(9735)));
    assert_eq!(full.to_socket_addrs().unwrap().collect::<Vec<_>>(), [socket]);
}
