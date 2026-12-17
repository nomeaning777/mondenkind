//! Address classification shared by the network components.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `address` is routable on the public internet.
///
/// Addresses of private networks, the local host, link-local ranges, carrier-grade NAT,
/// multicast and other special-purpose ranges are not public. Isolated environments must never
/// learn or reach such addresses through mondenkind.
pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

/// A `tcp` access that names an address which is not public, and so is not reached: to be
/// refused where it is written, in definitions and in requests, rather than do nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0} is not a public address, and only those are reached")]
pub struct NotPublic(pub Ipv4Addr);

/// Checks that the address `access` names, if it names one, is public.
pub fn check_tcp_address(access: &mondenkind_core::TcpAccess) -> Result<(), NotPublic> {
    match access.address() {
        Some(address) if !is_public_v4(address) => Err(NotPublic(address)),
        _ => Ok(()),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, _, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_documentation()
        // "This network" (RFC 791).
        || a == 0
        // Shared address space for carrier-grade NAT (RFC 6598).
        || (a == 100 && (64..=127).contains(&b))
        // Benchmarking (RFC 2544).
        || (a == 198 && (b == 18 || b == 19))
        // Reserved for future use (RFC 1112).
        || a >= 240)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        // Unique local addresses (RFC 4193).
        || (segments[0] & 0xfe00) == 0xfc00
        // Link-local unicast (RFC 4291).
        || (segments[0] & 0xffc0) == 0xfe80
        // Documentation (RFC 3849).
        || (segments[0] == 0x2001 && segments[1] == 0x0db8))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn public_addresses() {
        for value in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.128.0.1",
            "2606:4700::1111",
        ] {
            assert!(is_public_address(ip(value)), "{value}");
        }
    }

    #[test]
    fn private_and_special_v4_addresses() {
        for value in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
        ] {
            assert!(!is_public_address(ip(value)), "{value}");
        }
    }

    #[test]
    fn private_and_special_v6_addresses() {
        for value in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public_address(ip(value)), "{value}");
        }
        assert!(is_public_address(ip("::ffff:1.1.1.1")));
    }
    #[test]
    fn a_tcp_access_names_no_private_address() {
        let check = |host: &str| {
            check_tcp_address(
                &mondenkind_core::TcpAccess::from_parts(host, &["1337".to_owned()]).unwrap(),
            )
        };
        assert_eq!(check("93.184.216.34"), Ok(()));
        // What a name resolves to is looked at when it is.
        assert_eq!(check("db.example.net"), Ok(()));
        for address in ["10.0.0.5", "127.0.0.1", "169.254.169.254", "198.18.0.1"] {
            assert_eq!(
                check(address),
                Err(NotPublic(address.parse().unwrap())),
                "{address}"
            );
        }
    }
}
