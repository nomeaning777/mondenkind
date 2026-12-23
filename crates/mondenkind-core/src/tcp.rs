//! Raw TCP access: which ports of which hosts an environment may connect to, the bytes passed
//! through as they are. Raw TCP carries no name and no request to check, so the port is part
//! of what is granted. HTTP(S) on 80 and 443 keeps its own rules, which take precedence
//! wherever a `domain` or `http` grant covers the host.
//!
//! A host is named, or is an IPv4 address for a server that has no name. The two never stand
//! for one another: a rule for names covers no connection to an address, however wide it is
//! written, and a rule for an address covers that address alone, and no name.
//!
//! An address on a private network ([`on_a_private_network`]) is granted by the definitions
//! alone, which the administrator writes: an environment does not get one by asking for it.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::str::FromStr;

use crate::{DomainMatcher, DomainMatcherError, DomainName};

/// Why written parts do not make a TCP access.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum TcpError {
    #[error("domain: {0}")]
    Domain(#[from] DomainMatcherError),
    #[error("an IPv6 address cannot be granted, only an IPv4 one")]
    Ipv6,
    #[error("port {0:?} is not a port or a range such as \"6000-6010\"")]
    Port(String),
    #[error("port 0 cannot be granted")]
    Zero,
    #[error("no ports")]
    NoPorts,
}

/// Whether `address` is on a private network (RFC 1918: 10.0.0.0/8, 172.16.0.0/12 and
/// 192.168.0.0/16). It is not on the internet, and a server there is reached only where the
/// definitions grant it by its address.
pub fn on_a_private_network(address: Ipv4Addr) -> bool {
    address.is_private()
}

/// The ports granted: ranges, sorted and merged, never empty, never 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ports(Vec<RangeInclusive<u16>>);

impl Ports {
    /// From the parts as written: `"22"`, or `"6000-6010"` for a range.
    pub fn parse(parts: &[String]) -> Result<Self, TcpError> {
        if parts.is_empty() {
            return Err(TcpError::NoPorts);
        }
        let mut ranges = Vec::with_capacity(parts.len());
        for part in parts {
            let text = part.trim();
            let bad = || TcpError::Port(part.clone());
            let (first, last) = match text.split_once('-') {
                Some((first, last)) => (
                    first.trim().parse::<u16>().map_err(|_| bad())?,
                    last.trim().parse::<u16>().map_err(|_| bad())?,
                ),
                None => {
                    let port = text.parse::<u16>().map_err(|_| bad())?;
                    (port, port)
                }
            };
            if first == 0 || last == 0 {
                return Err(TcpError::Zero);
            }
            if last < first {
                return Err(bad());
            }
            ranges.push(first..=last);
        }
        ranges.sort_by_key(|range| (*range.start(), *range.end()));
        let mut merged: Vec<RangeInclusive<u16>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last) if u32::from(*range.start()) <= u32::from(*last.end()) + 1 => {
                    if range.end() > last.end() {
                        *last = *last.start()..=*range.end();
                    }
                }
                _ => merged.push(range),
            }
        }
        Ok(Self(merged))
    }

    pub fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|range| range.contains(&port))
    }

    /// The parts as written back: `"22"`, `"6000-6010"`, one per range.
    pub fn parts(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|range| {
                if range.start() == range.end() {
                    range.start().to_string()
                } else {
                    format!("{}-{}", range.start(), range.end())
                }
            })
            .collect()
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.parts().join(","))
    }
}

/// The hosts a raw TCP access is for.
///
/// Written as a [`DomainMatcher`] is, or as an IPv4 address (`203.0.113.5`), which is always
/// taken for the address and never for a name that looks like one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpHost {
    /// The hosts of these names.
    Domain(DomainMatcher),
    /// The host at this address, connected to by the address.
    Address(Ipv4Addr),
}

impl FromStr for TcpHost {
    type Err = TcpError;

    fn from_str(written: &str) -> Result<Self, TcpError> {
        // A name may end in a dot, and one that is an address but for it would be written
        // back without: it is the address from the start.
        if let Ok(address) = written.strip_suffix('.').unwrap_or(written).parse() {
            return Ok(Self::Address(address));
        }
        if written.trim_matches(['[', ']']).parse::<Ipv6Addr>().is_ok() {
            return Err(TcpError::Ipv6);
        }
        Ok(Self::Domain(written.parse()?))
    }
}

impl fmt::Display for TcpHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => write!(f, "{domain}"),
            Self::Address(address) => write!(f, "{address}"),
        }
    }
}

/// Raw TCP to `host`, on `ports`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpAccess {
    pub host: TcpHost,
    pub ports: Ports,
}

impl TcpAccess {
    /// From the parts as written: the domain matcher, or the address, and the ports.
    pub fn from_parts(host: &str, ports: &[String]) -> Result<Self, TcpError> {
        Ok(Self {
            host: host.parse()?,
            ports: Ports::parse(ports)?,
        })
    }

    /// The parts as written: the domain matcher, or the address, and the ports.
    pub fn parts(&self) -> (String, Vec<String>) {
        (self.host.to_string(), self.ports.parts())
    }

    /// The address the access is for, when it is for one.
    pub fn address(&self) -> Option<Ipv4Addr> {
        match self.host {
            TcpHost::Address(address) => Some(address),
            TcpHost::Domain(_) => None,
        }
    }

    /// Whether `name` is one of the hosts. Never, when the access is for an address.
    pub fn covers_host(&self, name: &DomainName) -> bool {
        match &self.host {
            TcpHost::Domain(domain) => domain.matches(name),
            TcpHost::Address(_) => false,
        }
    }

    /// Whether a connection to `name` on `port` is allowed.
    pub fn allows(&self, name: &DomainName, port: u16) -> bool {
        self.covers_host(name) && self.ports.contains(port)
    }

    /// Whether a connection to `address` on `port` is allowed. Never, when the access is for
    /// names, whichever address they resolve to.
    pub fn allows_address(&self, address: Ipv4Addr, port: u16) -> bool {
        self.address() == Some(address) && self.ports.contains(port)
    }
}

impl fmt::Display for TcpAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tcp {}:{}", self.host, self.ports)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    fn strings(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn ports_are_parsed_merged_and_written_back() {
        let ports = Ports::parse(&strings(&["6005-6010", " 22 ", "6000-6006", "23"])).unwrap();
        assert_eq!(ports.parts(), ["22-23", "6000-6010"]);
        assert_eq!(ports.to_string(), "22-23,6000-6010");
        for port in [22, 23, 6000, 6007, 6010] {
            assert!(ports.contains(port), "{port}");
        }
        for port in [21, 24, 5999, 6011, 443] {
            assert!(!ports.contains(port), "{port}");
        }
        assert_eq!(Ports::parse(&strings(&["443"])).unwrap().to_string(), "443");
        assert_eq!(Ports::parse(&[]), Err(TcpError::NoPorts));
        assert_eq!(Ports::parse(&strings(&["0"])), Err(TcpError::Zero));
        assert_eq!(Ports::parse(&strings(&["10-0"])), Err(TcpError::Zero));
        assert_eq!(
            Ports::parse(&strings(&["6010-6000"])),
            Err(TcpError::Port("6010-6000".into()))
        );
        assert_eq!(
            Ports::parse(&strings(&["ssh"])),
            Err(TcpError::Port("ssh".into()))
        );
        assert_eq!(
            Ports::parse(&strings(&["70000"])),
            Err(TcpError::Port("70000".into()))
        );
    }

    #[test]
    fn an_access_covers_its_hosts_on_its_ports() {
        let access =
            TcpAccess::from_parts("*.example.net", &strings(&["22", "6000-6010"])).unwrap();
        assert_eq!(access.to_string(), "tcp *.example.net:22,6000-6010");
        assert_eq!(
            access.parts(),
            ("*.example.net".to_owned(), strings(&["22", "6000-6010"]))
        );
        assert!(access.covers_host(&name("db.example.net")));
        assert!(access.allows(&name("db.example.net"), 22));
        assert!(access.allows(&name("example.net"), 6003));
        assert!(!access.allows(&name("db.example.net"), 443));
        assert!(!access.allows(&name("db.example.org"), 22));
        assert!(matches!(
            TcpAccess::from_parts("not a domain", &strings(&["22"])),
            Err(TcpError::Domain(_))
        ));
    }
    #[test]
    fn an_access_to_an_address_covers_the_address_and_no_name() {
        let address = Ipv4Addr::new(203, 0, 113, 5);
        let access =
            TcpAccess::from_parts("203.0.113.5", &strings(&["1337", "9000-9001"])).unwrap();
        assert_eq!(access.host, TcpHost::Address(address));
        assert_eq!(access.address(), Some(address));
        assert_eq!(access.to_string(), "tcp 203.0.113.5:1337,9000-9001");
        let (host, ports) = access.parts();
        assert_eq!(TcpAccess::from_parts(&host, &ports).unwrap(), access);
        assert!(access.allows_address(address, 1337));
        assert!(access.allows_address(address, 9001));
        assert!(!access.allows_address(address, 1338));
        assert!(!access.allows_address(Ipv4Addr::new(203, 0, 113, 6), 1337));
        // Digits and dots are a well-formed name too, which is not what is granted.
        assert!(!access.covers_host(&name("203.0.113.5")));
        assert!(!access.allows(&name("203.0.113.5"), 1337));
        // With the dot a name may end in, it is the address all the same.
        assert_eq!(
            TcpAccess::from_parts("203.0.113.5.", &strings(&["1337"]))
                .unwrap()
                .address(),
            Some(address)
        );
    }

    #[test]
    fn an_access_to_names_covers_no_address() {
        for host in ["regex:.*", r"regex:[0-9.]+", "*.5", "db.example.net"] {
            let access = TcpAccess::from_parts(host, &strings(&["1-65535"])).unwrap();
            assert_eq!(access.address(), None, "{host}");
            assert!(
                !access.allows_address(Ipv4Addr::new(203, 0, 113, 5), 1337),
                "{host}"
            );
        }
    }

    #[test]
    fn only_a_whole_ipv4_address_is_an_address() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            assert_eq!(
                TcpAccess::from_parts(host, &strings(&["1337"])),
                Err(TcpError::Ipv6),
                "{host}"
            );
        }
        assert!(matches!(
            TcpAccess::from_parts("203.0.113.0/24", &strings(&["1337"])),
            Err(TcpError::Domain(_))
        ));
        assert_eq!(
            TcpAccess::from_parts("203.0.113", &strings(&["1337"]))
                .unwrap()
                .address(),
            None
        );
    }
}
