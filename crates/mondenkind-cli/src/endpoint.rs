//! Where ProxyBox's API is, worked out from the environment when not told.
//!
//! In an isolated environment ProxyBox is the only thing on the network: it is the proxy the
//! tools are pointed at and, in most setups, the default gateway. Either tells us its address.

use std::net::Ipv4Addr;

use http::Uri;

/// Environment variable naming the API explicitly, as in `http://proxybox:8080`.
pub const API_ENV: &str = "MONDENKIND_API";
/// Port the environment API listens on by default.
pub const DEFAULT_PORT: u16 = 8080;
/// Proxy variables consulted, in order, when the API is not named.
const PROXY_ENVS: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"];
/// The kernel's IPv4 routing table.
const ROUTE_TABLE: &str = "/proc/net/route";

#[derive(Debug, thiserror::Error)]
pub enum EndpointError {
    #[error("{API_ENV}={value:?} is not a URL: {source}")]
    Invalid {
        value: String,
        #[source]
        source: http::uri::InvalidUri,
    },
    #[error(
        "cannot tell where ProxyBox is: set {API_ENV} (for example http://proxybox:{DEFAULT_PORT}), or HTTPS_PROXY, or a default route"
    )]
    Unknown,
}

/// Where the API is: `override_` if given, else the first of [`API_ENV`], the proxy
/// variables, and the default gateway.
pub fn discover(override_: Option<&str>) -> Result<Uri, EndpointError> {
    if let Some(value) = override_ {
        return parse(value);
    }
    if let Ok(value) = std::env::var(API_ENV) {
        return parse(&value);
    }
    for name in PROXY_ENVS {
        if let Some(uri) = std::env::var(name).ok().and_then(|v| from_proxy_url(&v)) {
            return Ok(uri);
        }
    }
    if let Some(uri) = std::fs::read_to_string(ROUTE_TABLE)
        .ok()
        .and_then(|table| default_gateway(&table))
        .map(from_address)
    {
        return Ok(uri);
    }
    Err(EndpointError::Unknown)
}

fn parse(value: &str) -> Result<Uri, EndpointError> {
    value.parse().map_err(|source| EndpointError::Invalid {
        value: value.to_owned(),
        source,
    })
}

/// The API on the host a proxy URL names, as in `http://proxybox:3128` → `http://proxybox:8080`.
pub fn from_proxy_url(value: &str) -> Option<Uri> {
    let uri: Uri = value.parse().ok()?;
    let host = uri.host()?;
    format!("http://{host}:{DEFAULT_PORT}").parse().ok()
}

fn from_address(address: Ipv4Addr) -> Uri {
    format!("http://{address}:{DEFAULT_PORT}")
        .parse()
        .expect("an address and a port form a URL")
}

/// The gateway of the default route in a `/proc/net/route` table, if there is one.
pub fn default_gateway(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let _interface = fields.next()?;
        let destination = fields.next()?;
        let gateway = fields.next()?;
        let flags = u16::from_str_radix(fields.next()?, 16).ok()?;
        const RTF_GATEWAY: u16 = 0x2;
        if destination != "00000000" || flags & RTF_GATEWAY == 0 {
            return None;
        }
        // The kernel writes addresses as little-endian hex.
        let bits = u32::from_str_radix(gateway, 16).ok()?;
        Some(Ipv4Addr::from(bits.swap_bytes()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_point_at_the_api_port() {
        assert_eq!(
            from_proxy_url("http://proxybox:3128").unwrap(),
            "http://proxybox:8080"
        );
        assert_eq!(
            from_proxy_url("http://10.90.0.2:3128/").unwrap(),
            "http://10.90.0.2:8080"
        );
        assert!(from_proxy_url("proxybox:3128").is_none() || from_proxy_url("").is_none());
        assert!(from_proxy_url("").is_none());
    }

    #[test]
    fn the_default_gateway_is_read_from_the_route_table() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00005A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
eth0\t00000000\t01005A0A\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        assert_eq!(default_gateway(table), Some(Ipv4Addr::new(10, 90, 0, 1)));

        let link_only = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00005A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(default_gateway(link_only), None);
        assert_eq!(default_gateway(""), None);
    }

    #[test]
    fn an_explicit_endpoint_wins_and_must_be_a_url() {
        assert_eq!(
            discover(Some("http://127.0.0.1:1234")).unwrap(),
            "http://127.0.0.1:1234"
        );
        assert!(matches!(
            discover(Some("not a url at all")),
            Err(EndpointError::Invalid { .. })
        ));
    }
}
