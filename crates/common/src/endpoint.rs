//! Remote server endpoint parsing: `host:port` and inclusive port ranges.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use crate::addr::Host;

/// One concrete remote server endpoint (`host:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// Host name or literal IP.
    pub host: Host,
    /// TCP port (`1..=65535`).
    pub port: u16,
}

impl Endpoint {
    /// Creates an endpoint from its parts.
    #[must_use]
    pub fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host.to_display(), self.port)
    }
}

/// Parses an endpoint spec: `host:port` or an inclusive port range
/// `host:start-end` on one host. Ranges expand into concrete endpoints.
///
/// # Errors
///
/// Empty spec, missing/invalid host or port, bare IPv6 without brackets,
/// reversed range or port 0.
pub fn parse_endpoint_spec(spec: &str) -> Result<Vec<Endpoint>, String> {
    if spec.is_empty() {
        return Err(String::from("empty endpoint"));
    }
    // Fast path for a plain socket address; also validates bracketed IPv6.
    if let Ok(sa) = spec.parse::<SocketAddr>() {
        return single(sa.ip(), sa.port(), spec);
    }
    let (host_part, port_part) = spec
        .rsplit_once(':')
        .ok_or_else(|| format!("missing port in {spec:?}"))?;
    let host = parse_host(host_part, spec)?;
    if port_part.contains('-') {
        parse_range(&host, port_part, spec)
    } else {
        let port = parse_port(port_part, spec)?;
        Ok(vec![Endpoint::new(host, port)])
    }
}

fn single(ip: IpAddr, port: u16, spec: &str) -> Result<Vec<Endpoint>, String> {
    if port == 0 {
        return Err(format!("port must be in 1..=65535 in {spec:?}"));
    }
    Ok(vec![Endpoint::new(Host::Ip(ip), port)])
}

fn parse_host(part: &str, spec: &str) -> Result<Host, String> {
    let bracketed = part.starts_with('[');
    let host = if let Some(inner) = part.strip_prefix('[') {
        inner
            .strip_suffix(']')
            .ok_or_else(|| format!("unmatched '[' in {spec:?}"))?
    } else {
        // An unbracketed remainder containing ':' is a bare IPv6 address;
        // parsing it as a domain would only fail later at DNS time.
        if part.contains(':') {
            return Err(format!(
                "bare IPv6 address {spec:?} must use the [addr]:port form"
            ));
        }
        part
    };
    if host.is_empty() {
        return Err(format!("empty host in {spec:?}"));
    }
    if host.chars().any(char::is_whitespace) {
        return Err(format!("whitespace in host in {spec:?}"));
    }
    if bracketed {
        // Brackets are reserved for literal addresses.
        let ip: IpAddr = host
            .parse()
            .map_err(|_| format!("invalid bracketed host in {spec:?}"))?;
        Ok(Host::Ip(ip))
    } else {
        Ok(match host.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(host.to_owned()),
        })
    }
}

fn parse_port(port_part: &str, spec: &str) -> Result<u16, String> {
    let port: u16 = port_part
        .parse()
        .map_err(|_| format!("bad port {port_part:?} in {spec:?}"))?;
    if port == 0 {
        return Err(format!("port must be in 1..=65535 in {spec:?}"));
    }
    Ok(port)
}

fn parse_range(host: &Host, port_part: &str, spec: &str) -> Result<Vec<Endpoint>, String> {
    let (start_part, end_part) = port_part
        .split_once('-')
        .ok_or_else(|| format!("bad port range {port_part:?} in {spec:?}"))?;
    if end_part.contains('-') {
        return Err(format!("bad port range {port_part:?} in {spec:?}"));
    }
    let start = parse_port(start_part, spec)?;
    let end = parse_port(end_part, spec)?;
    if start > end {
        return Err(format!(
            "port range start {start} exceeds end {end} in {spec:?}"
        ));
    }
    Ok((start..=end)
        .map(|port| Endpoint::new(host.clone(), port))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_endpoints() {
        let eps = parse_endpoint_spec("1.2.3.4:80").unwrap();
        assert_eq!(eps, vec![Endpoint::new(
            Host::Ip("1.2.3.4".parse().unwrap()),
            80
        )]);
        let eps = parse_endpoint_spec("[2001:db8::1]:443").unwrap();
        assert_eq!(eps[0].to_string(), "[2001:db8::1]:443");
        let eps = parse_endpoint_spec("Example.COM:8080").unwrap();
        let Host::Domain(domain) = &eps[0].host else {
            panic!("expected domain")
        };
        assert_eq!(domain, "Example.COM");
    }

    #[test]
    fn expands_inclusive_port_ranges() {
        let eps = parse_endpoint_spec("example.com:6666-6668").unwrap();
        assert_eq!(
            eps,
            (6666..=6668)
                .map(|p| Endpoint::new(Host::Domain(String::from("example.com")), p))
                .collect::<Vec<_>>()
        );
        let eps = parse_endpoint_spec("[2001:db8::1]:1000-1001").unwrap();
        assert_eq!(
            eps.iter().map(ToString::to_string).collect::<Vec<_>>(),
            vec!["[2001:db8::1]:1000", "[2001:db8::1]:1001"]
        );
        // A single-port range is valid.
        assert_eq!(parse_endpoint_spec("example.com:443-443").unwrap().len(), 1);
    }

    #[test]
    fn rejects_malformed_endpoints() {
        for bad in [
            "",
            "example.com",
            "example.com:http",
            "example.com:0",
            "example.com:65536",
            "example.com:10-5",
            "example.com:0-5",
            "example.com:5-0",
            "example.com:1-2-3",
            "example.com:-5",
            "example.com:5-",
            ":80",
            "2001:db8::1",
            "2001:db8::1:8080",
            "[2001:db8::1",
            "[not-an-ip]:80",
            "example .com:80",
        ] {
            assert!(
                parse_endpoint_spec(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }
}
