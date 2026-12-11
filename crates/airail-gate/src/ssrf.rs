//! Hardened DNS-pinning SSRF firewall (extracted from `airlock` adversarial audits).
//!
//! Blocks:
//! - Non-ASCII homographs, `%` authority encoding, `@` credential smuggling, `\` / whitespace / control chars
//! - `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.svc`
//! - Non-canonical numeric / short-form / octal / hex / decimal IPv4 hosts (`127.1`, `0x7f.1`, `2130706433`)
//! - Private, loopback, CGNAT, link-local / cloud metadata (`169.254.0.0/16`), multicast IPv4 & IPv6
//!   (including IPv4-mapped `::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d`, and NAT64 `64:ff9b::/96`)
//! - DNS rebinding TOCTOU (returns pinned `Vec<SocketAddr>` so callers connect ONLY to verified IPs)

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

pub fn is_non_public_v4(octs: [u8; 4]) -> bool {
    let (a, b, c) = (octs[0], octs[1], octs[2]);
    a == 0
        || a == 10
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 100 && (64..=127).contains(&b))
        || a >= 224
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4.octets()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_v4(v4.octets());
            }
            let s = v6.segments();
            if (s[0..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1))
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
            {
                let v4 = [(s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8];
                if is_non_public_v4(v4) {
                    return true;
                }
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Validates and normalizes a raw hostname (without port).
pub fn normalize_and_validate_host(raw_host: &str) -> Result<String, &'static str> {
    if !raw_host.is_ascii() {
        return Err("non-ASCII host rejected (IDN homograph protection)");
    }
    if raw_host.is_empty()
        || raw_host.contains('%')
        || raw_host.contains('@')
        || raw_host.contains('\\')
        || raw_host.contains('/')
        || raw_host.contains('?')
        || raw_host.contains('#')
        || raw_host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("malformed or smuggled hostname rejected");
    }
    let trimmed = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty hostname");
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".svc")
    {
        return Err("localhost or internal DNS name blocked");
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err("private, loopback, link-local, or metadata IP blocked");
        }
        return Err("direct raw IP literals are blocked by default (use allowlisted domain names)");
    }
    let all_numeric_labels = trimmed.split('.').all(|seg| {
        !seg.is_empty()
            && (seg.starts_with("0x") || seg.chars().all(|c| c.is_ascii_digit()))
    });
    if all_numeric_labels {
        return Err("non-canonical numeric IP literal blocked");
    }
    Ok(trimmed)
}

/// Exact domain or wildcard (`*.example.com`) allowlist check.
pub fn domain_matches_allowlist(normalized_host: &str, allow_domains: &[String]) -> bool {
    for raw_pattern in allow_domains {
        let pat = raw_pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if normalized_host != suffix && normalized_host.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if normalized_host == pat {
            return true;
        }
    }
    false
}

/// Validates host against `allow_domains`, resolves DNS, and rejects ANY non-public resolved IP.
/// Callers MUST connect strictly to the returned `Vec<SocketAddr>` (DNS pinning).
pub fn resolve_and_pin_host(
    raw_host: &str,
    port: u16,
    allow_domains: &[String],
) -> Result<(String, Vec<SocketAddr>), String> {
    if port == 0 {
        return Err("port 0 rejected".into());
    }
    let host = normalize_and_validate_host(raw_host).map_err(|e| format!("SSRF blocked `{raw_host}`: {e}"))?;
    if !domain_matches_allowlist(&host, allow_domains) {
        return Err(format!("domain `{host}` is NOT in [fence].allow_domains"));
    }
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for `{host}:{port}`: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned zero addresses for `{host}`"));
    }
    for addr in &addrs {
        if is_non_public_ip(addr.ip()) {
            return Err(format!(
                "DNS rebinding / SSRF blocked: `{host}` resolved to non-public IP `{}`",
                addr.ip()
            ));
        }
    }
    Ok((host, addrs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_variants_and_enforces_allowlist() {
        assert!(normalize_and_validate_host("127.0.0.1").is_err());
        assert!(normalize_and_validate_host("169.254.169.254").is_err());
        assert!(normalize_and_validate_host("127.1").is_err());
        assert!(normalize_and_validate_host("0x7f.0.0.1").is_err());
        assert!(normalize_and_validate_host("2130706433").is_err());
        assert!(normalize_and_validate_host("localhost").is_err());
        assert!(normalize_and_validate_host("api.internal").is_err());
        assert!(normalize_and_validate_host("evil.com@api.github.com").is_err());
        assert!(normalize_and_validate_host("api.github.com%2f.evil.com").is_err());
        assert!(normalize_and_validate_host("аpi.github.com").is_err());
        assert!(is_non_public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(is_non_public_ip("64:ff9b::10.0.0.1".parse().unwrap()));

        let ok = normalize_and_validate_host("API.GitHub.com.").unwrap();
        assert_eq!(ok, "api.github.com");
        assert!(domain_matches_allowlist(&ok, &["api.github.com".into()]));
        assert!(domain_matches_allowlist(&ok, &["*.github.com".into()]));
        assert!(!domain_matches_allowlist("github.com", &["*.github.com".into()]));
        assert!(!domain_matches_allowlist("evilgithub.com", &["*.github.com".into()]));
    }
}
