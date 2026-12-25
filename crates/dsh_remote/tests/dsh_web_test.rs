//! `is_trusted_dsh_web_root` and grant single-use semantics.

use dsh_remote::dsh_web::{is_trusted_dsh_web_root, DEFAULT_DSH_WEB_TUNNEL_DOMAINS};
use std::collections::HashSet;
use url::Url;

#[test]
fn trusted_roots() {
    assert!(is_trusted_dsh_web_root(&Url::parse("https://host.tun.4ba.io:8443/").unwrap(), None));
    assert!(is_trusted_dsh_web_root(&Url::parse("https://example.com").unwrap(), None));
    assert!(!is_trusted_dsh_web_root(&Url::parse("http://example.com").unwrap(), None));
    assert!(!is_trusted_dsh_web_root(&Url::parse("https://example.com/path").unwrap(), None));
    assert!(!is_trusted_dsh_web_root(&Url::parse("https://example.com/?q=1").unwrap(), None));
    assert!(!is_trusted_dsh_web_root(&Url::parse("https://user@example.com").unwrap(), None));
}

#[test]
fn tunnel_domain_restriction() {
    let domains: HashSet<String> = DEFAULT_DSH_WEB_TUNNEL_DOMAINS
        .iter()
        .map(|d| d.to_string())
        .collect();
    assert!(is_trusted_dsh_web_root(
        &Url::parse("https://abc.tun.4ba.io").unwrap(),
        Some(&domains)
    ));
    assert!(!is_trusted_dsh_web_root(
        &Url::parse("https://example.com").unwrap(),
        Some(&domains)
    ));
    assert!(!is_trusted_dsh_web_root(
        &Url::parse("https://tun.4ba.io").unwrap(),
        Some(&domains)
    ));
}
