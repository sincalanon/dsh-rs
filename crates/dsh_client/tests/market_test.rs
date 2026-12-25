//! Market index format 1: SemVer precedence, lenient parsing, install targets.

use dsh_client::market::*;
use serde_json::json;
use url::Url;

#[test]
fn semver_precedence() {
    use std::cmp::Ordering;
    assert_eq!(compare_semver("1.0.0", "2.0.0"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0-alpha", "1.0.0"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0-alpha.1", "1.0.0-alpha.beta"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0-alpha.beta", "1.0.0-beta"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0-beta.2", "1.0.0-beta.11"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0-rc.1", "1.0.0"), Ordering::Less);
    assert_eq!(compare_semver("bad", "1.0.0"), Ordering::Less);
    assert_eq!(compare_semver("1.0.0", "1.0.0"), Ordering::Equal);
    assert!(is_exact_semver("1.2.3"));
    assert!(is_exact_semver("1.2.3-rc.1+build"));
    assert!(!is_exact_semver("1.2"));
    assert!(!is_exact_semver("01.2.3"));
}

#[test]
fn parse_index_keeps_valid_plugins_and_records_issues() {
    let url = Url::parse("https://market.example/index.json").unwrap();
    let index = parse_market_index(
        &json!({
            "format": 1,
            "title": {"en": "Market", "zh": "市场"},
            "metadata": {
                "categories": {"tools": {"title": {"en": "Tools"}}},
                "labels": {"beta": {"title": {"en": "Beta"}}},
                "sortKeys": {"downloads": {"title": {"en": "Downloads"}, "order": "desc"}}
            },
            "plugins": [
                {
                    "name": "dsh-weather",
                    "title": {"en": "Weather"},
                    "metadata": {
                        "category": "tools",
                        "labels": ["beta", "undeclared"],
                        "sortKeys": {"downloads": 42, "bogus": 1}
                    },
                    "versions": [
                        {"version": "1.0.0", "publishTimestamp": 1700000000, "source": {"type": "npm"}},
                        {"version": "2.0.0", "publishTimestamp": 1700000100, "source": {"type": "npm", "registry": "https://registry.example"}},
                        {"version": "bad", "publishTimestamp": 1, "source": {"type": "npm"}}
                    ]
                },
                {"name": "BAD NAME", "versions": []},
                {"name": "dsh-git", "versions": [{
                    "version": "0.1.0", "publishTimestamp": 1700000000,
                    "source": {"type": "git", "url": "https://github.com/x/y", "commit": "0123456789abcdef0123456789abcdef01234567", "path": "packages/y"}
                }]}
            ]
        }),
        &url,
    )
    .unwrap();
    assert_eq!(index.plugins.len(), 2);
    assert_eq!(index.plugins[0].name, "dsh-weather");
    // Versions sorted newest first.
    assert_eq!(index.plugins[0].versions[0].version, "2.0.0");
    assert_eq!(index.plugins[0].versions.len(), 2);
    assert_eq!(index.plugins[0].category.as_deref(), Some("tools"));
    assert_eq!(index.plugins[0].labels, vec!["beta".to_string()]);
    assert_eq!(index.plugins[0].sort_keys.len(), 1);
    assert_eq!(index.plugins[0].latest().version, "2.0.0");
    assert!(index.issues.len() >= 2);
    // Git install target is commit-pinned.
    let git = &index.plugins[1];
    assert_eq!(
        git.latest().install_target(&git.name).spec,
        "git+https://github.com/x/y.git#0123456789abcdef0123456789abcdef01234567&path:/packages/y"
    );
}

#[test]
fn parse_index_rejects_non_format_1() {
    let url = Url::parse("https://market.example/index.json").unwrap();
    assert!(parse_market_index(&json!({"format": 2, "plugins": []}), &url).is_err());
    assert!(parse_market_index(&json!({"format": 1}), &url).is_err());
}

#[test]
fn npm_install_target_uses_registry() {
    let version = MarketVersion {
        version: "1.2.3".into(),
        published_ms: 0,
        source: MarketSource::Npm {
            registry: Some("https://registry.example".into()),
        },
        engines_dsh: None,
    };
    let target = version.install_target("dsh-x");
    assert_eq!(target.spec, "dsh-x@1.2.3");
    assert_eq!(target.registry.as_deref(), Some("https://registry.example"));
}
