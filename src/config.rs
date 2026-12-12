use crate::error::Result;
use crate::model::TunnelBackendKind;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Operator configuration parsed from the FT_CONFIG file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub default_backend: Option<String>,
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// One named backend profile, selected by a service's profile field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProfileConfig {
    CloudflareNamed(CloudflareNamedProfile),
    Sish(SishProfile),
    Frp(FrpProfile),
}

impl ProfileConfig {
    pub fn kind(&self) -> TunnelBackendKind {
        match self {
            ProfileConfig::CloudflareNamed(_) => TunnelBackendKind::CloudflareNamed,
            ProfileConfig::Sish(_) => TunnelBackendKind::Sish,
            ProfileConfig::Frp(_) => TunnelBackendKind::Frp,
        }
    }
}

/// Cloudflare named tunnel: a pre-created tunnel owned by the operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareNamedProfile {
    pub account_id: String,
    pub zone_id: String,
    pub hostname: String,
    #[serde(default)]
    pub allowed_hostnames: Vec<String>,
    #[serde(default = "default_cf_token_env")]
    pub api_token_env: String,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

fn default_cf_token_env() -> String {
    "FT_CLOUDFLARE_TOKEN".to_string()
}

/// Sish: an ssh reverse-forward to an operator-run sish server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SishProfile {
    pub host: String,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub identity_file: Option<String>,
    pub domain: String,
    #[serde(default)]
    pub allowed_hostnames: Vec<String>,
}

/// How an frp proxy claims its public hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FrpMode {
    Subdomain,
    CustomDomains,
}

/// Frp: frpc forwards to an operator-run frps server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrpProfile {
    pub server_addr: String,
    #[serde(default = "default_frp_port")]
    pub server_port: u16,
    pub mode: FrpMode,
    #[serde(default)]
    pub subdomain_host: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub allowed_hostnames: Vec<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub tls_enable: Option<bool>,
    #[serde(default)]
    pub scheme: Option<String>,
}

fn default_frp_port() -> u16 {
    7000
}

impl Config {
    pub fn load_default() -> Result<Self> {
        Self::load_from(&crate::state::config_path()?)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text)
                .with_context(|| format!("parsing config file {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading config file {}", path.display())),
        }
    }

    pub fn anchor_allows_hostname(
        &self,
        profile: &str,
        kind: TunnelBackendKind,
        hostname: &str,
    ) -> bool {
        let Some(found) = self.profiles.get(profile) else {
            return false;
        };
        if found.kind() != kind {
            return false;
        }
        match found {
            ProfileConfig::CloudflareNamed(p) => {
                hostname == p.hostname || p.allowed_hostnames.iter().any(|h| h == hostname)
            }
            ProfileConfig::Sish(p) => {
                if p.allowed_hostnames.iter().any(|h| h == hostname) {
                    return true;
                }
                single_label_under(hostname, &p.domain)
            }
            ProfileConfig::Frp(p) => {
                if p.allowed_hostnames.iter().any(|h| h == hostname) {
                    return true;
                }
                match p.mode {
                    FrpMode::Subdomain => p
                        .subdomain_host
                        .as_deref()
                        .is_some_and(|d| single_label_under(hostname, d)),
                    FrpMode::CustomDomains => p.hostname.as_deref() == Some(hostname),
                }
            }
        }
    }
}

fn single_label_under(hostname: &str, domain: &str) -> bool {
    let Some(prefix) = hostname
        .strip_suffix(domain)
        .and_then(|h| h.strip_suffix('.'))
    else {
        return false;
    };
    is_valid_dns_label(prefix)
}

/// True for one RFC 1123 label: 1-63 ASCII alphanumerics or hyphens, never
/// starting or ending with a hyphen.
pub fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// True for a lowercase dotted hostname of at least two valid DNS labels,
/// at most 253 bytes, with no scheme, path, port, or whitespace.
pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if !host.is_ascii() || host != host.to_ascii_lowercase() {
        return false;
    }
    let mut labels = host.split('.');
    let Some(first) = labels.next() else {
        return false;
    };
    if !is_valid_dns_label(first) {
        return false;
    }
    let mut count = 1usize;
    for label in labels {
        if !is_valid_dns_label(label) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

pub fn sanitize_subdomain_label(name: &str, id: u64) -> String {
    let suffix = format!("-{id}");
    let budget = 63usize.saturating_sub(suffix.len());
    let mut base: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    base = base.trim_matches('-').to_string();
    if base.is_empty() {
        base = "svc".to_string();
    }
    if base.len() > budget {
        base.truncate(budget);
        base = base.trim_end_matches('-').to_string();
        if base.is_empty() {
            base = "svc".to_string();
        }
    }
    format!("{base}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TunnelBackendKind;

    fn write_config(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write config");
        (tmp, path)
    }

    #[test]
    fn parses_all_three_profile_kinds() {
        let text = r#"
default_backend = "frp"

[profiles.work]
kind = "cloudflare-named"
account_id = "acc1"
zone_id = "zone1"
hostname = "app.example.com"

[profiles.home]
kind = "sish"
host = "sish.example.com"
domain = "tunnels.example.com"
allowed_hostnames = ["extra.example.com"]

[profiles.frd]
kind = "frp"
server_addr = "frp.example.com"
mode = "custom-domains"
hostname = "go.example.com"
"#;
        let (_tmp, path) = write_config(text);
        let cfg = Config::load_from(&path).expect("parse config");
        assert_eq!(cfg.default_backend.as_deref(), Some("frp"));
        match &cfg.profiles["work"] {
            ProfileConfig::CloudflareNamed(p) => {
                assert_eq!(p.account_id, "acc1");
                assert_eq!(p.api_token_env, "FT_CLOUDFLARE_TOKEN");
                assert!(p.allowed_hostnames.is_empty());
            }
            other => panic!("expected cloudflare-named, got {other:?}"),
        }
        match &cfg.profiles["home"] {
            ProfileConfig::Sish(p) => {
                assert_eq!(p.host, "sish.example.com");
                assert_eq!(p.ssh_port, None);
                assert_eq!(p.domain, "tunnels.example.com");
            }
            other => panic!("expected sish, got {other:?}"),
        }
        match &cfg.profiles["frd"] {
            ProfileConfig::Frp(p) => {
                assert_eq!(p.server_port, 7000);
                assert_eq!(p.mode, FrpMode::CustomDomains);
                assert_eq!(p.hostname.as_deref(), Some("go.example.com"));
            }
            other => panic!("expected frp, got {other:?}"),
        }
    }

    #[test]
    fn frp_subdomain_profile_parses() {
        let text = r#"
[profiles.frd]
kind = "frp"
server_addr = "frp.example.com"
server_port = 7500
mode = "subdomain"
subdomain_host = "apps.example.com"
scheme = "http"
"#;
        let (_tmp, path) = write_config(text);
        let cfg = Config::load_from(&path).expect("parse config");
        match &cfg.profiles["frd"] {
            ProfileConfig::Frp(p) => {
                assert_eq!(p.server_port, 7500);
                assert_eq!(p.mode, FrpMode::Subdomain);
                assert_eq!(p.subdomain_host.as_deref(), Some("apps.example.com"));
                assert_eq!(p.scheme.as_deref(), Some("http"));
            }
            other => panic!("expected frp, got {other:?}"),
        }
    }

    #[test]
    fn missing_file_loads_as_default() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Config::load_from(&tmp.path().join("absent.toml")).expect("missing is default");
        assert_eq!(cfg.default_backend, None);
        assert!(cfg.profiles.is_empty());
    }

    #[test]
    fn malformed_file_errors_naming_the_path() {
        let (_tmp, path) = write_config("this is [= not toml");
        let err = Config::load_from(&path).expect_err("malformed config must fail");
        assert!(
            format!("{err:#}").contains(&path.display().to_string()),
            "error must name the path: {err:#}"
        );
    }

    #[test]
    fn dns_label_rules() {
        assert!(is_valid_dns_label("a"));
        assert!(is_valid_dns_label("a-b1"));
        assert!(is_valid_dns_label(&"a".repeat(63)));
        assert!(!is_valid_dns_label(""));
        assert!(!is_valid_dns_label(&"a".repeat(64)));
        assert!(!is_valid_dns_label("-ab"));
        assert!(!is_valid_dns_label("ab-"));
        assert!(!is_valid_dns_label("a_b"));
        assert!(!is_valid_dns_label("a.b"));
    }

    #[test]
    fn hostname_rules() {
        assert!(is_valid_hostname("app.example.com"));
        assert!(is_valid_hostname("a-b.example.co.uk"));
        assert!(!is_valid_hostname("localhost"));
        assert!(!is_valid_hostname("https://app.example.com"));
        assert!(!is_valid_hostname("app.example.com/path"));
        assert!(!is_valid_hostname("app.example.com:443"));
        assert!(!is_valid_hostname("APP.example.com"));
        assert!(!is_valid_hostname("-app.example.com"));
        assert!(!is_valid_hostname("app..example.com"));
        assert!(!is_valid_hostname("app_example.com"));
        assert!(!is_valid_hostname(""));
    }

    #[test]
    fn anchor_allows_only_configured_hosts() {
        let text = r#"
[profiles.work]
kind = "cloudflare-named"
account_id = "acc"
zone_id = "zone"
hostname = "app.example.com"
allowed_hostnames = ["alt.example.com"]

[profiles.home]
kind = "sish"
host = "sish.example.com"
domain = "t.example.com"
allowed_hostnames = ["fixed.example.com"]

[profiles.frd]
kind = "frp"
server_addr = "frp.example.com"
mode = "custom-domains"
hostname = "go.example.com"
"#;
        let (_tmp, path) = write_config(text);
        let cfg = Config::load_from(&path).expect("parse config");
        assert!(cfg.anchor_allows_hostname(
            "work",
            TunnelBackendKind::CloudflareNamed,
            "app.example.com"
        ));
        assert!(cfg.anchor_allows_hostname(
            "work",
            TunnelBackendKind::CloudflareNamed,
            "alt.example.com"
        ));
        assert!(!cfg.anchor_allows_hostname(
            "work",
            TunnelBackendKind::CloudflareNamed,
            "evil.example.com"
        ));
        assert!(!cfg.anchor_allows_hostname("work", TunnelBackendKind::Sish, "app.example.com"));
        assert!(cfg.anchor_allows_hostname("home", TunnelBackendKind::Sish, "api.t.example.com"));
        assert!(cfg.anchor_allows_hostname("home", TunnelBackendKind::Sish, "fixed.example.com"));
        assert!(!cfg.anchor_allows_hostname("home", TunnelBackendKind::Sish, "a.b.t.example.com"));
        assert!(!cfg.anchor_allows_hostname("home", TunnelBackendKind::Sish, "t.example.com"));
        assert!(cfg.anchor_allows_hostname("frd", TunnelBackendKind::Frp, "go.example.com"));
        assert!(!cfg.anchor_allows_hostname("frd", TunnelBackendKind::Frp, "evil.example.com"));
        assert!(!cfg.anchor_allows_hostname("absent", TunnelBackendKind::Frp, "go.example.com"));
    }

    #[test]
    fn anchor_for_frp_subdomain_requires_a_single_label() {
        let text = r#"
[profiles.frd]
kind = "frp"
server_addr = "frp.example.com"
mode = "subdomain"
subdomain_host = "apps.example.com"
"#;
        let (_tmp, path) = write_config(text);
        let cfg = Config::load_from(&path).expect("parse config");
        assert!(cfg.anchor_allows_hostname("frd", TunnelBackendKind::Frp, "api.apps.example.com"));
        assert!(!cfg.anchor_allows_hostname("frd", TunnelBackendKind::Frp, "a.b.apps.example.com"));
        assert!(!cfg.anchor_allows_hostname("frd", TunnelBackendKind::Frp, "apps.example.com"));
    }

    #[test]
    fn sanitize_produces_valid_bounded_labels_embedding_the_id() {
        assert_eq!(sanitize_subdomain_label("My Blog!", 42), "my-blog-42");
        assert_eq!(sanitize_subdomain_label("", 7), "svc-7");
        assert_eq!(sanitize_subdomain_label("---", 7), "svc-7");
        let long = sanitize_subdomain_label(&"a".repeat(200), 12345);
        assert!(long.len() <= 63, "{long}");
        assert!(long.ends_with("-12345"), "{long}");
        assert!(is_valid_dns_label(&long), "{long}");
    }
}
