use crate::backend::{LineVerdict, PreparedTunnel, ResolvedFrp, TunnelSpec};
use crate::config::FrpMode;
use crate::error::Result;
use anyhow::{Context, bail, ensure};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::process::Command;

pub const MISSING_MESSAGE: &str = "\
frpc was not found on PATH.

Freeoxide Tunnel uses frpc for the frp backend.
Install frpc from the fatedier/frp releases, then try again:

    Download: https://github.com/fatedier/frp/releases
    Linux:   unpack the release archive and put frpc on PATH
    macOS:   brew install frp
    Windows: unpack the release archive and put frpc.exe on PATH";

/// Resolve frpc on PATH or bail with the install hint.
pub fn ensure_installed() -> Result<PathBuf> {
    match toride_runner::discovery::find_binary("frpc") {
        Ok(path) => Ok(path),
        Err(_) => bail!(MISSING_MESSAGE),
    }
}

/// frpc configuration document rendered for one tunnel spawn.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrpcConfig {
    pub server_addr: String,
    pub server_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<FrpcAuth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<FrpcTransport>,
    pub proxies: Vec<FrpcProxy>,
}

/// frpc `auth` table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrpcAuth {
    pub method: &'static str,
    pub token: String,
}

/// frpc `transport` table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrpcTransport {
    pub tls: FrpcTls,
}

/// frpc `transport.tls` table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrpcTls {
    pub enable: bool,
}

/// One frpc proxy entry.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrpcProxy {
    pub name: String,
    pub r#type: &'static str,
    #[serde(rename = "localIP")]
    pub local_ip: &'static str,
    pub local_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdomain: Option<String>,
}

fn sanitize_proxy_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "svc".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Render the frpc TOML config for one tunnel; secrets stay in this private file, never argv or the registry.
pub fn render_config(
    profile: &ResolvedFrp,
    spec: &TunnelSpec,
    token: Option<String>,
) -> Result<String> {
    ensure!(!profile.server_addr.is_empty(), "invalid frp server_addr");
    let (custom_domains, subdomain) = match profile.mode {
        FrpMode::CustomDomains => {
            let hostname = profile
                .hostname
                .as_deref()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow::anyhow!("frp custom-domains profile has no hostname"))?;
            (Some(vec![hostname.to_string()]), None)
        }
        FrpMode::Subdomain => {
            let label = profile
                .subdomain
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("frp subdomain profile has no subdomain"))?;
            (None, Some(label.to_string()))
        }
    };
    let auth = token.filter(|t| !t.is_empty()).map(|token| FrpcAuth {
        method: "token",
        token,
    });
    let transport = profile.tls_enable.map(|enable| FrpcTransport {
        tls: FrpcTls { enable },
    });
    let config = FrpcConfig {
        server_addr: profile.server_addr.clone(),
        server_port: profile.server_port,
        auth,
        transport,
        proxies: vec![FrpcProxy {
            name: format!("ft-{}-{}", spec.service_id, sanitize_proxy_name(&spec.name)),
            r#type: "http",
            local_ip: "127.0.0.1",
            local_port: spec.local_port,
            custom_domains,
            subdomain,
        }],
    };
    toml::to_string(&config).context("rendering frpc config")
}

/// Write `content` to `path` owner-only (0600 on Unix).
pub fn write_config(path: &Path, content: &str) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    crate::fsutil::apply_private_mode(&mut opts);
    let mut file = opts
        .open(path)
        .with_context(|| format!("opening frpc config {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    file.write_all(content.as_bytes())
        .with_context(|| format!("writing frpc config {}", path.display()))
}

/// Spawn frpc against a freshly rendered private config; readiness arrives
/// via [`observe_line`], and the config is removed on session shutdown.
pub fn spawn(profile: &ResolvedFrp, spec: &TunnelSpec) -> Result<PreparedTunnel> {
    let frpc = ensure_installed()?;
    spawn_with(profile, spec, &frpc)
}

fn spawn_with(profile: &ResolvedFrp, spec: &TunnelSpec, binary: &Path) -> Result<PreparedTunnel> {
    let token = match profile.token_env.as_deref() {
        Some(env_name) => {
            let value = std::env::var(env_name).unwrap_or_default();
            if value.trim().is_empty() {
                bail!(
                    "frp profile '{}' requires environment variable '{}' to be set",
                    profile.profile,
                    env_name
                );
            }
            Some(value)
        }
        None => None,
    };
    let content = render_config(profile, spec, token)?;
    crate::fsutil::ensure_private_dir(&spec.service_dir)?;
    let joined = spec.service_dir.join("frpc.toml");
    let cfg_path = std::path::absolute(&joined).unwrap_or(joined);
    write_config(&cfg_path, &content)?;
    let mut cmd = Command::new(binary);
    cmd.arg("-c")
        .arg(&cfg_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(target_os = "linux")]
    unsafe {
        // SAFETY: parent_death_signal only issues prctl/getppid syscalls, allocates
        // no heap, and returns Err on failure so exec is refused rather than spawned without it.
        cmd.pre_exec(crate::proc::parent_death_signal);
    }
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg_path);
            return Err(e).context("failed to spawn frpc tunnel process");
        }
    };
    Ok(PreparedTunnel {
        child,
        ready_url: None,
        pidfile: None,
        cleanup_paths: vec![cfg_path],
    })
}

/// Match the frpc proxy-start readiness line for the expected URL.
pub fn observe_line(expected_url: &str, line: &str) -> LineVerdict {
    if !expected_url.is_empty() && line.contains("start proxy success") {
        LineVerdict::Ready(expected_url.to_string())
    } else {
        LineVerdict::Ignore
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> TunnelSpec {
        TunnelSpec {
            service_id: 42,
            name: "My Site".to_string(),
            local_port: 8080,
            service_dir: PathBuf::from("/tmp/ft-frp-test"),
            tunnel_log: PathBuf::from("/tmp/ft-frp-test/tunnel.log"),
        }
    }

    fn custom_profile() -> ResolvedFrp {
        ResolvedFrp {
            profile: "frd".to_string(),
            server_addr: "frp.example.com".to_string(),
            server_port: 7000,
            mode: FrpMode::CustomDomains,
            subdomain_host: None,
            hostname: Some("app.example.com".to_string()),
            allowed_hostnames: Vec::new(),
            token_env: Some("FT_FRP_TOKEN".to_string()),
            tls_enable: Some(true),
            scheme: None,
            subdomain: None,
        }
    }

    fn subdomain_profile() -> ResolvedFrp {
        ResolvedFrp {
            mode: FrpMode::Subdomain,
            subdomain_host: Some("apps.example.com".to_string()),
            hostname: Some("mysub-42.apps.example.com".to_string()),
            tls_enable: None,
            subdomain: Some("mysub-42".to_string()),
            ..custom_profile()
        }
    }

    #[test]
    fn renders_custom_domains_with_auth_and_tls() {
        let text =
            render_config(&custom_profile(), &spec(), Some("s3cret".to_string())).expect("render");
        assert!(text.contains("serverAddr = \"frp.example.com\""), "{text}");
        assert!(text.contains("serverPort = 7000"), "{text}");
        assert!(text.contains("method = \"token\""), "{text}");
        assert!(text.contains("token = \"s3cret\""), "{text}");
        assert!(text.contains("enable = true"), "{text}");
        assert!(text.contains("name = \"ft-42-my-site\""), "{text}");
        assert!(text.contains("type = \"http\""), "{text}");
        assert!(text.contains("localIP = \"127.0.0.1\""), "{text}");
        assert!(text.contains("localPort = 8080"), "{text}");
        assert!(
            text.contains("customDomains = [\"app.example.com\"]"),
            "{text}"
        );
        assert!(!text.contains("subdomain ="), "{text}");
        let parsed: toml::Value = toml::from_str(&text).expect("parse rendered toml");
        assert_eq!(
            parsed["proxies"][0]["customDomains"][0].as_str(),
            Some("app.example.com")
        );
        assert_eq!(parsed["auth"]["token"].as_str(), Some("s3cret"));
        assert_eq!(parsed["transport"]["tls"]["enable"].as_bool(), Some(true));
    }

    #[test]
    fn renders_subdomain_without_auth_or_tls() {
        let text = render_config(&subdomain_profile(), &spec(), None).expect("render");
        assert!(text.contains("subdomain = \"mysub-42\""), "{text}");
        assert!(!text.contains("customDomains"), "{text}");
        assert!(!text.contains("[auth]"), "{text}");
        assert!(!text.contains("transport"), "{text}");
        let parsed: toml::Value = toml::from_str(&text).expect("parse rendered toml");
        assert_eq!(parsed["proxies"][0]["subdomain"].as_str(), Some("mysub-42"));
    }

    #[test]
    fn renders_an_explicit_tls_disable_and_skips_an_empty_token() {
        let mut profile = custom_profile();
        profile.tls_enable = Some(false);
        let text = render_config(&profile, &spec(), Some(String::new())).expect("render");
        assert!(text.contains("enable = false"), "{text}");
        assert!(!text.contains("token ="), "{text}");
    }

    #[test]
    fn escapes_special_token_characters_through_toml() {
        let token = "sec\"ret\\with\nnewline\ttab".to_string();
        let text = render_config(&custom_profile(), &spec(), Some(token.clone())).expect("render");
        assert!(!text.contains("token = \"sec\"ret"), "{text}");
        let parsed: toml::Value = toml::from_str(&text).expect("parse rendered toml");
        assert_eq!(parsed["auth"]["token"].as_str(), Some(token.as_str()));
    }

    #[test]
    fn render_rejects_a_missing_hostname_or_subdomain_label() {
        let mut profile = custom_profile();
        profile.hostname = None;
        assert!(render_config(&profile, &spec(), None).is_err());
        let mut profile = subdomain_profile();
        profile.subdomain = None;
        assert!(render_config(&profile, &spec(), None).is_err());
    }

    #[test]
    fn observe_line_matches_start_proxy_success_only() {
        assert_eq!(
            observe_line(
                "https://app.example.com",
                "[ft-42-my-site] start proxy success"
            ),
            LineVerdict::Ready("https://app.example.com".to_string())
        );
        assert_eq!(
            observe_line("https://app.example.com", "start proxy failed"),
            LineVerdict::Ignore
        );
        assert_eq!(
            observe_line("https://app.example.com", "login to server success"),
            LineVerdict::Ignore
        );
        assert_eq!(observe_line("", "start proxy success"), LineVerdict::Ignore);
    }

    #[cfg(unix)]
    #[test]
    fn write_config_applies_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("frpc.toml");
        write_config(&path, "serverPort = 7000\n").expect("write config");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read config"),
            "serverPort = 7000\n"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_returns_the_config_path_for_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("frpc");
        std::fs::write(&fake, "#!/bin/sh\nexec sleep 30\n").expect("write fake frpc");
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake frpc");
        let mut spec = spec();
        spec.service_dir = dir.path().join("svc");
        let env_guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut profile = custom_profile();
        profile.token_env = Some("FT_FRPC_TEST_SPAWN_TOKEN".to_string());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held until the value is read and removed.
        unsafe { std::env::set_var("FT_FRPC_TEST_SPAWN_TOKEN", "spawn-token-value") };
        let mut prepared = spawn_with(&profile, &spec, &fake).expect("spawn frpc");
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held until the value is read and removed.
        unsafe { std::env::remove_var("FT_FRPC_TEST_SPAWN_TOKEN") };
        drop(env_guard);
        let expected = std::path::absolute(spec.service_dir.join("frpc.toml")).expect("absolute");
        let cleanup = prepared.cleanup_paths.clone();
        let rendered = std::fs::read_to_string(&expected).unwrap_or_default();
        let child = prepared.child.start_kill();
        let _ = prepared.child.wait().await;
        assert!(child.is_ok());
        assert_eq!(cleanup, vec![expected]);
        assert!(
            rendered.contains("customDomains = [\"app.example.com\"]"),
            "{rendered}"
        );
        assert!(
            rendered.contains("token = \"spawn-token-value\""),
            "{rendered}"
        );
    }

    #[test]
    fn spawn_with_token_env_configured_but_unset_fails_without_writing_config() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_FRPC_TEST_TOKEN_UNSET") };
        let dir = tempfile::tempdir().expect("tempdir");
        let mut spec = spec();
        spec.service_dir = dir.path().join("svc");
        let mut profile = custom_profile();
        profile.token_env = Some("FT_FRPC_TEST_TOKEN_UNSET".to_string());
        let err = match spawn_with(&profile, &spec, Path::new("/nonexistent/frpc")) {
            Ok(_) => panic!("configured token_env must fail loudly when unset"),
            Err(e) => e,
        };
        assert!(
            err.to_string()
                .contains("requires environment variable 'FT_FRPC_TEST_TOKEN_UNSET'"),
            "{err}"
        );
        assert!(
            !spec.service_dir.join("frpc.toml").exists(),
            "no frpc config may be written when the token env fails"
        );

        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_FRPC_TEST_TOKEN_UNSET", "   ") };
        let err = match spawn_with(&profile, &spec, Path::new("/nonexistent/frpc")) {
            Ok(_) => panic!("whitespace-only token env must fail loudly"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("requires environment variable"),
            "{err}"
        );
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_FRPC_TEST_TOKEN_UNSET") };
        assert!(!spec.service_dir.join("frpc.toml").exists());
    }
}
