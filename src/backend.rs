use crate::cli::BackendArgs;
use crate::cloudflared;
use crate::config::{
    Config, FrpMode, ProfileConfig, is_valid_dns_label, is_valid_hostname, sanitize_subdomain_label,
};
use crate::error::Result;
use crate::model::{Registry, Service, TunnelBackendKind};
use crate::state::StateDir;
use anyhow::{Context, bail, ensure};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Child;
use tokio::sync::Mutex;

/// Identity and paths for one tunnel spawn, independent of the backend.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TunnelSpec {
    pub service_id: u64,
    pub name: String,
    pub local_port: u16,
    pub service_dir: PathBuf,
    pub tunnel_log: PathBuf,
}

/// Cloudflare named tunnel resolved from its profile.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ResolvedCloudflareNamed {
    pub profile: String,
    pub account_id: String,
    pub zone_id: String,
    pub hostname: String,
    pub allowed_hostnames: Vec<String>,
    pub api_token_env: String,
    pub api_base_url: Option<String>,
    pub cf_tunnel_id: Option<String>,
}

/// Sish tunnel resolved from its profile.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ResolvedSish {
    pub profile: String,
    pub host: String,
    pub ssh_port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub domain: String,
    pub allowed_hostnames: Vec<String>,
    pub subdomain: Option<String>,
    pub hostname: Option<String>,
}

/// Frp tunnel resolved from its profile.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ResolvedFrp {
    pub profile: String,
    pub server_addr: String,
    pub server_port: u16,
    pub mode: FrpMode,
    pub subdomain_host: Option<String>,
    pub hostname: Option<String>,
    pub allowed_hostnames: Vec<String>,
    pub token_env: Option<String>,
    pub tls_enable: Option<bool>,
    pub scheme: Option<String>,
    pub subdomain: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NamedBootstrap {
    pub tunnel_id: String,
    pub zone_id: String,
    pub dns_record_id: Option<String>,
    pub tunnel_token: String,
}

impl std::fmt::Debug for NamedBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NamedBootstrap")
            .field("tunnel_id", &self.tunnel_id)
            .field("zone_id", &self.zone_id)
            .field("dns_record_id", &self.dns_record_id)
            .field("tunnel_token", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn cloudflare_named_args(token_path: &Path, pidfile: &Path) -> Vec<OsString> {
    vec![
        "tunnel".into(),
        "--no-autoupdate".into(),
        "--pidfile".into(),
        pidfile.as_os_str().to_owned(),
        "run".into(),
        "--token-file".into(),
        token_path.as_os_str().to_owned(),
    ]
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).with_context(|| format!("resolving {}", path.display()))
}

pub async fn prepare_named_tunnel(
    state: &StateDir,
    resolved: &ResolvedBackend,
    service_name: &str,
    local_port: u16,
) -> Result<Option<NamedBootstrap>> {
    let ResolvedBackend::CloudflareNamed(p) = resolved else {
        return Ok(None);
    };
    let registry = Registry::load(state)?;
    if let Some(existing) = registry.services.iter().find(|svc| {
        svc.backend == TunnelBackendKind::CloudflareNamed
            && svc
                .hostname
                .as_deref()
                .is_some_and(|host| host.eq_ignore_ascii_case(&p.hostname))
            && svc.status() != crate::model::ServiceStatus::Stale
    }) {
        bail!(
            "hostname '{}' is already claimed by live service '{}'",
            p.hostname,
            existing.name
        );
    }
    if let Some(existing) = registry
        .tunnels
        .iter()
        .find(|tunnel| tunnel.hostname.eq_ignore_ascii_case(&p.hostname))
    {
        bail!(
            "hostname '{}' is already claimed by remote tunnel '{}' ({})",
            p.hostname,
            existing.name,
            existing.cf_tunnel_id
        );
    }
    let api_token = crate::cloudflare_api::api_token_from_env(&p.api_token_env)?;
    let base_url = p
        .api_base_url
        .clone()
        .unwrap_or_else(|| crate::cloudflare_api::DEFAULT_API_BASE_URL.to_string());
    let tunnel_name = format!("ft-{service_name}-{local_port}");
    let out = crate::cloudflare_api::bootstrap_tunnel_async(
        base_url,
        api_token,
        p.account_id.clone(),
        p.zone_id.clone(),
        tunnel_name,
        p.hostname.clone(),
        local_port,
    )
    .await?;
    Ok(Some(NamedBootstrap {
        tunnel_id: out.tunnel_id,
        zone_id: p.zone_id.clone(),
        dns_record_id: out.dns_record_id,
        tunnel_token: out.tunnel_token,
    }))
}

pub(crate) async fn rollback_named_bootstrap(
    resolved: &ResolvedBackend,
    bootstrap: &NamedBootstrap,
) -> bool {
    let ResolvedBackend::CloudflareNamed(p) = resolved else {
        return false;
    };
    let api_token = match crate::cloudflare_api::api_token_from_env(&p.api_token_env) {
        Ok(token) => token,
        Err(e) => {
            tracing::warn!(%e, tunnel_id = %bootstrap.tunnel_id, "cannot roll back Cloudflare tunnel");
            return false;
        }
    };
    let base_url = p
        .api_base_url
        .clone()
        .unwrap_or_else(|| crate::cloudflare_api::DEFAULT_API_BASE_URL.to_string());
    match crate::cloudflare_api::delete_tunnel_async(
        base_url,
        api_token,
        p.account_id.clone(),
        Some(p.zone_id.clone()),
        bootstrap.dns_record_id.as_deref().map(ToOwned::to_owned),
        bootstrap.tunnel_id.clone(),
    )
    .await
    {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(%e, tunnel_id = %bootstrap.tunnel_id, "failed to roll back Cloudflare tunnel");
            false
        }
    }
}

fn apply_rollback_ledger_decision(
    reg: &mut Registry,
    name: &str,
    resolved: &ResolvedBackend,
    bootstrap: &NamedBootstrap,
    deleted: bool,
) -> bool {
    let remove_files = !reg.services.iter().any(|svc| {
        svc.name == name && svc.cf_tunnel_id.as_deref() != Some(bootstrap.tunnel_id.as_str())
    });
    if deleted {
        reg.tunnels
            .retain(|tunnel| tunnel.cf_tunnel_id != bootstrap.tunnel_id);
    } else if !reg
        .tunnels
        .iter()
        .any(|tunnel| tunnel.cf_tunnel_id == bootstrap.tunnel_id)
        && let ResolvedBackend::CloudflareNamed(p) = resolved
    {
        reg.upsert_remote_tunnel(crate::model::RemoteTunnel {
            name: name.to_string(),
            profile: p.profile.clone(),
            hostname: p.hostname.clone(),
            cf_tunnel_id: bootstrap.tunnel_id.clone(),
            cf_zone_id: bootstrap.zone_id.clone(),
            cf_dns_record_id: bootstrap.dns_record_id.clone(),
        });
    }
    remove_files
}

pub(crate) async fn cleanup_failed_named_bootstrap(
    state: &StateDir,
    name: &str,
    resolved: &ResolvedBackend,
    bootstrap: &NamedBootstrap,
) {
    let deleted = rollback_named_bootstrap(resolved, bootstrap).await;
    let mut remove_files = true;
    let _ = Registry::update(state, |reg| {
        remove_files = apply_rollback_ledger_decision(reg, name, resolved, bootstrap, deleted);
    });
    if remove_files {
        let _ = std::fs::remove_file(state.cloudflare_token_path(name));
        let _ = std::fs::remove_file(state.cloudflare_pidfile_path(name));
    }
    if !deleted {
        println!(
            "Note: remote Cloudflare tunnel {} could not be deleted; run 'ft tunnel delete {}' to remove it.",
            bootstrap.tunnel_id, bootstrap.tunnel_id
        );
    }
}

#[cfg(test)]
mod cfboot_rollback_ledger_tests {
    use super::*;

    fn cfboot_resolved() -> ResolvedBackend {
        ResolvedBackend::CloudflareNamed(ResolvedCloudflareNamed {
            profile: "work".to_string(),
            account_id: "acc1".to_string(),
            zone_id: "zone1".to_string(),
            hostname: "app.example.com".to_string(),
            allowed_hostnames: Vec::new(),
            api_token_env: "FT_CLOUDFLARE_TOKEN".to_string(),
            api_base_url: None,
            cf_tunnel_id: None,
        })
    }

    fn cfboot_bootstrap() -> NamedBootstrap {
        NamedBootstrap {
            tunnel_id: "tid-1".to_string(),
            zone_id: "zone1".to_string(),
            dns_record_id: Some("dns-1".to_string()),
            tunnel_token: "secret".to_string(),
        }
    }

    fn cfboot_service(name: &str, tunnel_id: Option<&str>) -> Service {
        Service {
            id: 1,
            name: name.to_string(),
            kind: crate::model::ServiceKind::Proxy,
            dir: None,
            port: 3000,
            local_url: "http://127.0.0.1:3000".to_string(),
            public_url: None,
            worker_pid: 0,
            tunnel_pid: None,
            command_pid: None,
            static_flags: crate::model::StaticFlags::default(),
            created_at: crate::model::now_utc(),
            state_dir: PathBuf::from("/tmp/state"),
            foreground: false,
            backend: TunnelBackendKind::CloudflareNamed,
            profile: Some("work".to_string()),
            hostname: Some("app.example.com".to_string()),
            subdomain: None,
            cf_tunnel_id: tunnel_id.map(str::to_string),
            cf_zone_id: Some("zone1".to_string()),
            cf_dns_record_id: Some("dns-1".to_string()),
        }
    }

    #[test]
    fn failed_rollback_inserts_a_ledger_row_when_none_was_reserved() {
        let mut reg = Registry::default();
        let remove_files = apply_rollback_ledger_decision(
            &mut reg,
            "app",
            &cfboot_resolved(),
            &cfboot_bootstrap(),
            false,
        );
        assert!(remove_files);
        assert_eq!(reg.tunnels.len(), 1);
        let row = &reg.tunnels[0];
        assert_eq!(row.name, "app");
        assert_eq!(row.profile, "work");
        assert_eq!(row.hostname, "app.example.com");
        assert_eq!(row.cf_tunnel_id, "tid-1");
        assert_eq!(row.cf_zone_id, "zone1");
        assert_eq!(row.cf_dns_record_id.as_deref(), Some("dns-1"));
    }

    #[test]
    fn failed_rollback_keeps_the_existing_row_for_the_same_tunnel() {
        let mut reg = Registry::default();
        reg.tunnels.push(crate::model::RemoteTunnel {
            name: "app".to_string(),
            profile: "work".to_string(),
            hostname: "app.example.com".to_string(),
            cf_tunnel_id: "tid-1".to_string(),
            cf_zone_id: "zone-old".to_string(),
            cf_dns_record_id: Some("dns-old".to_string()),
        });
        let remove_files = apply_rollback_ledger_decision(
            &mut reg,
            "app",
            &cfboot_resolved(),
            &cfboot_bootstrap(),
            false,
        );
        assert!(remove_files);
        assert_eq!(reg.tunnels.len(), 1);
        assert_eq!(reg.tunnels[0].cf_zone_id, "zone-old");
        assert_eq!(reg.tunnels[0].cf_dns_record_id.as_deref(), Some("dns-old"));
    }

    #[test]
    fn successful_rollback_removes_only_the_matching_row() {
        let mut reg = Registry::default();
        for tunnel_id in ["tid-1", "tid-2"] {
            reg.tunnels.push(crate::model::RemoteTunnel {
                name: "app".to_string(),
                profile: "work".to_string(),
                hostname: "app.example.com".to_string(),
                cf_tunnel_id: tunnel_id.to_string(),
                cf_zone_id: "zone1".to_string(),
                cf_dns_record_id: Some("dns-1".to_string()),
            });
        }
        let remove_files = apply_rollback_ledger_decision(
            &mut reg,
            "app",
            &cfboot_resolved(),
            &cfboot_bootstrap(),
            true,
        );
        assert!(remove_files);
        let ids: Vec<&str> = reg
            .tunnels
            .iter()
            .map(|tunnel| tunnel.cf_tunnel_id.as_str())
            .collect();
        assert_eq!(ids, ["tid-2"]);
    }

    #[test]
    fn failed_rollback_keeps_files_owned_by_a_newer_same_name_service() {
        let mut reg = Registry::default();
        reg.services.push(cfboot_service("app", Some("tid-2")));
        let remove_files = apply_rollback_ledger_decision(
            &mut reg,
            "app",
            &cfboot_resolved(),
            &cfboot_bootstrap(),
            false,
        );
        assert!(!remove_files);
        assert_eq!(reg.tunnels.len(), 1);
        assert_eq!(reg.tunnels[0].cf_tunnel_id, "tid-1");
    }
}

pub(crate) fn write_cloudflare_token(state: &StateDir, name: &str, token: &str) -> Result<PathBuf> {
    let token = token.trim();
    ensure!(
        !token.is_empty(),
        "Cloudflare tunnel token must not be empty"
    );
    state.ensure_service_dir(name)?;
    let path = state.cloudflare_token_path(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    crate::fsutil::apply_private_mode(&mut opts);
    let mut file = opts
        .open(&path)
        .with_context(|| format!("writing Cloudflare tunnel token {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    file.write_all(token.as_bytes())
        .with_context(|| format!("writing Cloudflare tunnel token {}", path.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("writing Cloudflare tunnel token {}", path.display()))?;
    Ok(path)
}

/// A backend with its operator configuration fully resolved.
#[derive(Debug, Clone)]
pub enum ResolvedBackend {
    CloudflareQuick,
    CloudflareNamed(ResolvedCloudflareNamed),
    Sish(ResolvedSish),
    Frp(ResolvedFrp),
}

impl ResolvedBackend {
    pub fn kind(&self) -> TunnelBackendKind {
        match self {
            ResolvedBackend::CloudflareQuick => TunnelBackendKind::CloudflareQuick,
            ResolvedBackend::CloudflareNamed(_) => TunnelBackendKind::CloudflareNamed,
            ResolvedBackend::Sish(_) => TunnelBackendKind::Sish,
            ResolvedBackend::Frp(_) => TunnelBackendKind::Frp,
        }
    }

    pub fn profile(&self) -> Option<&str> {
        match self {
            ResolvedBackend::CloudflareQuick => None,
            ResolvedBackend::CloudflareNamed(p) => Some(&p.profile),
            ResolvedBackend::Sish(p) => Some(&p.profile),
            ResolvedBackend::Frp(p) => Some(&p.profile),
        }
    }

    pub fn hostname(&self) -> Option<&str> {
        match self {
            ResolvedBackend::CloudflareQuick => None,
            ResolvedBackend::CloudflareNamed(p) => Some(&p.hostname),
            ResolvedBackend::Sish(p) => p.hostname.as_deref(),
            ResolvedBackend::Frp(p) => p.hostname.as_deref(),
        }
    }

    pub fn subdomain(&self) -> Option<&str> {
        match self {
            ResolvedBackend::CloudflareQuick | ResolvedBackend::CloudflareNamed(_) => None,
            ResolvedBackend::Sish(p) => p.subdomain.as_deref(),
            ResolvedBackend::Frp(p) => p.subdomain.as_deref(),
        }
    }

    pub fn ensure_installed(&self) -> Result<PathBuf> {
        match self {
            ResolvedBackend::CloudflareQuick | ResolvedBackend::CloudflareNamed(_) => {
                cloudflared::ensure_installed()
            }
            ResolvedBackend::Sish(_) => crate::sish::ensure_installed(),
            ResolvedBackend::Frp(_) => crate::frp::ensure_installed(),
        }
    }

    pub fn observe_line(&self, line: &str) -> LineVerdict {
        match self {
            ResolvedBackend::CloudflareQuick => match cloudflared::extract_url(line) {
                Some(url) => LineVerdict::Ready(url),
                None => LineVerdict::Ignore,
            },
            ResolvedBackend::CloudflareNamed(p) => {
                if line.contains("Registered tunnel connection") {
                    LineVerdict::Ready(format!("https://{}", p.hostname))
                } else {
                    LineVerdict::Ignore
                }
            }
            ResolvedBackend::Sish(p) => match p.hostname.as_deref() {
                Some(host) => crate::sish::observe_line(host, line),
                None => LineVerdict::Ignore,
            },
            ResolvedBackend::Frp(_) => match self.public_url() {
                Some(url) => crate::frp::observe_line(&url, line),
                None => LineVerdict::Ignore,
            },
        }
    }

    pub fn public_url(&self) -> Option<String> {
        match self {
            ResolvedBackend::CloudflareQuick | ResolvedBackend::CloudflareNamed(_) => None,
            ResolvedBackend::Sish(p) => p.hostname.as_ref().map(|h| format!("https://{h}")),
            ResolvedBackend::Frp(p) => p.hostname.as_ref().map(|h| {
                let scheme = p
                    .scheme
                    .as_deref()
                    .filter(|s| matches!(*s, "http" | "https"))
                    .unwrap_or("https");
                format!("{scheme}://{h}")
            }),
        }
    }

    pub fn spawn(&self, spec: &TunnelSpec) -> Result<PreparedTunnel> {
        match self {
            ResolvedBackend::CloudflareQuick => {
                let child = cloudflared::spawn(spec.local_port)?;
                Ok(PreparedTunnel {
                    child,
                    ready_url: None,
                    pidfile: None,
                    cleanup_paths: Vec::new(),
                })
            }
            ResolvedBackend::CloudflareNamed(p) => {
                let token_path = spec.service_dir.join("cloudflare-token");
                ensure!(
                    token_path.exists(),
                    "Cloudflare tunnel token file {} not found; refusing to spawn cloudflared without it",
                    token_path.display()
                );
                let pidfile = spec.service_dir.join("cloudflared.pid");
                let _ = std::fs::remove_file(&pidfile);
                let abs_token = absolute_path(&token_path)?;
                let abs_pidfile = absolute_path(&pidfile)?;
                let cloudflared = cloudflared::ensure_installed()?;
                let mut cmd = tokio::process::Command::new(cloudflared);
                cmd.args(cloudflare_named_args(&abs_token, &abs_pidfile))
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                #[cfg(target_os = "linux")]
                unsafe {
                    // SAFETY: parent_death_signal only issues prctl/getppid syscalls, allocates
                    // no heap, and returns Err on failure so exec is refused rather than spawned without it.
                    cmd.pre_exec(crate::proc::parent_death_signal);
                }
                let child = cmd
                    .spawn()
                    .context("failed to spawn cloudflared tunnel process")?;
                Ok(PreparedTunnel {
                    child,
                    ready_url: Some(format!("https://{}", p.hostname)),
                    pidfile: Some(abs_pidfile.clone()),
                    cleanup_paths: vec![abs_pidfile],
                })
            }
            ResolvedBackend::Sish(s) => crate::sish::spawn(s, spec),
            ResolvedBackend::Frp(f) => crate::frp::spawn(f, spec),
        }
    }
}

/// Per-line verdict from a backend's output stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineVerdict {
    Ignore,
    Ready(String),
}

/// Where a tunnel stream's lines go besides the tunnel log.
#[derive(Debug, Clone)]
pub enum DrainSink {
    LogOnly,
    LogAndPrint { name: String, local_port: u16 },
}

/// A spawned tunnel child plus its readiness and cleanup state.
pub struct PreparedTunnel {
    pub child: Child,
    pub ready_url: Option<String>,
    pub pidfile: Option<PathBuf>,
    pub cleanup_paths: Vec<PathBuf>,
}

/// A live tunnel: the child plus every task draining or watching it.
pub struct TunnelSession {
    pub child: Child,
    pub tunnel_pid: Option<u32>,
    #[allow(dead_code)]
    pub ready_url: Option<String>,
    drain_tasks: Vec<tokio::task::JoinHandle<()>>,
    closing: Arc<AtomicBool>,
    cleanup_paths: Vec<PathBuf>,
}

impl TunnelSession {
    pub async fn shutdown(&mut self, signal_child: bool) {
        self.closing.store(true, Ordering::Release);
        if signal_child {
            cloudflared::shutdown(self.tunnel_pid, &mut self.child).await;
        }
        for mut task in self.drain_tasks.drain(..) {
            if tokio::time::timeout(std::time::Duration::from_millis(250), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        for path in self.cleanup_paths.drain(..) {
            let _ = tokio::fs::remove_file(&path).await;
        }
    }
}

fn parse_backend_kind(value: &str) -> Result<TunnelBackendKind> {
    match value {
        "cloudflare-quick" => Ok(TunnelBackendKind::CloudflareQuick),
        "cloudflare-named" => Ok(TunnelBackendKind::CloudflareNamed),
        "sish" => Ok(TunnelBackendKind::Sish),
        "frp" => Ok(TunnelBackendKind::Frp),
        other => bail!("unknown backend '{other}'"),
    }
}

fn required_profile(profile: Option<&str>, kind: TunnelBackendKind) -> Result<&str> {
    match profile {
        Some(p) if !p.is_empty() => Ok(p),
        _ => bail!("--profile is required for backend '{}'", kind.as_str()),
    }
}

fn lookup_profile<'a>(
    config: &'a Config,
    name: &str,
    kind: TunnelBackendKind,
) -> Result<&'a ProfileConfig> {
    let Some(found) = config.profiles.get(name) else {
        bail!("profile '{name}' is not defined in the config file");
    };
    if found.kind() != kind {
        bail!(
            "profile '{name}' is a '{}' profile, not '{}'",
            found.kind().as_str(),
            kind.as_str()
        );
    }
    Ok(found)
}

pub fn resolve_backend(
    args: &BackendArgs,
    config: &Config,
    name: &str,
    service_id: u64,
) -> Result<ResolvedBackend> {
    let (kind, effective_profile) = if let Some(k) = &args.backend {
        (*k, args.profile.as_deref())
    } else if let Some(p) = args.profile.as_deref().filter(|p| !p.is_empty()) {
        let Some(found) = config.profiles.get(p) else {
            bail!("profile '{p}' is not defined in the config file");
        };
        (found.kind(), Some(p))
    } else if let Some(s) = &config.default_backend {
        match config.profiles.get(s) {
            Some(found) => (found.kind(), Some(s.as_str())),
            None => (parse_backend_kind(s)?, None),
        }
    } else {
        (TunnelBackendKind::CloudflareQuick, None)
    };
    match kind {
        TunnelBackendKind::CloudflareQuick => Ok(ResolvedBackend::CloudflareQuick),
        TunnelBackendKind::CloudflareNamed => {
            let profile = required_profile(effective_profile, kind)?;
            let ProfileConfig::CloudflareNamed(p) = lookup_profile(config, profile, kind)? else {
                bail!("profile '{profile}' is not a cloudflare-named profile");
            };
            let hostname = args.hostname.clone().unwrap_or_else(|| p.hostname.clone());
            ensure!(
                is_valid_hostname(&hostname),
                "hostname '{hostname}' is not a valid hostname"
            );
            ensure!(
                config.anchor_allows_hostname(profile, kind, &hostname),
                "hostname '{hostname}' is not anchored by profile '{profile}'"
            );
            Ok(ResolvedBackend::CloudflareNamed(ResolvedCloudflareNamed {
                profile: profile.to_string(),
                account_id: p.account_id.clone(),
                zone_id: p.zone_id.clone(),
                hostname,
                allowed_hostnames: p.allowed_hostnames.clone(),
                api_token_env: p.api_token_env.clone(),
                api_base_url: p.api_base_url.clone(),
                cf_tunnel_id: None,
            }))
        }
        TunnelBackendKind::Sish => {
            let profile = required_profile(effective_profile, kind)?;
            let ProfileConfig::Sish(p) = lookup_profile(config, profile, kind)? else {
                bail!("profile '{profile}' is not a sish profile");
            };
            let subdomain = args
                .subdomain
                .clone()
                .unwrap_or_else(|| sanitize_subdomain_label(name, service_id));
            ensure!(
                !subdomain.bytes().any(|b| b.is_ascii_uppercase()),
                "subdomain '{subdomain}' must be lowercase"
            );
            ensure!(
                is_valid_dns_label(&subdomain),
                "subdomain '{subdomain}' is not a valid DNS label"
            );
            let hostname = format!("{subdomain}.{}", p.domain);
            ensure!(
                is_valid_hostname(&hostname),
                "hostname '{hostname}' is not a valid hostname"
            );
            if let Some(candidate) = args.hostname.as_deref() {
                ensure!(
                    is_valid_hostname(&candidate.to_ascii_lowercase()),
                    "hostname '{candidate}' is not a valid hostname"
                );
                ensure!(
                    candidate.eq_ignore_ascii_case(&hostname),
                    "hostname '{candidate}' does not match sish hostname '{hostname}' for profile '{profile}'; pass --subdomain <label> to choose the subdomain label"
                );
            }
            ensure!(
                config.anchor_allows_hostname(profile, kind, &hostname),
                "hostname '{hostname}' is not anchored by profile '{profile}'"
            );
            Ok(ResolvedBackend::Sish(ResolvedSish {
                profile: profile.to_string(),
                host: p.host.clone(),
                ssh_port: p.ssh_port,
                user: p.user.clone(),
                identity_file: p.identity_file.clone(),
                domain: p.domain.clone(),
                allowed_hostnames: p.allowed_hostnames.clone(),
                subdomain: Some(subdomain),
                hostname: Some(hostname),
            }))
        }
        TunnelBackendKind::Frp => {
            let profile = required_profile(effective_profile, kind)?;
            let ProfileConfig::Frp(p) = lookup_profile(config, profile, kind)? else {
                bail!("profile '{profile}' is not an frp profile");
            };
            if let Some(scheme) = p.scheme.as_deref() {
                ensure!(
                    matches!(scheme, "http" | "https"),
                    "frp profile '{profile}' scheme '{scheme}' must be 'http' or 'https'"
                );
            }
            let (subdomain, hostname) = match p.mode {
                FrpMode::Subdomain => {
                    let label = args
                        .subdomain
                        .clone()
                        .unwrap_or_else(|| sanitize_subdomain_label(name, service_id));
                    ensure!(
                        !label.bytes().any(|b| b.is_ascii_uppercase()),
                        "subdomain '{label}' must be lowercase"
                    );
                    ensure!(
                        is_valid_dns_label(&label),
                        "subdomain '{label}' is not a valid DNS label"
                    );
                    let subdomain_host = p
                        .subdomain_host
                        .as_deref()
                        .filter(|host| !host.is_empty())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "frp profile '{profile}' in subdomain mode requires subdomain_host; set subdomain_host in the profile"
                            )
                        })?;
                    ensure!(
                        is_valid_hostname(subdomain_host),
                        "subdomain_host '{subdomain_host}' is not a valid hostname"
                    );
                    let constructed = format!("{label}.{subdomain_host}");
                    ensure!(
                        is_valid_hostname(&constructed),
                        "hostname '{constructed}' is not a valid hostname"
                    );
                    for candidate in [args.hostname.as_deref(), p.hostname.as_deref()] {
                        let Some(candidate) = candidate else {
                            continue;
                        };
                        ensure!(
                            is_valid_hostname(&candidate.to_ascii_lowercase()),
                            "hostname '{candidate}' is not a valid hostname"
                        );
                        ensure!(
                            candidate.eq_ignore_ascii_case(&constructed),
                            "hostname '{candidate}' does not match frp subdomain hostname '{constructed}' for profile '{profile}'; pass --subdomain <label> to choose the subdomain label"
                        );
                    }
                    (Some(label), constructed)
                }
                FrpMode::CustomDomains => {
                    if let Some(label) = args.subdomain.as_deref() {
                        bail!(
                            "--subdomain '{label}' does not apply to frp profile '{profile}' in custom-domains mode; remove --subdomain and set hostname instead"
                        );
                    }
                    let hostname = args.hostname.clone().or_else(|| p.hostname.clone()).ok_or_else(|| {
                        anyhow::anyhow!(
                            "frp profile '{profile}' cannot derive a public hostname; set hostname/subdomain_host or pass --hostname"
                        )
                    })?;
                    (None, hostname)
                }
            };
            ensure!(
                is_valid_hostname(&hostname),
                "hostname '{hostname}' is not a valid hostname"
            );
            ensure!(
                config.anchor_allows_hostname(profile, kind, &hostname),
                "hostname '{hostname}' is not anchored by profile '{profile}'"
            );
            Ok(ResolvedBackend::Frp(ResolvedFrp {
                profile: profile.to_string(),
                server_addr: p.server_addr.clone(),
                server_port: p.server_port,
                mode: p.mode,
                subdomain_host: p.subdomain_host.clone(),
                hostname: Some(hostname),
                allowed_hostnames: p.allowed_hostnames.clone(),
                token_env: p.token_env.clone(),
                tls_enable: p.tls_enable,
                scheme: p.scheme.clone(),
                subdomain,
            }))
        }
    }
}

pub fn resolve_from_service(svc: &Service, config: &Config) -> Result<ResolvedBackend> {
    let subdomain = match svc.profile.as_deref() {
        Some(profile) if svc.backend == TunnelBackendKind::Frp => {
            match config.profiles.get(profile) {
                Some(ProfileConfig::Frp(p)) if p.mode == FrpMode::CustomDomains => None,
                _ => svc.subdomain.clone(),
            }
        }
        _ => svc.subdomain.clone(),
    };
    let args = BackendArgs {
        backend: Some(svc.backend),
        profile: svc.profile.clone(),
        hostname: svc.hostname.clone(),
        subdomain,
    };
    let mut resolved = resolve_backend(&args, config, &svc.name, svc.id)?;
    if let ResolvedBackend::CloudflareNamed(named) = &mut resolved {
        named.cf_tunnel_id = svc.cf_tunnel_id.clone();
    }
    Ok(resolved)
}

pub(crate) fn publish_url(
    state: &StateDir,
    id: u64,
    name: &str,
    url: String,
    tunnel_pid: Option<u32>,
) -> Result<()> {
    Registry::update(state, move |reg| {
        if let Some(svc) = reg.find_mut(&id.to_string()) {
            svc.public_url = Some(url);
            if svc.tunnel_pid.is_none() {
                svc.tunnel_pid = tunnel_pid;
            }
        } else {
            tracing::warn!("service id={id} ({name}) vanished before URL could be recorded");
        }
    })
}

pub(crate) fn record_tunnel_pid(state: &StateDir, id: u64, tunnel_pid: Option<u32>) {
    let Some(pid) = tunnel_pid else {
        return;
    };
    if let Err(e) = Registry::update(state, |reg| {
        if let Some(svc) = reg.find_mut(&id.to_string()) {
            svc.tunnel_pid = Some(pid);
        }
    }) {
        tracing::warn!(%e, id, tunnel_pid = pid, "failed to record tunnel pid");
    }
}

fn announce(url: &str, sink: &DrainSink) {
    match sink {
        DrainSink::LogOnly => tracing::info!(%url, "discovered tunnel URL"),
        DrainSink::LogAndPrint { name, local_port } => {
            println!();
            println!("Started {name}");
            println!();
            println!("Local:   http://127.0.0.1:{local_port}");
            println!("Public:  {url}");
            println!();
        }
    }
}

fn publish_once(
    state: &StateDir,
    spec: &TunnelSpec,
    found: &Arc<AtomicBool>,
    closing: &Arc<AtomicBool>,
    sink: &DrainSink,
    url: String,
    tunnel_pid: Option<u32>,
) -> bool {
    if closing.load(Ordering::Acquire) || found.load(Ordering::Acquire) {
        return false;
    }
    if found
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    if closing.load(Ordering::Acquire) {
        found.store(false, Ordering::Release);
        return false;
    }
    match publish_url(state, spec.service_id, &spec.name, url.clone(), tunnel_pid) {
        Ok(()) => {
            announce(&url, sink);
            true
        }
        Err(e) => {
            tracing::error!(%e, "failed to record tunnel URL");
            found.store(false, Ordering::Release);
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_stream<R>(
    reader: BufReader<R>,
    backend: ResolvedBackend,
    sink: DrainSink,
    state: StateDir,
    spec: TunnelSpec,
    found: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
    tunnel_pid: Option<u32>,
    log_writer: Arc<Mutex<tokio::fs::File>>,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = reader.lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                if matches!(sink, DrainSink::LogAndPrint { .. }) {
                    println!("{line}");
                }
                {
                    let mut f = log_writer.lock().await;
                    let _ = f.write_all(format!("{line}\n").as_bytes()).await;
                    let _ = f.flush().await;
                }
                if !found.load(Ordering::Acquire)
                    && let LineVerdict::Ready(url) = backend.observe_line(&line)
                {
                    publish_once(&state, &spec, &found, &closing, &sink, url, tunnel_pid);
                }
            }
            Ok(None) => break,
            Err(e) => {
                if matches!(sink, DrainSink::LogOnly) {
                    tracing::warn!(%e, "error reading tunnel output stream");
                }
                break;
            }
        }
    }
}

pub async fn spawn_and_drain(
    state: &StateDir,
    backend: &ResolvedBackend,
    spec: &TunnelSpec,
    sink: DrainSink,
) -> Result<TunnelSession> {
    let prepared = backend.spawn(spec)?;
    let mut child = prepared.child;
    let tunnel_pid = child.id();

    let log_writer = match crate::fsutil::open_private_append_async(&spec.tunnel_log).await {
        Ok(f) => Arc::new(Mutex::new(f)),
        Err(e) => {
            cloudflared::shutdown(tunnel_pid, &mut child).await;
            for path in &prepared.cleanup_paths {
                let _ = std::fs::remove_file(path);
            }
            return Err(e)
                .with_context(|| format!("opening tunnel log {}", spec.tunnel_log.display()));
        }
    };

    let found = Arc::new(AtomicBool::new(false));
    let closing = Arc::new(AtomicBool::new(false));
    let mut drain_tasks = Vec::new();
    if let Some(out) = child.stdout.take() {
        drain_tasks.push(tokio::spawn(drain_stream(
            BufReader::new(out),
            backend.clone(),
            sink.clone(),
            state.clone(),
            spec.clone(),
            found.clone(),
            closing.clone(),
            tunnel_pid,
            log_writer.clone(),
        )));
    }
    if let Some(err) = child.stderr.take() {
        drain_tasks.push(tokio::spawn(drain_stream(
            BufReader::new(err),
            backend.clone(),
            sink.clone(),
            state.clone(),
            spec.clone(),
            found.clone(),
            closing.clone(),
            tunnel_pid,
            log_writer.clone(),
        )));
    }

    if prepared.pidfile.is_none()
        && let Some(ready_url) = &prepared.ready_url
    {
        publish_once(
            state,
            spec,
            &found,
            &closing,
            &sink,
            ready_url.clone(),
            tunnel_pid,
        );
    }

    Ok(TunnelSession {
        child,
        tunnel_pid,
        ready_url: prepared.ready_url,
        drain_tasks,
        closing,
        cleanup_paths: prepared.cleanup_paths,
    })
}

pub fn cloudflare_agent() -> ureq::Agent {
    let provider: Arc<rustls::crypto::CryptoProvider> = Arc::new(rustls_rustcrypto::provider());
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .timeout_connect(Some(std::time::Duration::from_secs(30)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(provider)
                .build(),
        )
        .build()
        .new_agent()
}

pub fn is_allowed_public_url(svc: &Service, config: &Config) -> Result<()> {
    let Some(url) = svc.public_url.as_deref() else {
        bail!("service '{}' has no public URL yet", svc.name);
    };
    if svc.backend == TunnelBackendKind::CloudflareQuick {
        ensure!(
            cloudflared::is_tunnel_url(url),
            "service '{}' has a malformed public URL (expected https://*.trycloudflare.com)",
            svc.name
        );
        return Ok(());
    }
    let Some(profile) = svc.profile.as_deref() else {
        bail!("service '{}' has no backend profile recorded", svc.name);
    };
    let Some(hostname) = svc.hostname.as_deref() else {
        bail!("service '{}' has no hostname recorded", svc.name);
    };
    ensure!(
        is_valid_hostname(hostname),
        "service '{}' has a malformed public URL (expected https://{hostname})",
        svc.name
    );
    ensure!(
        config.anchor_allows_hostname(profile, svc.backend, hostname),
        "service '{}' public URL is not anchored by profile '{profile}' in the config file",
        svc.name
    );
    let scheme = if svc.backend == TunnelBackendKind::Frp {
        match config.profiles.get(profile) {
            Some(ProfileConfig::Frp(p)) => p.scheme.clone().unwrap_or_else(|| "https".to_string()),
            _ => "https".to_string(),
        }
    } else {
        "https".to_string()
    };
    ensure!(
        matches!(scheme.as_str(), "http" | "https"),
        "service '{}' has a malformed public URL (unsupported scheme '{scheme}')",
        svc.name
    );
    ensure!(
        url == format!("{scheme}://{hostname}"),
        "service '{}' has a malformed public URL (expected {scheme}://{hostname})",
        svc.name
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServiceKind, StaticFlags};
    use chrono::TimeZone;

    fn service(
        backend: TunnelBackendKind,
        profile: Option<&str>,
        hostname: Option<&str>,
        public_url: Option<&str>,
    ) -> Service {
        Service {
            id: 1,
            name: "svc".to_string(),
            kind: ServiceKind::Proxy,
            dir: None,
            port: 3000,
            local_url: "http://127.0.0.1:3000".to_string(),
            public_url: public_url.map(str::to_string),
            worker_pid: 1,
            tunnel_pid: None,
            command_pid: None,
            static_flags: StaticFlags::default(),
            created_at: chrono::Utc.timestamp_opt(0, 0).unwrap(),
            state_dir: PathBuf::from("/tmp/state"),
            foreground: false,
            backend,
            profile: profile.map(str::to_string),
            hostname: hostname.map(str::to_string),
            subdomain: None,
            cf_tunnel_id: None,
            cf_zone_id: None,
            cf_dns_record_id: None,
        }
    }

    fn named_config() -> Config {
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            "work".to_string(),
            ProfileConfig::CloudflareNamed(crate::config::CloudflareNamedProfile {
                account_id: "acc".to_string(),
                zone_id: "zone".to_string(),
                hostname: "app.example.com".to_string(),
                allowed_hostnames: Vec::new(),
                api_token_env: "FT_CLOUDFLARE_TOKEN".to_string(),
                api_base_url: None,
            }),
        );
        profiles.insert(
            "home".to_string(),
            ProfileConfig::Sish(crate::config::SishProfile {
                host: "sish.example.com".to_string(),
                ssh_port: None,
                user: None,
                identity_file: None,
                domain: "t.example.com".to_string(),
                allowed_hostnames: Vec::new(),
            }),
        );
        Config {
            default_backend: None,
            profiles,
        }
    }

    fn readiness_state() -> (tempfile::TempDir, StateDir) {
        let tmp = tempfile::tempdir().expect("state dir");
        let state = StateDir::new_at(tmp.path().to_path_buf());
        state.ensure().expect("ensure state dir");
        Registry::update(&state, |reg| {
            reg.services.push(service(
                TunnelBackendKind::CloudflareQuick,
                None,
                None,
                None,
            ));
        })
        .expect("seed");
        (tmp, state)
    }

    fn readiness_spec(state: &StateDir) -> TunnelSpec {
        TunnelSpec {
            service_id: 1,
            name: "svc".to_string(),
            local_port: 3000,
            service_dir: state.service_dir("svc"),
            tunnel_log: state.tunnel_log("svc"),
        }
    }

    fn published_url(state: &StateDir) -> Option<String> {
        Registry::load(state)
            .expect("load registry")
            .find("1")
            .and_then(|svc| svc.public_url.clone())
    }

    fn named_backend_for_readiness() -> ResolvedBackend {
        ResolvedBackend::CloudflareNamed(ResolvedCloudflareNamed {
            profile: "work".to_string(),
            account_id: "acc".to_string(),
            zone_id: "zone".to_string(),
            hostname: "app.example.com".to_string(),
            allowed_hostnames: Vec::new(),
            api_token_env: "FT_CLOUDFLARE_TOKEN".to_string(),
            api_base_url: None,
            cf_tunnel_id: Some("tid".to_string()),
        })
    }

    async fn readiness_log_writer(state: &StateDir) -> Arc<Mutex<tokio::fs::File>> {
        state.ensure_service_dir("svc").expect("service dir");
        let log = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(state.tunnel_log("svc"))
            .await
            .expect("open tunnel log");
        Arc::new(Mutex::new(log))
    }

    #[tokio::test]
    async fn pidfile_presence_alone_does_not_publish_until_registered_line() {
        let (tmp, state) = readiness_state();
        let spec = readiness_spec(&state);
        let log_writer = readiness_log_writer(&state).await;
        let pidfile = tmp.path().join("cloudflared.pid");
        std::fs::write(&pidfile, "4242\n").expect("write pidfile");
        assert!(
            pidfile.exists(),
            "the pidfile is present before registration"
        );
        assert_eq!(
            published_url(&state),
            None,
            "pidfile presence alone must not publish a URL"
        );
        let found = Arc::new(AtomicBool::new(false));
        let closing = Arc::new(AtomicBool::new(false));
        drain_stream(
            BufReader::new(std::io::Cursor::new(
                b"INF Registered tunnel connection connIndex=0\nINF Registered tunnel connection connIndex=1\n".to_vec(),
            )),
            named_backend_for_readiness(),
            DrainSink::LogOnly,
            state.clone(),
            spec.clone(),
            found.clone(),
            closing.clone(),
            Some(4242),
            log_writer,
        )
        .await;
        assert!(
            found.load(Ordering::Acquire),
            "the Registered line must publish"
        );
        assert_eq!(
            published_url(&state).as_deref(),
            Some("https://app.example.com")
        );
        assert!(
            !publish_once(
                &state,
                &spec,
                &found,
                &closing,
                &DrainSink::LogOnly,
                "https://other.example.com".to_string(),
                Some(4242),
            ),
            "a second publish must not replace the first"
        );
        assert_eq!(
            published_url(&state).as_deref(),
            Some("https://app.example.com"),
            "the Registered line publishes exactly once"
        );
    }

    #[tokio::test]
    async fn failed_publish_does_not_latch_so_later_attempt_publishes() {
        let (_tmp, state) = readiness_state();
        let spec = readiness_spec(&state);
        let valid = std::fs::read(state.registry_path()).expect("read seeded registry");
        let _ = std::fs::remove_file(state.registry_path().with_extension("json.bak"));
        std::fs::write(state.registry_path(), b"not-json").expect("corrupt registry");
        let found = Arc::new(AtomicBool::new(false));
        let closing = Arc::new(AtomicBool::new(false));
        assert!(
            !publish_once(
                &state,
                &spec,
                &found,
                &closing,
                &DrainSink::LogOnly,
                "https://app.example.com".to_string(),
                Some(4242),
            ),
            "a failed registry write must not publish"
        );
        assert!(
            !found.load(Ordering::Acquire),
            "a failed registry write must not latch the publish"
        );
        std::fs::write(state.registry_path(), &valid).expect("restore registry");
        assert!(
            publish_once(
                &state,
                &spec,
                &found,
                &closing,
                &DrainSink::LogOnly,
                "https://app.example.com".to_string(),
                Some(4242),
            ),
            "a later attempt must publish after a failed write"
        );
        assert!(found.load(Ordering::Acquire));
        assert_eq!(
            published_url(&state).as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            Registry::load(&state)
                .expect("load registry")
                .find("1")
                .expect("entry present")
                .tunnel_pid,
            Some(4242)
        );
    }

    #[test]
    fn quick_url_gate_accepts_tunnel_urls_and_rejects_spoofs() {
        let cfg = Config::default();
        let ok = service(
            TunnelBackendKind::CloudflareQuick,
            None,
            None,
            Some("https://x.trycloudflare.com"),
        );
        assert!(is_allowed_public_url(&ok, &cfg).is_ok());
        let spoof = service(
            TunnelBackendKind::CloudflareQuick,
            None,
            None,
            Some("https://evil.example.com"),
        );
        let err = is_allowed_public_url(&spoof, &cfg).expect_err("spoof must fail");
        assert!(
            err.to_string()
                .contains("expected https://*.trycloudflare.com"),
            "{err}"
        );
    }

    #[test]
    fn named_url_gate_requires_the_config_anchor() {
        let cfg = named_config();
        let ok = service(
            TunnelBackendKind::CloudflareNamed,
            Some("work"),
            Some("app.example.com"),
            Some("https://app.example.com"),
        );
        assert!(is_allowed_public_url(&ok, &cfg).is_ok());
        let tampered = service(
            TunnelBackendKind::CloudflareNamed,
            Some("work"),
            Some("evil.example.com"),
            Some("https://evil.example.com"),
        );
        assert!(is_allowed_public_url(&tampered, &cfg).is_err());
        let missing = service(
            TunnelBackendKind::CloudflareNamed,
            Some("absent"),
            Some("app.example.com"),
            Some("https://app.example.com"),
        );
        assert!(is_allowed_public_url(&missing, &cfg).is_err());
    }

    #[test]
    fn sish_url_gate_requires_a_single_label_under_the_domain() {
        let cfg = named_config();
        let ok = service(
            TunnelBackendKind::Sish,
            Some("home"),
            Some("api.t.example.com"),
            Some("https://api.t.example.com"),
        );
        assert!(is_allowed_public_url(&ok, &cfg).is_ok());
        let deep = service(
            TunnelBackendKind::Sish,
            Some("home"),
            Some("a.b.t.example.com"),
            Some("https://a.b.t.example.com"),
        );
        assert!(is_allowed_public_url(&deep, &cfg).is_err());
    }

    #[test]
    fn cloudflare_agent_builds_without_network() {
        let _agent = cloudflare_agent();
    }

    #[test]
    fn resolve_defaults_to_quick_without_a_profile() {
        let args = BackendArgs::default();
        let resolved = resolve_backend(&args, &Config::default(), "svc", 1).expect("resolve quick");
        assert_eq!(resolved.kind(), TunnelBackendKind::CloudflareQuick);
        assert_eq!(resolved.profile(), None);
    }

    #[test]
    fn resolve_sish_builds_the_public_hostname() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Sish),
            profile: Some("home".to_string()),
            hostname: None,
            subdomain: Some("api".to_string()),
        };
        let resolved = resolve_backend(&args, &cfg, "svc", 1).expect("resolve sish");
        assert_eq!(resolved.hostname(), Some("api.t.example.com"));
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("https://api.t.example.com")
        );
    }

    #[test]
    fn resolve_profile_without_backend_uses_the_profile_kind() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: None,
            profile: Some("home".to_string()),
            hostname: None,
            subdomain: Some("api".to_string()),
        };
        let resolved = resolve_backend(&args, &cfg, "svc", 1).expect("resolve sish via profile");
        assert_eq!(resolved.kind(), TunnelBackendKind::Sish);
        assert_eq!(resolved.profile(), Some("home"));
        assert_eq!(resolved.hostname(), Some("api.t.example.com"));
    }

    #[test]
    fn resolve_default_backend_naming_a_profile_uses_that_profile() {
        let mut cfg = named_config();
        cfg.default_backend = Some("work".to_string());
        let args = BackendArgs::default();
        let resolved =
            resolve_backend(&args, &cfg, "svc", 1).expect("resolve named via default profile");
        assert_eq!(resolved.kind(), TunnelBackendKind::CloudflareNamed);
        assert_eq!(resolved.profile(), Some("work"));
        assert_eq!(resolved.hostname(), Some("app.example.com"));
    }

    fn frp_config() -> Config {
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            "frd".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::CustomDomains,
                subdomain_host: None,
                hostname: Some("app.example.com".to_string()),
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        profiles.insert(
            "bad".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::CustomDomains,
                subdomain_host: None,
                hostname: None,
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        Config {
            default_backend: None,
            profiles,
        }
    }

    #[test]
    fn cloudflare_named_args_put_pidfile_before_run_and_token_file_after_run() {
        let args = cloudflare_named_args(Path::new("/tmp/tok"), Path::new("/tmp/pid"));
        let got: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            got,
            vec![
                "tunnel",
                "--no-autoupdate",
                "--pidfile",
                "/tmp/pid",
                "run",
                "--token-file",
                "/tmp/tok"
            ]
        );
        let pidfile = got.iter().position(|a| a == "--pidfile").expect("pidfile");
        let run = got.iter().position(|a| a == "run").expect("run");
        let token_file = got
            .iter()
            .position(|a| a == "--token-file")
            .expect("token-file");
        assert!(pidfile < run, "pidfile must precede run: {got:?}");
        assert!(token_file > run, "token-file must follow run: {got:?}");
    }

    #[test]
    fn named_debug_redacts_the_tunnel_token() {
        let bootstrap = NamedBootstrap {
            tunnel_id: "tid".to_string(),
            zone_id: "zone".to_string(),
            dns_record_id: Some("dns".to_string()),
            tunnel_token: "super-secret-token".to_string(),
        };
        let rendered = format!("{bootstrap:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[test]
    fn resolve_frp_without_a_derivable_hostname_fails() {
        let cfg = frp_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("bad".to_string()),
            hostname: None,
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("frp without a hostname must fail at resolution");
        assert!(
            err.to_string().contains("cannot derive a public hostname"),
            "{err}"
        );
    }

    #[test]
    fn resolve_named_rejects_an_unanchored_hostname_override() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::CloudflareNamed),
            profile: Some("work".to_string()),
            hostname: Some("evil.example.com".to_string()),
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("unanchored named hostname must fail at resolution");
        assert!(err.to_string().contains("not anchored"), "{err}");
    }

    #[test]
    fn resolve_frp_rejects_an_unanchored_hostname_override() {
        let cfg = frp_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd".to_string()),
            hostname: Some("other.example.com".to_string()),
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("unanchored frp hostname must fail at resolution");
        assert!(err.to_string().contains("not anchored"), "{err}");
    }

    fn frp_subdomain_config() -> Config {
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            "frd-sub".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::Subdomain,
                subdomain_host: Some("apps.example.com".to_string()),
                hostname: None,
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        profiles.insert(
            "frd-sub-no-host".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::Subdomain,
                subdomain_host: None,
                hostname: Some("app.example.com".to_string()),
                allowed_hostnames: vec!["app.example.com".to_string()],
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        profiles.insert(
            "frd-sub-single-label".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::Subdomain,
                subdomain_host: Some("apps".to_string()),
                hostname: None,
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        profiles.insert(
            "frd-sub-profile-host".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::Subdomain,
                subdomain_host: Some("apps.example.com".to_string()),
                hostname: Some("api.apps.example.com".to_string()),
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: None,
            }),
        );
        profiles.insert(
            "frd-scheme-js".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::CustomDomains,
                subdomain_host: None,
                hostname: Some("app.example.com".to_string()),
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: Some("javascript".to_string()),
            }),
        );
        profiles.insert(
            "frd-scheme-http".to_string(),
            ProfileConfig::Frp(crate::config::FrpProfile {
                server_addr: "frp.example.com".to_string(),
                server_port: 7000,
                mode: FrpMode::CustomDomains,
                subdomain_host: None,
                hostname: Some("app.example.com".to_string()),
                allowed_hostnames: Vec::new(),
                token_env: None,
                tls_enable: None,
                scheme: Some("http".to_string()),
            }),
        );
        Config {
            default_backend: None,
            profiles,
        }
    }

    #[test]
    fn resolve_frp_subdomain_rejects_a_mismatched_hostname_override() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub".to_string()),
            hostname: Some("api.apps.example.com".to_string()),
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "site", 1)
            .expect_err("a mismatched subdomain hostname must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("api.apps.example.com"), "{err}");
        assert!(message.contains("site-1.apps.example.com"), "{err}");
        assert!(message.contains("--subdomain"), "{err}");
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub".to_string()),
            hostname: Some("other.example.com".to_string()),
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "site", 1)
            .expect_err("an unrelated subdomain hostname must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("other.example.com"), "{err}");
        assert!(message.contains("site-1.apps.example.com"), "{err}");
        assert!(message.contains("--subdomain"), "{err}");
    }

    #[test]
    fn resolve_frp_subdomain_accepts_a_hostname_matching_the_constructed_hostname() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub".to_string()),
            hostname: Some("site-1.apps.example.com".to_string()),
            subdomain: None,
        };
        let resolved = resolve_backend(&args, &cfg, "site", 1).expect("matching hostname");
        assert_eq!(resolved.hostname(), Some("site-1.apps.example.com"));
        assert_eq!(resolved.subdomain(), Some("site-1"));
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("https://site-1.apps.example.com")
        );
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub".to_string()),
            hostname: Some("SITE-1.APPS.EXAMPLE.COM".to_string()),
            subdomain: None,
        };
        let resolved = resolve_backend(&args, &cfg, "site", 1).expect("case-insensitive match");
        assert_eq!(resolved.hostname(), Some("site-1.apps.example.com"));
    }

    #[test]
    fn resolve_frp_subdomain_rejects_a_mismatched_profile_hostname() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub-profile-host".to_string()),
            hostname: None,
            subdomain: Some("site-1".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "site", 1)
            .expect_err("a mismatched profile hostname must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("api.apps.example.com"), "{err}");
        assert!(message.contains("site-1.apps.example.com"), "{err}");
        assert!(message.contains("--subdomain"), "{err}");
    }

    #[test]
    fn resolve_frp_subdomain_requires_subdomain_host() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub-no-host".to_string()),
            hostname: None,
            subdomain: Some("site-1".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "site", 1)
            .expect_err("subdomain mode without subdomain_host must fail at resolution");
        assert!(err.to_string().contains("subdomain_host"), "{err}");
    }

    #[test]
    fn resolve_frp_subdomain_rejects_a_single_label_subdomain_host() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub-single-label".to_string()),
            hostname: None,
            subdomain: Some("site-1".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "site", 1)
            .expect_err("a single-label subdomain_host must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("subdomain_host"), "{err}");
        assert!(message.contains("not a valid hostname"), "{err}");
    }

    #[test]
    fn resolve_frp_custom_domains_rejects_subdomain() {
        let cfg = frp_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd".to_string()),
            hostname: None,
            subdomain: Some("x".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("--subdomain must fail in custom-domains mode");
        let message = err.to_string();
        assert!(message.contains("--subdomain"), "{err}");
        assert!(message.contains("custom-domains"), "{err}");
        assert!(message.contains("'x'"), "{err}");
    }

    #[test]
    fn resolve_sish_rejects_a_mismatched_hostname_argument() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Sish),
            profile: Some("home".to_string()),
            hostname: Some("other.example.com".to_string()),
            subdomain: Some("api".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("a mismatched sish hostname must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("other.example.com"), "{err}");
        assert!(message.contains("api.t.example.com"), "{err}");
        assert!(message.contains("--subdomain"), "{err}");
    }

    #[test]
    fn resolve_sish_accepts_a_hostname_matching_the_constructed_hostname() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Sish),
            profile: Some("home".to_string()),
            hostname: Some("api.t.example.com".to_string()),
            subdomain: Some("api".to_string()),
        };
        let resolved = resolve_backend(&args, &cfg, "svc", 1).expect("matching sish hostname");
        assert_eq!(resolved.hostname(), Some("api.t.example.com"));
        assert_eq!(resolved.subdomain(), Some("api"));
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("https://api.t.example.com")
        );
    }

    #[test]
    fn resolve_subdomain_rejects_uppercase_labels() {
        let cfg = named_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Sish),
            profile: Some("home".to_string()),
            hostname: None,
            subdomain: Some("API".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("an uppercase sish label must fail at resolution");
        assert!(err.to_string().contains("lowercase"), "{err}");
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-sub".to_string()),
            hostname: None,
            subdomain: Some("API".to_string()),
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("an uppercase frp label must fail at resolution");
        assert!(err.to_string().contains("lowercase"), "{err}");
    }

    #[test]
    fn resolve_frp_rejects_an_unsupported_scheme() {
        let cfg = frp_subdomain_config();
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-scheme-js".to_string()),
            hostname: None,
            subdomain: None,
        };
        let err = resolve_backend(&args, &cfg, "svc", 1)
            .expect_err("a javascript frp scheme must fail at resolution");
        let message = err.to_string();
        assert!(message.contains("javascript"), "{err}");
        assert!(message.contains("http"), "{err}");
        let args = BackendArgs {
            backend: Some(TunnelBackendKind::Frp),
            profile: Some("frd-scheme-http".to_string()),
            hostname: None,
            subdomain: None,
        };
        let resolved = resolve_backend(&args, &cfg, "svc", 1).expect("http scheme resolves");
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("http://app.example.com")
        );
    }

    #[test]
    fn frp_public_url_never_emits_an_unsupported_scheme() {
        let mut profile = ResolvedFrp {
            profile: "frd-scheme-js".to_string(),
            server_addr: "frp.example.com".to_string(),
            server_port: 7000,
            mode: FrpMode::CustomDomains,
            subdomain_host: None,
            hostname: Some("app.example.com".to_string()),
            allowed_hostnames: Vec::new(),
            token_env: None,
            tls_enable: None,
            scheme: Some("javascript".to_string()),
            subdomain: None,
        };
        let resolved = ResolvedBackend::Frp(profile.clone());
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("https://app.example.com")
        );
        profile.scheme = Some("http".to_string());
        let resolved = ResolvedBackend::Frp(profile);
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("http://app.example.com")
        );
    }

    #[test]
    fn is_allowed_public_url_rejects_an_unsupported_frp_scheme_even_when_the_url_matches() {
        let cfg = frp_subdomain_config();
        let svc = service(
            TunnelBackendKind::Frp,
            Some("frd-scheme-js"),
            Some("app.example.com"),
            Some("javascript://app.example.com"),
        );
        let err = is_allowed_public_url(&svc, &cfg)
            .expect_err("a javascript scheme must never be an allowed public URL");
        assert!(err.to_string().contains("javascript"), "{err}");
        let svc = service(
            TunnelBackendKind::Frp,
            Some("frd-scheme-http"),
            Some("app.example.com"),
            Some("http://app.example.com"),
        );
        assert!(is_allowed_public_url(&svc, &cfg).is_ok());
    }

    #[test]
    fn resolve_from_service_round_trips_recorded_services() {
        let cfg = frp_subdomain_config();
        let mut svc = service(
            TunnelBackendKind::Frp,
            Some("frd-sub"),
            Some("site-1.apps.example.com"),
            Some("https://site-1.apps.example.com"),
        );
        svc.subdomain = Some("site-1".to_string());
        let resolved = resolve_from_service(&svc, &cfg).expect("recorded frp subdomain service");
        assert_eq!(resolved.hostname(), Some("site-1.apps.example.com"));
        assert_eq!(resolved.subdomain(), Some("site-1"));
        assert_eq!(
            resolved.public_url().as_deref(),
            Some("https://site-1.apps.example.com")
        );
        let cfg = frp_config();
        let svc = service(
            TunnelBackendKind::Frp,
            Some("frd"),
            Some("app.example.com"),
            Some("https://app.example.com"),
        );
        let resolved =
            resolve_from_service(&svc, &cfg).expect("recorded frp custom-domains service");
        assert_eq!(resolved.hostname(), Some("app.example.com"));
        assert_eq!(resolved.subdomain(), None);
        let cfg = named_config();
        let mut svc = service(
            TunnelBackendKind::Sish,
            Some("home"),
            Some("api.t.example.com"),
            Some("https://api.t.example.com"),
        );
        svc.subdomain = Some("api".to_string());
        let resolved = resolve_from_service(&svc, &cfg).expect("recorded sish service");
        assert_eq!(resolved.hostname(), Some("api.t.example.com"));
        assert_eq!(resolved.subdomain(), Some("api"));
    }

    #[test]
    fn resolve_from_service_drops_a_legacy_custom_domains_subdomain() {
        let cfg = frp_config();
        let mut svc = service(
            TunnelBackendKind::Frp,
            Some("frd"),
            Some("app.example.com"),
            Some("https://app.example.com"),
        );
        svc.subdomain = Some("legacy".to_string());
        let resolved = resolve_from_service(&svc, &cfg)
            .expect("a legacy custom-domains row must still re-resolve");
        assert_eq!(resolved.hostname(), Some("app.example.com"));
        assert_eq!(resolved.subdomain(), None);
    }
}
