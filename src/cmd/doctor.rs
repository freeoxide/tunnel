use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::PROBE_TIMEOUT;
use crate::config::{Config, FrpMode, FrpProfile, ProfileConfig, SishProfile, is_valid_hostname};
use crate::error::Result;
use crate::model::{Registry, Service, ServiceKind, ServiceStatus, TunnelBackendKind};
use crate::output;
use crate::proc;
use crate::state::StateDir;

/// Severity of one check's outcome; the per-line vocabulary is exactly
/// `ok`/`warn`/`fail` — a `Note` renders as `ok` (informational, no finding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    /// Informational, not a problem — e.g. a fresh pid-0 reservation inside
    /// the start-grace window; renders as `ok`, counted separately.
    Note,
    /// A problem that does not break serving right now (a stale entry, a
    /// missing state dir, an absent `cloudflared`).
    Warn,
    /// A problem that breaks the tunnel right now (a live proxy whose
    /// upstream port has nothing listening — every request 502s).
    Fail,
}

impl CheckStatus {
    /// The leading status word of a check line.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Ok | CheckStatus::Note => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        }
    }

    /// True for the two severities that count towards the summary's problem
    /// tally.
    pub fn is_problem(self) -> bool {
        matches!(self, CheckStatus::Warn | CheckStatus::Fail)
    }
}

/// The result of one diagnostic check, rendered as a single line by
/// [`output::print_doctor`].
#[derive(Debug)]
pub struct Check {
    /// What was checked (`cloudflared`, `registry`, `worker <name>`, …).
    pub name: String,
    pub status: CheckStatus,
    /// Human-readable one-line result (the line's payload after the colon).
    pub detail: String,
    /// Remediation printed on an indented `hint:` line after a problem.
    /// Only ever set on problem severities; `None` means "nothing to do".
    pub hint: Option<String>,
}

pub async fn run() -> Result<()> {
    let state = StateDir::new()?;

    let mut checks = vec![cloudflared_check()];
    let (config, config_ok) = match Config::load_default() {
        Ok(config) => (config, true),
        Err(e) => {
            checks.push(Check {
                name: "config".to_string(),
                status: CheckStatus::Warn,
                detail: format!("cannot be loaded ({e})"),
                hint: Some("fix or remove the config file named in the detail".to_string()),
            });
            (Config::default(), false)
        }
    };

    let services = match Registry::load(&state) {
        Ok(reg) => {
            let probes: Vec<_> = reg
                .services
                .iter()
                .cloned()
                .map(|svc| tokio::spawn(probe_service(svc)))
                .collect();
            for (svc, probe) in reg.services.iter().zip(probes) {
                let (status, origin, command) = match probe.await {
                    Ok(triple) => triple,
                    Err(_) => (svc.status(), None, None),
                };
                checks.extend(service_checks(svc, status, origin, command));
            }
            reg.services
        }
        Err(e) => {
            checks.push(Check {
                name: "registry".to_string(),
                status: CheckStatus::Fail,
                detail: format!("cannot be loaded ({e})"),
                hint: Some(format!(
                    "repair or remove {} — with it unreadable, every registry-backed \
                     command is blocked",
                    state.registry_path().display()
                )),
            });
            Vec::new()
        }
    };

    if config_ok {
        checks.extend(cloudflare_named_checks(&config, &services));
    }
    checks.extend(sish_and_frp_checks(&config, &services));

    output::print_doctor(&checks);
    Ok(())
}

async fn probe_service(svc: Service) -> (ServiceStatus, Option<bool>, Option<CommandProbe>) {
    let status = svc.status();
    let worker_alive = match status {
        ServiceStatus::Running => true,
        ServiceStatus::Starting => svc.worker_pid != 0,
        ServiceStatus::Stale => false,
    };
    let origin = if worker_alive {
        Some(origin_alive_async(svc.port).await)
    } else {
        None
    };
    (status, origin, command_probe(&svc).await)
}

fn cloudflared_check() -> Check {
    match toride_runner::discovery::find_binary("cloudflared") {
        Ok(path) => Check {
            name: "cloudflared".to_string(),
            status: CheckStatus::Ok,
            detail: format!("found at {}", path.display()),
            hint: None,
        },
        Err(_) => Check {
            name: "cloudflared".to_string(),
            status: CheckStatus::Warn,
            detail: "not found on PATH".to_string(),
            hint: Some(
                "install it from https://developers.cloudflare.com/cloudflare-one/\
                 connections/connect-networks/downloads/ (macOS: brew install \
                 cloudflared, Windows: winget install Cloudflare.cloudflared)"
                    .to_string(),
            ),
        },
    }
}

fn env_token_is_set(env_name: &str) -> bool {
    std::env::var(env_name).is_ok_and(|value| !value.trim().is_empty())
}

pub(crate) fn cloudflare_named_checks(config: &Config, services: &[Service]) -> Vec<Check> {
    let named_services: Vec<&Service> = services
        .iter()
        .filter(|svc| svc.backend == TunnelBackendKind::CloudflareNamed)
        .collect();
    let default_profile = config.default_backend.as_deref().filter(|value| {
        matches!(
            config.profiles.get(*value),
            Some(ProfileConfig::CloudflareNamed(_))
        )
    });
    let default_is_named_kind = config.default_backend.as_deref() == Some("cloudflare-named");
    if named_services.is_empty() && default_profile.is_none() && !default_is_named_kind {
        return Vec::new();
    }
    let mut checks = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    for svc in &named_services {
        if let Some(profile) = &svc.profile
            && !profiles.contains(profile)
        {
            profiles.push(profile.clone());
        }
    }
    if let Some(profile) = default_profile
        && !profiles.iter().any(|existing| existing == profile)
    {
        profiles.push(profile.to_string());
    }
    if profiles.is_empty() {
        checks.push(Check {
            name: "cloudflare-named".to_string(),
            status: CheckStatus::Warn,
            detail: "default backend is cloudflare-named but no profile is named".to_string(),
            hint: Some(
                "pass --profile <name> naming a cloudflare-named profile in the config file"
                    .to_string(),
            ),
        });
        return checks;
    }
    for profile_name in &profiles {
        match config.profiles.get(profile_name) {
            None => checks.push(Check {
                name: format!("cloudflare-named {profile_name}"),
                status: CheckStatus::Warn,
                detail: format!(
                    "profile '{profile_name}' is not defined in the config file"
                ),
                hint: Some(format!(
                    "add a [profiles.{profile_name}] cloudflare-named profile to the config file"
                )),
            }),
            Some(ProfileConfig::CloudflareNamed(profile)) => {
                let token_set = env_token_is_set(&profile.api_token_env);
                if token_set {
                    checks.push(Check {
                        name: format!("cloudflare-named {profile_name}"),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "profile '{profile_name}' exists; environment variable {} is set",
                            profile.api_token_env
                        ),
                        hint: None,
                    });
                } else {
                    checks.push(Check {
                        name: format!("cloudflare-named {profile_name}"),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "profile '{profile_name}' exists; environment variable {} is not set",
                            profile.api_token_env
                        ),
                        hint: Some(format!(
                            "set {} to a Cloudflare API token with Cloudflare Tunnel and Zone DNS edit permissions",
                            profile.api_token_env
                        )),
                    });
                }
            }
            Some(other) => checks.push(Check {
                name: format!("cloudflare-named {profile_name}"),
                status: CheckStatus::Warn,
                detail: format!(
                    "profile '{profile_name}' is a '{}' profile, not cloudflare-named",
                    other.kind().as_str()
                ),
                hint: Some(format!(
                    "point profile '{profile_name}' at a cloudflare-named profile in the config file"
                )),
            }),
        }
    }
    for svc in &named_services {
        let anchored = match (&svc.profile, &svc.hostname) {
            (Some(profile), Some(hostname)) => {
                config.anchor_allows_hostname(profile, TunnelBackendKind::CloudflareNamed, hostname)
            }
            _ => false,
        };
        if anchored {
            checks.push(Check {
                name: format!("cloudflare-named {}", svc.name),
                status: CheckStatus::Ok,
                detail: format!(
                    "service '{}' hostname {} is anchored by profile '{}'",
                    svc.name,
                    svc.hostname.as_deref().unwrap_or_default(),
                    svc.profile.as_deref().unwrap_or_default()
                ),
                hint: None,
            });
        } else {
            checks.push(Check {
                name: format!("cloudflare-named {}", svc.name),
                status: CheckStatus::Warn,
                detail: format!(
                    "service '{}' hostname '{}' is not anchored by its config profile",
                    svc.name,
                    svc.hostname.as_deref().unwrap_or("(none)")
                ),
                hint: Some(format!(
                    "align the hostname or allowed_hostnames of profile '{}' in the config file with service '{}'",
                    svc.profile.as_deref().unwrap_or("(none)"),
                    svc.name
                )),
            });
        }
    }
    checks
}

fn named_binary_check(name: &str, hint: &str) -> Check {
    match toride_runner::discovery::find_binary(name) {
        Ok(path) => Check {
            name: name.to_string(),
            status: CheckStatus::Ok,
            detail: format!("found at {}", path.display()),
            hint: None,
        },
        Err(_) => Check {
            name: name.to_string(),
            status: CheckStatus::Warn,
            detail: "not found on PATH".to_string(),
            hint: Some(hint.to_string()),
        },
    }
}

fn invalid_ssh_field(value: &str) -> bool {
    value.is_empty()
        || value.starts_with('-')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn sish_profile_problem(profile: &SishProfile) -> Option<String> {
    if invalid_ssh_field(&profile.host) {
        return Some("host is empty or invalid".to_string());
    }
    if profile.user.as_deref().is_some_and(invalid_ssh_field) {
        return Some("user is empty or invalid".to_string());
    }
    if !is_valid_hostname(&profile.domain) {
        return Some(format!(
            "domain '{}' is not a valid hostname",
            profile.domain
        ));
    }
    None
}

fn frp_profile_problem(profile: &FrpProfile) -> Option<String> {
    if profile.server_addr.is_empty()
        || profile
            .server_addr
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Some("server_addr is empty or invalid".to_string());
    }
    if let Some(scheme) = profile.scheme.as_deref()
        && scheme != "http"
        && scheme != "https"
    {
        return Some(format!("scheme '{scheme}' is not 'http' or 'https'"));
    }
    match profile.mode {
        FrpMode::CustomDomains => match profile.hostname.as_deref() {
            Some(hostname) if is_valid_hostname(hostname) => None,
            _ => Some("hostname is missing or not a valid hostname".to_string()),
        },
        FrpMode::Subdomain => match profile.subdomain_host.as_deref() {
            Some(host) if is_valid_hostname(host) => None,
            _ => Some("subdomain_host is missing or not a valid hostname".to_string()),
        },
    }
}

fn frp_token_check(profile_name: &str, env_name: &str) -> Check {
    let is_set = env_token_is_set(env_name);
    Check {
        name: format!("frp token_env {profile_name}"),
        status: if is_set {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: if is_set {
            format!("environment variable {env_name} is set")
        } else {
            format!("environment variable {env_name} is not set")
        },
        hint: (!is_set).then(|| {
            format!("set {env_name} in the environment of the ft process that spawns frpc")
        }),
    }
}

fn sish_and_frp_checks(config: &Config, services: &[Service]) -> Vec<Check> {
    let default_kind = match config.default_backend.as_deref() {
        Some("sish") => Some(TunnelBackendKind::Sish),
        Some("frp") => Some(TunnelBackendKind::Frp),
        _ => None,
    };
    let need_sish = default_kind == Some(TunnelBackendKind::Sish)
        || config
            .profiles
            .values()
            .any(|p| p.kind() == TunnelBackendKind::Sish)
        || services
            .iter()
            .any(|s| s.backend == TunnelBackendKind::Sish);
    let need_frp = default_kind == Some(TunnelBackendKind::Frp)
        || config
            .profiles
            .values()
            .any(|p| p.kind() == TunnelBackendKind::Frp)
        || services.iter().any(|s| s.backend == TunnelBackendKind::Frp);
    if !need_sish && !need_frp {
        return Vec::new();
    }
    let mut checks = Vec::new();
    if need_sish {
        checks.push(named_binary_check(
            "ssh",
            "install the OpenSSH client (ssh) to use the sish backend",
        ));
    }
    if need_frp {
        checks.push(named_binary_check(
            "frpc",
            "install frpc from https://github.com/fatedier/frp/releases to use the frp backend",
        ));
    }
    for (name, profile) in &config.profiles {
        match profile {
            ProfileConfig::Sish(p) => {
                let problem = sish_profile_problem(p);
                checks.push(Check {
                    name: format!("sish profile {name}"),
                    status: if problem.is_none() {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Warn
                    },
                    detail: problem
                        .clone()
                        .unwrap_or_else(|| "profile is valid".to_string()),
                    hint: problem.map(|_| format!("fix the '{name}' profile in the config file")),
                });
            }
            ProfileConfig::Frp(p) => {
                let problem = frp_profile_problem(p);
                checks.push(Check {
                    name: format!("frp profile {name}"),
                    status: if problem.is_none() {
                        CheckStatus::Ok
                    } else {
                        CheckStatus::Warn
                    },
                    detail: problem
                        .clone()
                        .unwrap_or_else(|| "profile is valid".to_string()),
                    hint: problem.map(|_| format!("fix the '{name}' profile in the config file")),
                });
                if let Some(env_name) = p.token_env.as_deref() {
                    checks.push(frp_token_check(name, env_name));
                }
            }
            ProfileConfig::CloudflareNamed(_) => {}
        }
    }
    for svc in services {
        let (kind, label) = match svc.backend {
            TunnelBackendKind::Sish => (TunnelBackendKind::Sish, "sish"),
            TunnelBackendKind::Frp => (TunnelBackendKind::Frp, "frp"),
            _ => continue,
        };
        let Some(profile_name) = svc.profile.as_deref() else {
            checks.push(Check {
                name: format!("{label} profile for {}", svc.name),
                status: CheckStatus::Warn,
                detail: "no profile is recorded for this service".to_string(),
                hint: Some(format!(
                    "kill `{}` and start it again with --profile",
                    svc.name
                )),
            });
            continue;
        };
        match config.profiles.get(profile_name) {
            None => checks.push(Check {
                name: format!("{label} profile {profile_name}"),
                status: CheckStatus::Warn,
                detail: format!(
                    "service '{}' references a profile that is not defined in the config file",
                    svc.name
                ),
                hint: Some(format!(
                    "define the '{profile_name}' profile in the config file"
                )),
            }),
            Some(found) if found.kind() != kind => checks.push(Check {
                name: format!("{label} profile {profile_name}"),
                status: CheckStatus::Warn,
                detail: format!(
                    "profile '{profile_name}' is a '{}' profile, not '{}'",
                    found.kind().as_str(),
                    kind.as_str()
                ),
                hint: Some(format!(
                    "fix the '{profile_name}' profile in the config file"
                )),
            }),
            Some(_) => {}
        }
    }
    checks
}
/// True when something accepts connections on `127.0.0.1:port` — shared
/// `pub(crate)` so one probe copy exists. Blocking is fine for its only
/// caller: `cmd/proxy.rs`'s single pre-flight probe.
pub(crate) fn origin_alive(port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::from(Ipv4Addr::LOCALHOST), port);
    std::net::TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok()
}

pub(crate) async fn origin_alive_async(port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::from(Ipv4Addr::LOCALHOST), port);
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

#[derive(Debug, Clone, Copy)]
struct CommandProbe {
    pid: u32,
    alive: bool,
    port_alive: bool,
}

async fn command_probe(svc: &Service) -> Option<CommandProbe> {
    if svc.kind != ServiceKind::Run {
        return None;
    }
    let pid = svc.command_pid.filter(|p| *p != 0)?;
    let port_alive = origin_alive_async(svc.port).await;
    Some(CommandProbe {
        pid,
        alive: proc::process_exists(pid),
        port_alive,
    })
}

fn service_checks(
    svc: &Service,
    status: ServiceStatus,
    origin: Option<bool>,
    command: Option<CommandProbe>,
) -> Vec<Check> {
    let mut checks = Vec::new();

    match (status, svc.worker_pid) {
        (ServiceStatus::Stale, _) => checks.push(Check {
            name: format!("worker {}", svc.name),
            status: CheckStatus::Warn,
            detail: format!("worker process (pid {}) is not running", svc.worker_pid),
            hint: Some(format!(
                "run `ft kill {}` to remove the entry (or `ft sanitize` to clean up \
                 everything dangling)",
                svc.name
            )),
        }),
        (ServiceStatus::Starting, 0) => {
            if svc.start_in_progress() {
                checks.push(Check {
                    name: format!("worker {}", svc.name),
                    status: CheckStatus::Note,
                    detail: "fresh reservation inside the start-grace window — the \
                             worker pid lands momentarily; not an error"
                        .to_string(),
                    hint: None,
                });
            } else {
                checks.push(Check {
                    name: format!("worker {}", svc.name),
                    status: CheckStatus::Warn,
                    detail: "worker pid was never recorded and the start grace has \
                             expired — the reservation was abandoned mid-start"
                        .to_string(),
                    hint: Some("run `ft sanitize` to remove the abandoned reservation".to_string()),
                });
            }
        }
        (ServiceStatus::Starting, _) => checks.push(Check {
            name: format!("worker {}", svc.name),
            status: CheckStatus::Ok,
            detail: format!(
                "worker pid {} is alive; public URL not discovered yet",
                svc.worker_pid
            ),
            hint: None,
        }),
        (ServiceStatus::Running, _) => checks.push(Check {
            name: format!("worker {}", svc.name),
            status: CheckStatus::Ok,
            detail: format!("worker pid {} is running", svc.worker_pid),
            hint: None,
        }),
    }

    if status == ServiceStatus::Stale
        && let Some(probe) = command
        && probe.alive
    {
        let detail = if probe.port_alive {
            format!(
                "tunnel dead, command still running: pid {} is alive and \
                 127.0.0.1:{} still answers — most likely the command \
                 outliving its worker, though the unverified pid could also \
                 be a recycled one",
                probe.pid, svc.port
            )
        } else {
            format!(
                "tunnel dead, command still running: a process exists at \
                 the recorded pid {}, but nothing listens on 127.0.0.1:{} \
                 — either the command survived without serving, or the pid \
                 was recycled by an unrelated process",
                probe.pid, svc.port
            )
        };
        checks.push(Check {
            name: format!("command {}", svc.name),
            status: CheckStatus::Warn,
            detail,
            hint: Some(format!(
                "check what pid {} is and stop it if it is the command; \
                 `ft kill {}` removes the stale entry (the kill cannot \
                 signal the command: the worker that spawned it is gone)",
                probe.pid, svc.name
            )),
        });
    }

    if let Some(alive) = origin {
        if alive {
            checks.push(Check {
                name: format!("origin {}", svc.name),
                status: CheckStatus::Ok,
                detail: format!("127.0.0.1:{} is answering", svc.port),
                hint: None,
            });
        } else {
            match svc.kind {
                ServiceKind::Proxy => checks.push(Check {
                    name: format!("origin {}", svc.name),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "proxying {} but nothing is listening — the tunnel will 502 \
                         every request",
                        svc.port
                    ),
                    hint: Some(format!(
                        "start the upstream server, or stop the service (`ft kill {}` — `ft \
                         sanitize` cleans background dead-upstream tunnels; stop a \
                         foreground one with Ctrl-C in its terminal)",
                        svc.name
                    )),
                }),
                ServiceKind::Run => {
                    let (state, hint) = match command {
                        Some(p) if p.alive => (
                            format!("the command (pid {}) is running but not listening", p.pid),
                            format!(
                                "check the command's output (`ft logs {}`); stop the \
                                 service with `ft kill {}` if it is wedged",
                                svc.name, svc.name
                            ),
                        ),
                        Some(p) => (
                            format!("the command (recorded pid {}) has exited", p.pid),
                            format!(
                                "the worker's monitor should tear the service down \
                                 momentarily; `ft kill {}` removes it if it lingers",
                                svc.name
                            ),
                        ),
                        None => (
                            "no command pid is recorded yet".to_string(),
                            format!("check the command's output (`ft logs {}`)", svc.name),
                        ),
                    };
                    checks.push(Check {
                        name: format!("origin {}", svc.name),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "run: nothing is listening on 127.0.0.1:{} — {}, so \
                             the tunnel will 502 every request",
                            svc.port, state
                        ),
                        hint: Some(hint),
                    });
                }
                ServiceKind::Static | ServiceKind::Hook | ServiceKind::Drop => checks.push(Check {
                    name: format!("origin {}", svc.name),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "worker pid {} is alive but nothing is listening on \
                         127.0.0.1:{} — the built-in server should be; this is an \
                         anomaly",
                        svc.worker_pid, svc.port
                    ),
                    hint: Some(format!(
                        "inspect its logs (`ft logs {}`) or restart it (`ft kill {}`, \
                         then start it again)",
                        svc.name, svc.name
                    )),
                }),
            }
        }
    }

    let state_ok = svc.state_dir.exists();
    checks.push(Check {
        name: format!("state-dir {}", svc.name),
        status: if state_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: if state_ok {
            format!("present at {}", svc.state_dir.display())
        } else {
            format!(
                "missing ({}) — this service's logs cannot be read",
                svc.state_dir.display()
            )
        },
        hint: (!state_ok).then(|| {
            format!(
                "run `ft kill {}` and start the service again to recreate it",
                svc.name
            )
        }),
    });

    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use std::path::PathBuf;

    fn service(kind: ServiceKind) -> Service {
        Service {
            id: 1,
            name: "alpha".to_string(),
            kind,
            dir: (kind == ServiceKind::Static).then(|| PathBuf::from("/tmp/dir")),
            port: 3000,
            local_url: "http://127.0.0.1:3000".to_string(),
            public_url: None,
            worker_pid: 0,
            tunnel_pid: None,
            command_pid: None,
            static_flags: Default::default(),
            created_at: crate::model::now_utc(),
            state_dir: PathBuf::from("/tmp/state"),
            foreground: false,
            backend: Default::default(),
            profile: None,
            hostname: None,
            subdomain: None,
            cf_tunnel_id: None,
            cf_zone_id: None,
            cf_dns_record_id: None,
        }
    }

    fn running_service(kind: ServiceKind) -> Service {
        let mut s = service(kind);
        s.foreground = true;
        s.worker_pid = std::process::id();
        s.public_url = Some("https://x.trycloudflare.com".to_string());
        s
    }

    fn find<'a>(checks: &'a [Check], prefix: &str) -> &'a Check {
        checks
            .iter()
            .find(|c| c.name == prefix)
            .unwrap_or_else(|| panic!("no check named {prefix:?} in {checks:?}"))
    }

    #[test]
    fn origin_alive_accepts_a_live_listener() {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        assert!(origin_alive(port), "a live listener must read as alive");
    }

    #[test]
    fn origin_alive_rejects_a_dead_port() {
        let port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("bind loopback listener");
            let p = listener.local_addr().expect("local addr").port();
            drop(listener);
            p
        };
        assert!(
            !origin_alive(port),
            "a closed port must read as dead (the 502 finding's trigger)"
        );
    }

    #[tokio::test]
    async fn origin_alive_async_accepts_a_live_listener() {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        assert!(
            origin_alive_async(port).await,
            "a live listener reads alive"
        );
    }

    #[tokio::test]
    async fn origin_alive_async_rejects_a_dead_port() {
        let port = {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("bind loopback listener");
            let p = listener.local_addr().expect("local addr").port();
            drop(listener);
            p
        };
        assert!(!origin_alive_async(port).await, "a closed port reads dead");
    }

    #[test]
    fn stale_worker_warns_with_kill_hint_and_skips_the_probe() {
        let svc = service(ServiceKind::Proxy);
        let stale = Service {
            worker_pid: 4_000_000,
            ..svc
        };
        let checks = service_checks(&stale, stale.status(), None, None);
        let worker = find(&checks, "worker alpha");
        assert_eq!(worker.status, CheckStatus::Warn);
        assert!(worker.detail.contains("not running"));
        assert!(
            worker
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft kill alpha"),
            "the hint must name `ft kill alpha`, got: {:?}",
            worker.hint
        );
        assert!(
            worker
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft sanitize"),
            "the general-cleanup hint must name `ft sanitize`, got: {:?}",
            worker.hint
        );
        assert!(
            checks.iter().all(|c| c.name != "origin alpha"),
            "no origin check may accompany a dead worker: {checks:?}"
        );
    }

    #[test]
    fn fresh_pid0_reservation_is_a_note_not_an_error() {
        let svc = service(ServiceKind::Proxy);
        let checks = service_checks(&svc, svc.status(), None, None);
        let worker = find(&checks, "worker alpha");
        assert_eq!(worker.status, CheckStatus::Note);
        assert_eq!(worker.status.as_str(), "ok");
        assert!(worker.hint.is_none(), "a note carries no remediation");
    }

    #[test]
    fn expired_pid0_reservation_warns_with_sanitize_hint() {
        let mut svc = service(ServiceKind::Proxy);
        svc.created_at = crate::model::now_utc()
            - (TimeDelta::from_std(crate::model::START_GRACE).expect("grace fits")
                + TimeDelta::seconds(1));
        let checks = service_checks(&svc, svc.status(), None, None);
        let worker = find(&checks, "worker alpha");
        assert_eq!(worker.status, CheckStatus::Warn);
        assert!(
            worker
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft sanitize"),
            "the hint must name `ft sanitize`, got: {:?}",
            worker.hint
        );
    }

    #[test]
    fn live_proxy_with_dead_origin_fails_with_the_502_wording() {
        let svc = running_service(ServiceKind::Proxy);
        let checks = service_checks(&svc, svc.status(), Some(false), None);
        let origin = find(&checks, "origin alpha");
        assert_eq!(origin.status, CheckStatus::Fail);
        assert!(
            origin
                .detail
                .contains("proxying 3000 but nothing is listening"),
            "expected the fixed dead-upstream wording, got: {}",
            origin.detail
        );
        assert!(origin.detail.contains("502"), "got: {}", origin.detail);
        let hint = origin.hint.as_deref().unwrap_or_default();
        assert!(
            hint.contains("start the upstream server") && hint.contains("ft kill alpha"),
            "unexpected hint: {hint}"
        );
        assert!(
            hint.contains("ft sanitize"),
            "the hint must also name the bulk cleanup, got: {hint}"
        );
        assert_eq!(find(&checks, "worker alpha").status, CheckStatus::Ok);
    }

    #[test]
    fn live_static_with_dead_origin_is_an_anomaly_warn() {
        let svc = running_service(ServiceKind::Static);
        let checks = service_checks(&svc, svc.status(), Some(false), None);
        let origin = find(&checks, "origin alpha");
        assert_eq!(origin.status, CheckStatus::Warn);
        assert!(origin.detail.contains("anomaly"), "got: {}", origin.detail);
        assert!(
            origin
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft logs alpha"),
            "unexpected hint: {:?}",
            origin.hint
        );
    }

    #[test]
    fn live_worker_with_answering_origin_and_state_dir_is_all_ok() {
        let mut svc = running_service(ServiceKind::Proxy);
        let dir = tempfile::tempdir().expect("create temp state dir");
        svc.state_dir = dir.path().to_path_buf();
        let checks = service_checks(&svc, svc.status(), Some(true), None);
        assert!(
            checks
                .iter()
                .all(|c| c.status == CheckStatus::Ok && c.hint.is_none()),
            "a healthy service must be all-ok with no hints: {checks:?}"
        );
        assert!(
            find(&checks, "origin alpha")
                .detail
                .contains("is answering")
        );
    }

    #[test]
    fn missing_state_dir_is_a_minor_warn() {
        let dir = tempfile::tempdir().expect("create temp state dir");
        let mut svc = running_service(ServiceKind::Proxy);
        svc.state_dir = dir.path().join("never-created");
        let checks = service_checks(&svc, svc.status(), Some(true), None);
        let state_dir = find(&checks, "state-dir alpha");
        assert_eq!(state_dir.status, CheckStatus::Warn);
        assert!(
            state_dir.detail.contains("missing"),
            "got: {}",
            state_dir.detail
        );
    }

    fn stale_run(command_pid: Option<u32>) -> Service {
        Service {
            worker_pid: 4_000_000,
            command_pid,
            ..service(ServiceKind::Run)
        }
    }

    #[test]
    fn stale_run_with_a_live_listening_command_flags_the_orphan() {
        let svc = stale_run(Some(4242));
        let checks = service_checks(
            &svc,
            svc.status(),
            None,
            Some(CommandProbe {
                pid: 4242,
                alive: true,
                port_alive: true,
            }),
        );
        let command = find(&checks, "command alpha");
        assert_eq!(command.status, CheckStatus::Warn);
        assert!(
            command
                .detail
                .contains("tunnel dead, command still running"),
            "expected the orphan wording, got: {}",
            command.detail
        );
        assert!(
            command.detail.contains("4242") && command.detail.contains("127.0.0.1:3000"),
            "the finding must name the pid and the port, got: {}",
            command.detail
        );
        assert!(
            !command.detail.contains("an orphaned process"),
            "the detail must not claim orphanhood outright: {}",
            command.detail
        );
        assert!(
            command.detail.contains("recycled"),
            "the detail must keep the recycled-pid reading open, got: {}",
            command.detail
        );
        let hint = command.hint.as_deref().unwrap_or_default();
        assert!(
            hint.contains("4242") && hint.contains("ft kill alpha"),
            "the hint must say how to stop the orphan and clean the entry, got: {hint}"
        );
        assert!(
            hint.contains("if it is the command"),
            "the hint must say to verify the pid first, got: {hint}"
        );
        assert_eq!(find(&checks, "worker alpha").status, CheckStatus::Warn);
        assert!(
            checks.iter().all(|c| c.name != "origin alpha"),
            "no origin check may accompany a dead worker: {checks:?}"
        );
    }

    #[test]
    fn stale_run_with_a_live_but_silent_command_hedges_the_finding() {
        let svc = stale_run(Some(4242));
        let checks = service_checks(
            &svc,
            svc.status(),
            None,
            Some(CommandProbe {
                pid: 4242,
                alive: true,
                port_alive: false,
            }),
        );
        let command = find(&checks, "command alpha");
        assert_eq!(command.status, CheckStatus::Warn);
        assert!(
            command
                .detail
                .contains("tunnel dead, command still running")
                && command.detail.contains("recycled"),
            "expected the hedged orphan wording, got: {}",
            command.detail
        );
        assert!(
            command
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft kill alpha")
                && command
                    .hint
                    .as_deref()
                    .unwrap_or_default()
                    .contains("if it is the command"),
            "the hint must be the shared verify-first cleanup hint, got: {:?}",
            command.hint
        );
    }

    #[test]
    fn stale_run_with_a_dead_command_pid_adds_no_command_finding() {
        let svc = stale_run(Some(4242));
        let checks = service_checks(
            &svc,
            svc.status(),
            None,
            Some(CommandProbe {
                pid: 4242,
                alive: false,
                port_alive: true,
            }),
        );
        assert!(
            checks.iter().all(|c| c.name != "command alpha"),
            "a dead command is not a finding: {checks:?}"
        );
        assert_eq!(find(&checks, "worker alpha").status, CheckStatus::Warn);
    }

    #[test]
    fn stale_run_without_a_recorded_command_pid_has_nothing_to_flag() {
        let svc = stale_run(None);
        let checks = service_checks(&svc, svc.status(), None, None);
        assert!(
            checks.iter().all(|c| c.name != "command alpha"),
            "no command check without a recorded pid: {checks:?}"
        );
    }

    #[test]
    fn live_run_with_dead_origin_and_live_command_names_the_running_pid() {
        let svc = running_service(ServiceKind::Run);
        let checks = service_checks(
            &svc,
            svc.status(),
            Some(false),
            Some(CommandProbe {
                pid: 4242,
                alive: true,
                port_alive: false,
            }),
        );
        let origin = find(&checks, "origin alpha");
        assert_eq!(origin.status, CheckStatus::Fail);
        assert!(
            origin
                .detail
                .contains("the command (pid 4242) is running but not listening")
                && origin.detail.contains("502"),
            "got: {}",
            origin.detail
        );
        assert!(
            origin
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("ft logs alpha"),
            "unexpected hint: {:?}",
            origin.hint
        );
        assert!(
            checks.iter().all(|c| c.name != "command alpha"),
            "a live worker owns its command — no separate command check: {checks:?}"
        );
    }

    #[test]
    fn live_run_with_dead_origin_and_exited_command_says_so() {
        let svc = running_service(ServiceKind::Run);
        let checks = service_checks(
            &svc,
            svc.status(),
            Some(false),
            Some(CommandProbe {
                pid: 4242,
                alive: false,
                port_alive: false,
            }),
        );
        let origin = find(&checks, "origin alpha");
        assert_eq!(origin.status, CheckStatus::Fail);
        assert!(
            origin
                .detail
                .contains("the command (recorded pid 4242) has exited"),
            "got: {}",
            origin.detail
        );
    }

    #[test]
    fn live_run_with_dead_origin_and_no_recorded_pid_says_the_spawn_has_not_landed() {
        let svc = running_service(ServiceKind::Run);
        let checks = service_checks(&svc, svc.status(), Some(false), None);
        let origin = find(&checks, "origin alpha");
        assert_eq!(origin.status, CheckStatus::Fail);
        assert!(
            origin.detail.contains("no command pid is recorded yet"),
            "got: {}",
            origin.detail
        );
    }

    #[test]
    fn healthy_run_service_is_all_ok_and_names_no_command() {
        let mut svc = running_service(ServiceKind::Run);
        let dir = tempfile::tempdir().expect("create temp state dir");
        svc.state_dir = dir.path().to_path_buf();
        let checks = service_checks(
            &svc,
            svc.status(),
            Some(true),
            Some(CommandProbe {
                pid: 4242,
                alive: true,
                port_alive: true,
            }),
        );
        assert!(
            checks
                .iter()
                .all(|c| c.status == CheckStatus::Ok && c.hint.is_none()),
            "a healthy run service must be all-ok with no hints: {checks:?}"
        );
        assert!(
            checks.iter().all(|c| c.name != "command alpha"),
            "no command check on a healthy service: {checks:?}"
        );
    }

    #[test]
    fn hand_edited_run_entry_with_a_dir_is_classified_unchanged() {
        let mut svc = stale_run(Some(4242));
        svc.dir = Some(PathBuf::from("/tmp/hand-edited"));
        let checks = service_checks(
            &svc,
            svc.status(),
            None,
            Some(CommandProbe {
                pid: 4242,
                alive: true,
                port_alive: true,
            }),
        );
        let command = find(&checks, "command alpha");
        assert_eq!(command.status, CheckStatus::Warn);
        assert!(
            command
                .detail
                .contains("tunnel dead, command still running"),
            "got: {}",
            command.detail
        );
    }

    #[tokio::test]
    async fn command_probe_skips_non_run_kinds_unrecorded_and_zero_pids() {
        let mut proxy = service(ServiceKind::Proxy);
        proxy.command_pid = Some(4242);
        assert!(
            command_probe(&proxy).await.is_none(),
            "a proxy has no command child to probe"
        );
        let mut unrecorded = service(ServiceKind::Run);
        unrecorded.command_pid = None;
        assert!(
            command_probe(&unrecorded).await.is_none(),
            "no recorded pid, nothing to probe"
        );
        let mut zero = service(ServiceKind::Run);
        zero.command_pid = Some(0);
        assert!(
            command_probe(&zero).await.is_none(),
            "pid 0 must be refused, not probed against the caller's group"
        );
    }

    #[tokio::test]
    async fn command_probe_reads_real_liveness_and_port_state() {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let mut svc = service(ServiceKind::Run);
        svc.port = port;
        svc.local_url = format!("http://127.0.0.1:{port}");
        svc.command_pid = Some(std::process::id());
        let probe = command_probe(&svc)
            .await
            .expect("a recorded run pid must probe");
        assert!(probe.alive, "the test's own pid must read alive");
        assert!(
            probe.port_alive,
            "the freshly bound listener must read as answering"
        );
        assert_eq!(probe.pid, std::process::id());

        svc.command_pid = Some(4_000_000);
        let probe = command_probe(&svc)
            .await
            .expect("a recorded run pid must probe");
        assert!(!probe.alive, "4_000_000 is outside any real pid namespace");
        assert!(
            probe.port_alive,
            "the port is probed unconditionally, not only for a live pid"
        );
    }

    fn named_doctor_service(hostname: &str) -> Service {
        let mut svc = service(ServiceKind::Static);
        svc.backend = TunnelBackendKind::CloudflareNamed;
        svc.profile = Some("work".to_string());
        svc.hostname = Some(hostname.to_string());
        svc.cf_tunnel_id = Some("tid-1".to_string());
        svc.cf_zone_id = Some("zone1".to_string());
        svc
    }

    fn named_doctor_config(env_name: &str) -> Config {
        let mut profiles = std::collections::BTreeMap::new();
        profiles.insert(
            "work".to_string(),
            ProfileConfig::CloudflareNamed(crate::config::CloudflareNamedProfile {
                account_id: "acc1".to_string(),
                zone_id: "zone1".to_string(),
                hostname: "app.example.com".to_string(),
                allowed_hostnames: Vec::new(),
                api_token_env: env_name.to_string(),
                api_base_url: None,
            }),
        );
        Config {
            default_backend: None,
            profiles,
        }
    }

    #[test]
    fn cloudflare_named_checks_are_silent_without_named_configuration() {
        let checks = cloudflare_named_checks(&Config::default(), &[service(ServiceKind::Static)]);
        assert!(checks.is_empty(), "{checks:?}");
    }

    #[test]
    fn cloudflare_named_checks_warn_when_the_env_var_is_missing() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_NAMED_MISSING_A1") };
        let config = named_doctor_config("FT_DOCTOR_NAMED_MISSING_A1");
        let checks = cloudflare_named_checks(&config, &[named_doctor_service("app.example.com")]);
        assert!(
            checks.iter().any(|check| check.status == CheckStatus::Warn),
            "{checks:?}"
        );
        assert!(
            checks.iter().all(|check| check.status != CheckStatus::Fail),
            "{checks:?}"
        );
        let joined = checks
            .iter()
            .flat_map(|check| std::iter::once(check.detail.as_str()).chain(check.hint.as_deref()))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(joined.contains("FT_DOCTOR_NAMED_MISSING_A1"), "{joined}");
    }

    #[test]
    fn cloudflare_named_checks_never_print_the_env_var_value() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_NAMED_SET_B2", "super-secret-token-value") };
        let config = named_doctor_config("FT_DOCTOR_NAMED_SET_B2");
        let checks = cloudflare_named_checks(&config, &[named_doctor_service("app.example.com")]);
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_NAMED_SET_B2") };
        assert!(
            checks.iter().all(|check| check.status != CheckStatus::Fail),
            "{checks:?}"
        );
        let joined = checks
            .iter()
            .flat_map(|check| std::iter::once(check.detail.as_str()).chain(check.hint.as_deref()))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(joined.contains("FT_DOCTOR_NAMED_SET_B2"), "{joined}");
        assert!(!joined.contains("super-secret-token-value"), "{joined}");
    }

    #[test]
    fn cloudflare_named_checks_warn_on_an_unanchored_service_hostname() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_NAMED_MISSING_A1") };
        let config = named_doctor_config("FT_DOCTOR_NAMED_MISSING_A1");
        let checks = cloudflare_named_checks(&config, &[named_doctor_service("evil.example.com")]);
        assert!(
            checks.iter().any(|check| {
                check.status == CheckStatus::Warn && check.detail.contains("not anchored")
            }),
            "{checks:?}"
        );
    }

    #[test]
    fn cloudflare_named_checks_emit_for_a_default_named_profile() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_NAMED_DEFAULT_C3") };
        let mut config = named_doctor_config("FT_DOCTOR_NAMED_DEFAULT_C3");
        config.default_backend = Some("work".to_string());
        let checks = cloudflare_named_checks(&config, &[]);
        assert!(!checks.is_empty(), "default named profile must emit checks");
        assert!(
            checks.iter().all(|check| check.status != CheckStatus::Fail),
            "{checks:?}"
        );
    }

    fn doctor_sish_profile(host: &str) -> ProfileConfig {
        ProfileConfig::Sish(SishProfile {
            host: host.to_string(),
            ssh_port: None,
            user: None,
            identity_file: None,
            domain: "tunnels.example.com".to_string(),
            allowed_hostnames: Vec::new(),
        })
    }

    fn doctor_frp_profile(token_env: Option<&str>) -> ProfileConfig {
        ProfileConfig::Frp(FrpProfile {
            server_addr: "frp.example.com".to_string(),
            server_port: 7000,
            mode: FrpMode::CustomDomains,
            subdomain_host: None,
            hostname: Some("app.example.com".to_string()),
            allowed_hostnames: Vec::new(),
            token_env: token_env.map(str::to_string),
            tls_enable: None,
            scheme: None,
        })
    }

    fn doctor_config(
        default_backend: Option<&str>,
        profiles: Vec<(&str, ProfileConfig)>,
    ) -> Config {
        Config {
            default_backend: default_backend.map(str::to_string),
            profiles: profiles
                .into_iter()
                .map(|(name, profile)| (name.to_string(), profile))
                .collect(),
        }
    }

    #[test]
    fn sish_and_frp_checks_emit_nothing_without_either_backend() {
        let svc = service(ServiceKind::Static);
        let checks = sish_and_frp_checks(&Config::default(), &[svc]);
        assert!(
            checks.is_empty(),
            "no sish/frp anywhere must stay silent: {checks:?}"
        );
    }

    #[test]
    fn sish_and_frp_checks_include_the_ssh_binary_and_a_valid_profile() {
        let cfg = doctor_config(
            None,
            vec![("home", doctor_sish_profile("sish.example.com"))],
        );
        let checks = sish_and_frp_checks(&cfg, &[]);
        let ssh = find(&checks, "ssh");
        assert_ne!(ssh.status, CheckStatus::Fail);
        assert_eq!(find(&checks, "sish profile home").status, CheckStatus::Ok);
        assert!(
            checks.iter().all(|c| c.name != "frpc"),
            "frp must stay silent for a sish-only config: {checks:?}"
        );
    }

    #[test]
    fn sish_and_frp_checks_warn_on_an_invalid_sish_profile() {
        let cfg = doctor_config(None, vec![("home", doctor_sish_profile("-evil"))]);
        let checks = sish_and_frp_checks(&cfg, &[]);
        let profile = find(&checks, "sish profile home");
        assert_eq!(profile.status, CheckStatus::Warn);
        assert!(profile.detail.contains("host"), "got: {}", profile.detail);
        assert!(profile.hint.is_some());
    }

    #[test]
    fn sish_and_frp_checks_warn_when_the_frpc_token_env_is_unset() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_TEST_TOKEN_UNSET_9X7") };
        let cfg = doctor_config(
            None,
            vec![(
                "frd",
                doctor_frp_profile(Some("FT_DOCTOR_TEST_TOKEN_UNSET_9X7")),
            )],
        );
        let checks = sish_and_frp_checks(&cfg, &[]);
        assert_ne!(find(&checks, "frpc").status, CheckStatus::Fail);
        assert_eq!(find(&checks, "frp profile frd").status, CheckStatus::Ok);
        let token = find(&checks, "frp token_env frd");
        assert_eq!(token.status, CheckStatus::Warn);
        assert!(
            token.detail.contains("FT_DOCTOR_TEST_TOKEN_UNSET_9X7"),
            "the warning must name the env var: {}",
            token.detail
        );
    }

    #[test]
    fn sish_and_frp_checks_accept_a_set_token_env_without_printing_its_value() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_TEST_TOKEN_SET_9X7", "doctor-secret-value-xyz") };
        let cfg = doctor_config(
            None,
            vec![(
                "frd",
                doctor_frp_profile(Some("FT_DOCTOR_TEST_TOKEN_SET_9X7")),
            )],
        );
        let checks = sish_and_frp_checks(&cfg, &[]);
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_TEST_TOKEN_SET_9X7") };
        let token = find(&checks, "frp token_env frd");
        assert_eq!(token.status, CheckStatus::Ok);
        assert!(
            !token.detail.contains("doctor-secret-value-xyz"),
            "the token value must never be printed: {}",
            token.detail
        );
        assert!(
            token
                .hint
                .as_deref()
                .is_none_or(|hint| !hint.contains("doctor-secret-value-xyz")),
            "the token value must never be printed: {:?}",
            token.hint
        );
    }

    #[test]
    fn sish_and_frp_checks_warn_on_a_missing_service_profile() {
        let cfg = doctor_config(None, vec![("frd", doctor_frp_profile(None))]);
        let mut svc = service(ServiceKind::Static);
        svc.backend = TunnelBackendKind::Frp;
        svc.profile = Some("ghost".to_string());
        let checks = sish_and_frp_checks(&cfg, &[svc]);
        let ghost = find(&checks, "frp profile ghost");
        assert_eq!(ghost.status, CheckStatus::Warn);
        assert!(
            ghost.detail.contains("not defined"),
            "got: {}",
            ghost.detail
        );
    }

    #[test]
    fn sish_and_frp_checks_follow_the_default_backend_alone() {
        let cfg = doctor_config(Some("frp"), vec![]);
        let checks = sish_and_frp_checks(&cfg, &[]);
        assert_ne!(find(&checks, "frpc").status, CheckStatus::Fail);
        assert!(
            checks.iter().all(|c| c.name != "ssh"),
            "ssh must stay silent for an frp default: {checks:?}"
        );
    }

    #[test]
    fn sish_and_frp_checks_warn_when_a_sish_service_records_no_profile() {
        let mut svc = service(ServiceKind::Static);
        svc.backend = TunnelBackendKind::Sish;
        let checks = sish_and_frp_checks(&Config::default(), &[svc]);
        assert_ne!(find(&checks, "ssh").status, CheckStatus::Fail);
        let profile = find(&checks, "sish profile for alpha");
        assert_eq!(profile.status, CheckStatus::Warn);
    }

    #[test]
    fn cloudflare_named_checks_warn_when_token_env_is_whitespace_only() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_WS_NAMED_D4", "   ") };
        let config = named_doctor_config("FT_DOCTOR_WS_NAMED_D4");
        let checks = cloudflare_named_checks(&config, &[named_doctor_service("app.example.com")]);
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_WS_NAMED_D4") };
        let token = checks
            .iter()
            .find(|check| check.detail.contains("FT_DOCTOR_WS_NAMED_D4"))
            .expect("named check must name the env var");
        assert_eq!(token.status, CheckStatus::Warn);
        assert!(token.detail.contains("is not set"), "got: {}", token.detail);
    }

    #[test]
    fn sish_and_frp_checks_warn_when_frp_token_env_is_whitespace_only() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_WS_FRP_D5", " \t ") };
        let cfg = doctor_config(
            None,
            vec![("frd", doctor_frp_profile(Some("FT_DOCTOR_WS_FRP_D5")))],
        );
        let checks = sish_and_frp_checks(&cfg, &[]);
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_WS_FRP_D5") };
        let token = find(&checks, "frp token_env frd");
        assert_eq!(token.status, CheckStatus::Warn);
        assert!(token.detail.contains("is not set"), "got: {}", token.detail);
    }

    #[test]
    fn env_token_is_set_requires_a_non_whitespace_utf8_value() {
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_TOKEN_HELPER_D7") };
        assert!(!env_token_is_set("FT_DOCTOR_TOKEN_HELPER_D7"));
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_TOKEN_HELPER_D7", "   ") };
        assert!(!env_token_is_set("FT_DOCTOR_TOKEN_HELPER_D7"));
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::set_var("FT_DOCTOR_TOKEN_HELPER_D7", "  token  ") };
        assert!(env_token_is_set("FT_DOCTOR_TOKEN_HELPER_D7"));
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_TOKEN_HELPER_D7") };
    }

    #[cfg(unix)]
    #[test]
    fn env_token_is_set_treats_a_non_utf8_value_as_unset() {
        use std::os::unix::ffi::OsStringExt;
        let _guard = crate::config::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe {
            std::env::set_var(
                "FT_DOCTOR_TOKEN_NONUTF8_D6",
                std::ffi::OsString::from_vec(vec![0xff, 0xfe]),
            )
        };
        assert!(!env_token_is_set("FT_DOCTOR_TOKEN_NONUTF8_D6"));
        // SAFETY: env mutation is serialized by TEST_ENV_LOCK, held for this whole test.
        unsafe { std::env::remove_var("FT_DOCTOR_TOKEN_NONUTF8_D6") };
    }

    #[test]
    fn frp_profile_problem_rejects_an_invalid_scheme() {
        let base = match doctor_frp_profile(None) {
            ProfileConfig::Frp(profile) => profile,
            _ => unreachable!("doctor_frp_profile builds an frp profile"),
        };
        assert_eq!(frp_profile_problem(&base), None);
        for scheme in ["http", "https"] {
            let mut profile = base.clone();
            profile.scheme = Some(scheme.to_string());
            assert_eq!(frp_profile_problem(&profile), None, "{scheme}");
        }
        for scheme in ["ftp", "HTTP", "", "https://", "ws"] {
            let mut profile = base.clone();
            profile.scheme = Some(scheme.to_string());
            let problem = frp_profile_problem(&profile)
                .unwrap_or_else(|| panic!("scheme {scheme:?} must be a problem"));
            assert!(problem.contains("scheme"), "got: {problem}");
        }
    }

    #[test]
    fn sish_and_frp_checks_warn_on_an_invalid_frp_scheme() {
        let mut frp = doctor_frp_profile(None);
        if let ProfileConfig::Frp(profile) = &mut frp {
            profile.scheme = Some("gopher".to_string());
        }
        let cfg = doctor_config(None, vec![("frd", frp)]);
        let checks = sish_and_frp_checks(&cfg, &[]);
        let profile = find(&checks, "frp profile frd");
        assert_eq!(profile.status, CheckStatus::Warn);
        assert!(profile.detail.contains("scheme"), "got: {}", profile.detail);
        assert!(profile.detail.contains("gopher"), "got: {}", profile.detail);
    }
}
