use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Lifecycle state of a tunnel service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceStatus {
    /// Worker spawned, public URL not yet discovered.
    Starting,
    /// URL discovered and the worker process is alive.
    Running,
    /// Registered but the worker process is no longer alive.
    Stale,
}

impl ServiceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceStatus::Starting => "starting",
            ServiceStatus::Running => "running",
            ServiceStatus::Stale => "stale",
        }
    }
}

/// How a tunnel service sources its local HTTP origin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    /// `ft` runs its own static file server for [`Service::dir`] and the
    /// tunnel fronts that server.
    #[default]
    Static,
    /// The operator already runs a server on [`Service::port`]; the tunnel
    /// fronts it directly and `ft` starts no server of its own.
    Proxy,
    /// `ft run`: ft spawns the command as the origin and OWNS it (own group,
    /// dies with the tunnel); [`Service::command_pid`] records it for orphans.
    Run,
    /// `ft hook`: ft's own webhook receiver/inspector origin (like `Static`,
    /// inside the worker), recording requests to the service's `requests.json`.
    Hook,
    /// `ft drop <dir>`: ft's own upload-receiver origin, token-gated uploads
    /// into [`Service::dir`] (carried like Static's), stored files back GET-only.
    Drop,
}

impl ServiceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceKind::Static => "static",
            ServiceKind::Proxy => "proxy",
            ServiceKind::Run => "run",
            ServiceKind::Hook => "hook",
            ServiceKind::Drop => "drop",
        }
    }
}

/// Static-origin flags (`ft <dir> --spa/--cors/--token`), persisted on the entry
/// for the detached worker to re-apply — NOT the worker argv, which would put
/// the `token` in `ps`. Applied by `static_server::router_with`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticFlags {
    /// `--spa`: rewrite unmatched paths to the root `index.html` — never
    /// dotfiles/traversal/symlink-escape refusals (see static_server docs).
    pub spa: bool,
    /// `--cors`: permissive CORS headers; preflight is not answered (405
    /// without `--token`, 401 without credentials with it), so cross-origin
    /// Bearer can never work — use `?token=`.
    pub cors: bool,
    /// `--token`: required on every request (Bearer or `?token=`),
    /// constant-time, 401 BEFORE confinement — no 404 tree probing.
    pub token: Option<String>,
}

/// Backend that carries a service's traffic to the public internet.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelBackendKind {
    #[default]
    CloudflareQuick,
    CloudflareNamed,
    Sish,
    Frp,
}

impl TunnelBackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelBackendKind::CloudflareQuick => "cloudflare-quick",
            TunnelBackendKind::CloudflareNamed => "cloudflare-named",
            TunnelBackendKind::Sish => "sish",
            TunnelBackendKind::Frp => "frp",
        }
    }
}

fn is_default_backend(kind: &TunnelBackendKind) -> bool {
    *kind == TunnelBackendKind::CloudflareQuick
}

pub fn sish_forward_spec(subdomain: Option<&str>, port: u16) -> String {
    match subdomain {
        Some(s) if !s.is_empty() => format!("{s}:80:127.0.0.1:{port}"),
        _ => format!("80:127.0.0.1:{port}"),
    }
}

/// A single managed tunnel service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq))]
pub struct Service {
    /// Stable numeric ID, shown in `ft ls` and usable as a target.
    pub id: u64,
    /// Human-friendly name, usable as a target.
    pub name: String,
    /// How this service sources its origin. Defaults to `Static` on
    /// deserialize so pre-proxy registries (no `kind` key) keep their meaning.
    #[serde(default)]
    pub kind: ServiceKind,
    /// Served tree for `Static`, upload target for `Drop`; `None` for the
    /// port-fronting kinds. Nullable/defaulted for on-disk omission.
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// The port ft's server binds (`Static`) — or the operator's upstream
    /// port IS the service port (`Proxy` — no separate local server port).
    pub port: u16,
    /// e.g. `http://127.0.0.1:PORT` — ft's server for `Static`, the
    /// operator's upstream for `Proxy`.
    pub local_url: String,
    /// Public trycloudflare URL. `None` until the worker discovers it.
    pub public_url: Option<String>,
    /// The detached worker: hosts the server in-process (`Static`) or only
    /// owns the cloudflared child (`Proxy`). Either way it owns that child.
    pub worker_pid: u32,
    /// PID of the `cloudflared` child, once spawned.
    pub tunnel_pid: Option<u32>,
    /// Static-origin flags persisted for the detached worker — see
    /// [`StaticFlags`] for why they live here, not the worker argv.
    #[serde(default)]
    pub static_flags: StaticFlags,
    /// Run-only: the command child's pid, recorded under the lock so a
    /// survivor stays findable after the worker dies (doctor's orphan check).
    #[serde(default)]
    pub command_pid: Option<u32>,
    pub created_at: DateTime<Utc>,
    /// Per-service directory holding its log files.
    pub state_dir: PathBuf,
    /// `--foreground`: worker_pid is the `ft` process itself (no `run-worker`
    /// cmdline token — plain liveness probe); `ft kill` signals that pid only.
    #[serde(default)]
    pub foreground: bool,
    #[serde(default, skip_serializing_if = "is_default_backend")]
    pub backend: TunnelBackendKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdomain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_tunnel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_zone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_dns_record_id: Option<String>,
}

/// How long a pid-0 reserved entry is protected from `ft kill`/`ft prune`:
/// reaping inside the reserve→spawn→record window would orphan the just-spawned
/// worker. Live starts resolve in ms; 60 s bounds an abandoned reservation.
pub const START_GRACE: Duration = Duration::from_secs(60);

impl Service {
    /// Compute the current status by probing the worker PID (kind-agnostic:
    /// the server, when there is one, runs inside the worker).
    pub fn status(&self) -> ServiceStatus {
        // worker_pid 0 = reserved but not yet recorded: Starting, never a
        // pid-0 probe (which would read Stale during the spawn window).
        if self.worker_pid == 0 {
            return ServiceStatus::Starting;
        }
        // Foreground: plain liveness (the cmdline-aware probe would read
        // false); background keeps the cmdline check against recycled pids.
        let alive = if self.foreground {
            crate::proc::process_exists(self.worker_pid)
        } else {
            crate::proc::pid_alive(self.worker_pid)
        };
        match (alive, self.public_url.as_ref()) {
            (false, _) => ServiceStatus::Stale,
            (true, Some(_)) => ServiceStatus::Running,
            (true, None) => ServiceStatus::Starting,
        }
    }

    pub fn process_identity(&self, state: &crate::state::StateDir) -> crate::proc::ProcessIdentity {
        if self.backend == TunnelBackendKind::Frp {
            return crate::proc::ProcessIdentity::CmdlineContains {
                unix_needle: state
                    .frpc_config_path(&self.name)
                    .to_string_lossy()
                    .into_owned(),
                windows_image: Some("frpc.exe"),
            };
        }
        self.process_identity_for_dir(&state.service_dir(&self.name))
    }

    pub(crate) fn process_identity_for_dir(
        &self,
        service_dir: &Path,
    ) -> crate::proc::ProcessIdentity {
        match self.backend {
            TunnelBackendKind::CloudflareQuick | TunnelBackendKind::CloudflareNamed => {
                crate::proc::ProcessIdentity::Image("cloudflared")
            }
            TunnelBackendKind::Sish => crate::proc::ProcessIdentity::CmdlineContains {
                unix_needle: format!(
                    "-R{}",
                    sish_forward_spec(self.subdomain.as_deref(), self.port)
                ),
                windows_image: None,
            },
            TunnelBackendKind::Frp => crate::proc::ProcessIdentity::CmdlineContains {
                unix_needle: service_dir.join("frpc.toml").to_string_lossy().into_owned(),
                windows_image: Some("frpc.exe"),
            },
        }
    }

    /// True inside the reserve→spawn→record window that kill/prune must
    /// leave alone; complements [`status`]'s display-grade pid-0 Starting.
    pub fn start_in_progress(&self) -> bool {
        if self.worker_pid != 0 {
            return false;
        }
        // A negative age (clock skew) still counts as freshly reserved: clamp
        // to zero so the entry keeps its grace.
        let age = now_utc()
            .signed_duration_since(self.created_at)
            .to_std()
            .unwrap_or(Duration::ZERO);
        age < START_GRACE
    }
}

/// A remotely-managed Cloudflare tunnel kept after its local service stops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTunnel {
    pub name: String,
    pub profile: String,
    pub hostname: String,
    pub cf_tunnel_id: String,
    pub cf_zone_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_dns_record_id: Option<String>,
}

/// On-disk registry of all known services.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq))]
pub struct Registry {
    #[serde(default)]
    pub next_id: u64,
    #[serde(default)]
    pub services: Vec<Service>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<RemoteTunnel>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            next_id: 1,
            services: Vec::new(),
            tunnels: Vec::new(),
        }
    }
}

/// UTC now from `SystemTime`: keeps chrono's `clock` off (no
/// iana-time-zone/CoreFoundation) — links under a cross-linker, no Apple SDK.
pub fn now_utc() -> DateTime<Utc> {
    std::time::SystemTime::now().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use std::path::PathBuf;

    fn service(worker_pid: u32, public_url: Option<&str>, foreground: bool) -> Service {
        Service {
            id: 1,
            name: "alpha".to_string(),
            kind: ServiceKind::Static,
            dir: Some(PathBuf::from("/tmp/dir")),
            port: 1234,
            local_url: "http://127.0.0.1:1234".to_string(),
            public_url: public_url.map(str::to_string),
            worker_pid,
            tunnel_pid: None,
            static_flags: StaticFlags::default(),
            command_pid: None,
            created_at: super::now_utc(),
            state_dir: PathBuf::from("/tmp/state"),
            foreground,
            backend: Default::default(),
            profile: None,
            hostname: None,
            subdomain: None,
            cf_tunnel_id: None,
            cf_zone_id: None,
            cf_dns_record_id: None,
        }
    }

    fn service_json(extra: &str) -> String {
        format!(
            r#"{{
            "id": 1,
            "name": "alpha",
            {extra}
            "port": 1234,
            "local_url": "http://127.0.0.1:1234",
            "public_url": null,
            "worker_pid": 0,
            "tunnel_pid": null,
            "created_at": "2026-07-21T00:00:00Z",
            "state_dir": "/tmp/state"
        }}"#
        )
    }

    #[test]
    fn legacy_entry_without_kind_deserializes_as_static() {
        let json = service_json(r#""dir": "/tmp/dir","#);
        let s: Service = serde_json::from_str(&json).expect("legacy entry must parse");
        assert_eq!(s.kind, ServiceKind::Static);
        assert_eq!(s.dir, Some(PathBuf::from("/tmp/dir")));
    }

    #[test]
    fn explicit_kind_tags_deserialize() {
        let json = service_json(r#""kind": "static", "dir": "/tmp/dir","#);
        let s: Service = serde_json::from_str(&json).expect("explicit static must parse");
        assert_eq!(s.kind, ServiceKind::Static);

        let json = service_json(r#""kind": "proxy", "dir": null,"#);
        let s: Service = serde_json::from_str(&json).expect("proxy must parse");
        assert_eq!(s.kind, ServiceKind::Proxy);
        assert_eq!(s.dir, None);

        let json = service_json(r#""kind": "run", "dir": null,"#);
        let s: Service = serde_json::from_str(&json).expect("run must parse");
        assert_eq!(s.kind, ServiceKind::Run);
        assert_eq!(s.dir, None);

        let json = service_json(r#""kind": "hook", "dir": null,"#);
        let s: Service = serde_json::from_str(&json).expect("hook must parse");
        assert_eq!(s.kind, ServiceKind::Hook);
        assert_eq!(s.dir, None);

        let json = service_json(r#""kind": "drop", "dir": "/tmp/inbox","#);
        let s: Service = serde_json::from_str(&json).expect("drop must parse");
        assert_eq!(s.kind, ServiceKind::Drop);
        assert_eq!(s.dir, Some(PathBuf::from("/tmp/inbox")));
    }

    #[test]
    fn proxy_entry_may_omit_dir_entirely() {
        let json = service_json(r#""kind": "proxy","#);
        let s: Service = serde_json::from_str(&json).expect("dir-less proxy must parse");
        assert_eq!(s.kind, ServiceKind::Proxy);
        assert_eq!(s.dir, None);
    }

    #[test]
    fn proxy_service_round_trips_through_json() {
        let s = Service {
            kind: ServiceKind::Proxy,
            dir: None,
            ..service(7, Some("https://example.trycloudflare.com"), false)
        };
        let encoded = serde_json::to_string(&s).expect("encode");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn run_service_round_trips_through_json() {
        let s = Service {
            kind: ServiceKind::Run,
            dir: None,
            command_pid: Some(4242),
            ..service(7, Some("https://example.trycloudflare.com"), false)
        };
        let encoded = serde_json::to_string(&s).expect("encode");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn hook_service_round_trips_through_json() {
        let s = Service {
            kind: ServiceKind::Hook,
            dir: None,
            ..service(7, Some("https://example.trycloudflare.com"), false)
        };
        let encoded = serde_json::to_string(&s).expect("encode");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn drop_service_round_trips_through_json() {
        let s = Service {
            kind: ServiceKind::Drop,
            dir: Some(PathBuf::from("/tmp/inbox")),
            ..service(7, Some("https://example.trycloudflare.com"), false)
        };
        let encoded = serde_json::to_string(&s).expect("encode");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn omitted_command_pid_deserializes_as_none() {
        let json = service_json(r#""kind": "proxy", "dir": null,"#);
        let s: Service = serde_json::from_str(&json).expect("entry without command_pid");
        assert_eq!(s.command_pid, None);
    }

    #[test]
    fn omitted_static_flags_deserialize_as_all_off() {
        let json = service_json(r#""kind": "static", "dir": "/tmp/dir","#);
        let s: Service = serde_json::from_str(&json).expect("entry without static_flags");
        assert_eq!(s.static_flags, StaticFlags::default());
        assert!(!s.static_flags.spa);
        assert!(!s.static_flags.cors);
        assert_eq!(s.static_flags.token, None);
    }

    #[test]
    fn static_flags_round_trip_through_json() {
        let s = Service {
            static_flags: StaticFlags {
                spa: true,
                cors: true,
                token: Some("hunter2".to_string()),
            },
            ..service(7, Some("https://example.trycloudflare.com"), false)
        };
        let encoded = serde_json::to_string(&s).expect("encode");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn explicit_static_flags_json_deserializes() {
        let json = service_json(
            r#""kind": "static", "dir": "/tmp/dir",
            "static_flags": {"spa": true, "cors": false, "token": "s"},"#,
        );
        let s: Service = serde_json::from_str(&json).expect("flagged entry must parse");
        assert!(s.static_flags.spa);
        assert!(!s.static_flags.cors);
        assert_eq!(s.static_flags.token.as_deref(), Some("s"));

        let json =
            service_json(r#""kind": "static", "dir": "/tmp/dir", "static_flags": {"spa": true},"#);
        let s: Service = serde_json::from_str(&json).expect("partial flag group must parse");
        assert!(s.static_flags.spa);
        assert!(!s.static_flags.cors);
        assert_eq!(s.static_flags.token, None);
    }

    #[test]
    fn kind_as_str_matches_serde_tags() {
        assert_eq!(ServiceKind::Static.as_str(), "static");
        assert_eq!(ServiceKind::Proxy.as_str(), "proxy");
        assert_eq!(ServiceKind::Run.as_str(), "run");
        assert_eq!(ServiceKind::Hook.as_str(), "hook");
        assert_eq!(ServiceKind::Drop.as_str(), "drop");
        assert_eq!(
            serde_json::to_value(ServiceKind::Proxy).expect("encode"),
            serde_json::json!("proxy")
        );
        assert_eq!(
            serde_json::to_value(ServiceKind::Run).expect("encode"),
            serde_json::json!("run")
        );
        assert_eq!(
            serde_json::to_value(ServiceKind::Hook).expect("encode"),
            serde_json::json!("hook")
        );
        assert_eq!(
            serde_json::to_value(ServiceKind::Drop).expect("encode"),
            serde_json::json!("drop")
        );
    }

    #[test]
    fn status_starting_when_worker_pid_zero() {
        assert_eq!(
            service(0, Some("https://example.trycloudflare.com"), false).status(),
            ServiceStatus::Starting
        );
    }

    #[cfg(unix)] // exercises the Unix cmdline-needle behaviour of pid_alive.
    #[test]
    fn status_background_own_pid_reads_stale() {
        // The test binary's cmdline lacks the `"run-worker"` needle, so the
        // cmdline-aware probe must read false (Stale) even though we are alive.
        let me = std::process::id();
        assert_eq!(
            service(me, Some("https://example.trycloudflare.com"), false).status(),
            ServiceStatus::Stale
        );
    }

    #[cfg(unix)]
    #[test]
    fn status_foreground_running_when_alive() {
        let me = std::process::id();
        assert_eq!(
            service(me, Some("https://example.trycloudflare.com"), true).status(),
            ServiceStatus::Running
        );
    }

    #[cfg(unix)]
    #[test]
    fn status_foreground_stale_when_pid_gone() {
        assert_eq!(
            service(4_000_000, None, true).status(),
            ServiceStatus::Stale
        );
    }

    #[test]
    fn start_in_progress_true_for_fresh_reservation() {
        assert!(service(0, None, false).start_in_progress());
    }

    #[test]
    fn start_in_progress_false_once_grace_expires() {
        let mut s = service(0, None, false);
        s.created_at = now_utc()
            - (TimeDelta::from_std(START_GRACE).expect("grace fits") + TimeDelta::seconds(1));
        assert!(!s.start_in_progress());
    }

    #[test]
    fn start_in_progress_false_once_pid_recorded() {
        assert!(!service(123_456, None, false).start_in_progress());
    }

    #[test]
    fn legacy_entry_without_backend_deserializes_as_cloudflare_quick() {
        let json = service_json(r#""kind": "static", "dir": "/tmp/dir","#);
        let s: Service = serde_json::from_str(&json).expect("legacy entry must parse");
        assert_eq!(s.backend, TunnelBackendKind::CloudflareQuick);
        assert_eq!(s.profile, None);
    }

    #[test]
    fn backend_fields_round_trip_through_json() {
        let mut s = service(7, Some("https://app.example.com"), false);
        s.backend = TunnelBackendKind::CloudflareNamed;
        s.profile = Some("work".to_string());
        s.hostname = Some("app.example.com".to_string());
        s.cf_tunnel_id = Some("tid".to_string());
        s.cf_zone_id = Some("zone".to_string());
        s.cf_dns_record_id = Some("rec".to_string());
        let encoded = serde_json::to_string(&s).expect("encode");
        assert!(encoded.contains("cloudflare-named"), "{encoded}");
        let decoded: Service = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, s);
    }

    #[test]
    fn quick_fields_are_omitted_from_json() {
        let s = service(7, None, false);
        let encoded = serde_json::to_string(&s).expect("encode");
        assert!(!encoded.contains("backend"), "{encoded}");
        assert!(!encoded.contains("cf_tunnel_id"), "{encoded}");
    }

    #[test]
    fn process_identity_for_quick_is_cloudflared_image() {
        let s = service(7, None, false);
        let state = crate::state::StateDir::new_at(PathBuf::from("/tmp/state"));
        assert_eq!(
            s.process_identity(&state),
            crate::proc::ProcessIdentity::Image("cloudflared")
        );
    }

    #[test]
    fn process_identity_for_sish_is_never_bare_ssh() {
        let mut s = service(7, None, false);
        s.backend = TunnelBackendKind::Sish;
        s.subdomain = Some("api".to_string());
        s.port = 3000;
        let state = crate::state::StateDir::new_at(PathBuf::from("/tmp/state"));
        match s.process_identity(&state) {
            crate::proc::ProcessIdentity::CmdlineContains { unix_needle, .. } => {
                assert_ne!(unix_needle, "ssh");
                assert_eq!(unix_needle, "-Rapi:80:127.0.0.1:3000");
                assert!(unix_needle.contains("api"));
                assert!(unix_needle.contains("3000"), "{unix_needle}");
            }
            other => panic!("expected cmdline identity, got {other:?}"),
        }
    }

    #[test]
    fn process_identity_for_frp_uses_the_config_path() {
        let mut s = service(7, None, false);
        s.backend = TunnelBackendKind::Frp;
        s.name = "api".to_string();
        let state = crate::state::StateDir::new_at(PathBuf::from("/tmp/state"));
        let expected = state.frpc_config_path("api").to_string_lossy().into_owned();
        match s.process_identity(&state) {
            crate::proc::ProcessIdentity::CmdlineContains {
                unix_needle,
                windows_image,
            } => {
                assert_eq!(unix_needle, expected);
                assert_eq!(windows_image, Some("frpc.exe"));
            }
            other => panic!("expected cmdline identity, got {other:?}"),
        }
    }
}
