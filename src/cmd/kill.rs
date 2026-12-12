use crate::error::Result;
use crate::model::{Registry, Service, TunnelBackendKind};
use crate::output;
use crate::proc;
use crate::state::StateDir;
use anyhow::bail;

enum TeardownKind {
    ForegroundDirect,
    BackgroundGroup,
}

fn teardown_kind(service: &Service) -> TeardownKind {
    if service.foreground {
        TeardownKind::ForegroundDirect
    } else {
        TeardownKind::BackgroundGroup
    }
}

enum KillPlan {
    Remove(Box<Service>),
    Starting(String),
}

fn plan_kill(reg: &mut Registry, target: &str) -> Option<KillPlan> {
    let svc = reg.find(target)?.clone();
    if svc.start_in_progress() {
        return Some(KillPlan::Starting(svc.name));
    }
    reg.remove(svc.id);
    Some(KillPlan::Remove(Box::new(svc)))
}

/// Stop the target and remove its entry — atomically, before any signalling.
/// Only pids confirmed ours by cmdline match are signalled (PID-reuse safe);
/// a foreground service is signalled directly, never its shell's group.
pub async fn run(target: String) -> Result<()> {
    let state = StateDir::new()?;

    // Resolve with an UNLOCKED read first: no registry.lock creation on a
    // system with no services, and the friendly miss message needs no dir.
    let exists = Registry::load(&state)?.find(&target).is_some();
    if !exists {
        bail!("no service matches '{target}'");
    }

    // find is re-checked inside plan_kill
    // in case the target vanished since the unlocked read.
    let service = match Registry::update(&state, |reg| plan_kill(reg, &target))? {
        Some(KillPlan::Remove(service)) => service,
        Some(KillPlan::Starting(name)) => {
            bail!(
                "service '{name}' is still starting; try again in a few seconds once its worker pid is recorded"
            );
        }
        None => bail!("no service matches '{target}'"),
    };

    let outcome = teardown_service(&state, &service).await;
    match teardown_kind(&service) {
        TeardownKind::ForegroundDirect => {
            if outcome.worker_ours {
                output::print_stopped(&service.name);
            } else {
                output::print_removed_stale(&service.name);
            }
        }
        TeardownKind::BackgroundGroup => {
            if outcome.worker_ours {
                if outcome.still_alive {
                    println!(
                        "Sent kill signal to {} (a process may still be exiting).",
                        service.name
                    );
                } else {
                    output::print_stopped(&service.name);
                }
            } else {
                output::print_removed_stale(&service.name);
            }
        }
    }
    if service.backend == TunnelBackendKind::CloudflareNamed {
        let tunnel_id = service.cf_tunnel_id.clone().unwrap_or_else(|| {
            Registry::load(&state)
                .ok()
                .and_then(|reg| {
                    reg.tunnels
                        .iter()
                        .find(|tunnel| tunnel.name == service.name)
                        .map(|tunnel| tunnel.cf_tunnel_id.clone())
                })
                .unwrap_or_default()
        });
        if tunnel_id.is_empty() {
            println!(
                "Note: remote Cloudflare tunnel kept; run 'ft tunnel delete {}' to remove it.",
                service.name
            );
        } else {
            println!(
                "Note: remote Cloudflare tunnel {tunnel_id} kept; run 'ft tunnel delete {}' to remove it.",
                service.name
            );
        }
    }
    Ok(())
}

pub(crate) struct TeardownOutcome {
    pub worker_ours: bool,
    pub still_alive: bool,
}

pub(crate) async fn teardown_service(state: &StateDir, svc: &Service) -> TeardownOutcome {
    let identity = svc.process_identity(state);
    let outcome = match teardown_kind(svc) {
        TeardownKind::ForegroundDirect => {
            let worker_ours = proc::pid_matches(svc.worker_pid, "--foreground");
            let tunnel_ours = svc
                .tunnel_pid
                .map(|p| proc::pid_matches_identity(p, &identity))
                .unwrap_or(false);
            if worker_ours {
                proc::terminate_foreground(svc.worker_pid);
            }
            if let Some(p) = svc.tunnel_pid
                && tunnel_ours
            {
                proc::terminate_orphan_with(p, &identity).await;
            }
            TeardownOutcome {
                worker_ours,
                still_alive: false,
            }
        }
        TeardownKind::BackgroundGroup => {
            let worker_alive = proc::pid_matches(svc.worker_pid, "run-worker");
            let tunnel_alive = svc
                .tunnel_pid
                .map(|p| proc::pid_matches_identity(p, &identity))
                .unwrap_or(false);
            if worker_alive || tunnel_alive {
                proc::shutdown_process_group(svc.worker_pid).await;
            }
            let still_worker = proc::pid_matches(svc.worker_pid, "run-worker");
            let still_tunnel = svc
                .tunnel_pid
                .map(|p| proc::pid_matches_identity(p, &identity))
                .unwrap_or(false);
            TeardownOutcome {
                worker_ours: worker_alive,
                still_alive: still_worker || still_tunnel,
            }
        }
    };
    if svc.backend == TunnelBackendKind::Frp {
        let _ = std::fs::remove_file(state.frpc_config_path(&svc.name));
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::START_GRACE;
    use chrono::TimeDelta;
    use std::path::PathBuf;

    fn svc(foreground: bool) -> Service {
        Service {
            id: 1,
            name: "x".to_string(),
            kind: crate::model::ServiceKind::Static,
            dir: Some(PathBuf::from("/tmp")),
            port: 1,
            local_url: "http://127.0.0.1:1".to_string(),
            public_url: None,
            worker_pid: 12345,
            tunnel_pid: None,
            command_pid: None,
            static_flags: Default::default(),
            created_at: crate::model::now_utc(),
            state_dir: PathBuf::from("/tmp"),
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

    fn reg_with(svc: Service) -> Registry {
        let mut reg = Registry::default();
        reg.services.push(svc);
        reg
    }

    #[test]
    fn foreground_service_is_never_group_signalled() {
        assert!(matches!(
            teardown_kind(&svc(true)),
            TeardownKind::ForegroundDirect
        ));
    }

    #[test]
    fn background_service_is_group_signalled() {
        assert!(matches!(
            teardown_kind(&svc(false)),
            TeardownKind::BackgroundGroup
        ));
    }

    #[test]
    fn starting_entry_is_left_in_place_inside_the_grace_window() {
        let mut s = svc(false);
        s.worker_pid = 0;
        let mut reg = reg_with(s);
        assert!(matches!(
            plan_kill(&mut reg, "x"),
            Some(KillPlan::Starting(_))
        ));
        assert_eq!(reg.services.len(), 1, "the reserved entry must survive");
    }

    #[test]
    fn abandoned_reservation_is_removed_once_grace_expires() {
        let mut s = svc(false);
        s.worker_pid = 0;
        s.created_at = crate::model::now_utc()
            - (TimeDelta::from_std(START_GRACE).expect("grace fits") + TimeDelta::seconds(1));
        let mut reg = reg_with(s);
        assert!(matches!(
            plan_kill(&mut reg, "x"),
            Some(KillPlan::Remove(_))
        ));
        assert!(reg.services.is_empty());
    }

    #[test]
    fn recorded_entry_is_removed_immediately() {
        let mut reg = reg_with(svc(false));
        assert!(matches!(
            plan_kill(&mut reg, "x"),
            Some(KillPlan::Remove(_))
        ));
        assert!(reg.services.is_empty());
    }

    #[test]
    fn unknown_target_reports_not_found() {
        let mut reg = reg_with(svc(false));
        assert!(plan_kill(&mut reg, "nope").is_none());
    }
}
