use std::path::PathBuf;

use crate::error::Result;
use crate::model::{Registry, TunnelBackendKind};
use crate::proc::{self, ProcessIdentity};
use crate::state::StateDir;

struct Reconciliation {
    stale_names: Vec<String>,
    orphans_to_reap: Vec<(u32, ProcessIdentity)>,
    frp_configs: Vec<PathBuf>,
}

fn classify(reg: &mut Registry) -> Reconciliation {
    let mut keep = Vec::new();
    let mut stale_names = Vec::new();
    let mut orphans_to_reap = Vec::new();
    let mut frp_configs = Vec::new();
    for s in std::mem::take(&mut reg.services) {
        let is_stale = if s.worker_pid != 0 {
            if s.foreground {
                !proc::pid_matches(s.worker_pid, "--foreground")
            } else {
                !proc::pid_alive(s.worker_pid)
            }
        } else {
            !s.start_in_progress()
        };
        if is_stale {
            if let Some(tpid) = s.tunnel_pid {
                let identity = s.process_identity_for_dir(&s.state_dir);
                if proc::pid_matches_identity(tpid, &identity) {
                    orphans_to_reap.push((tpid, identity));
                }
            }
            if s.backend == TunnelBackendKind::Frp {
                frp_configs.push(s.state_dir.join("frpc.toml"));
            }
            stale_names.push(s.name);
        } else {
            keep.push(s);
        }
    }
    reg.services = keep;
    Reconciliation {
        stale_names,
        orphans_to_reap,
        frp_configs,
    }
}

/// Remove stale entries (dead worker pids) and reap any orphaned cloudflared.
pub async fn run() -> Result<()> {
    let state = StateDir::new()?;

    let rec = Registry::update(&state, classify)?;

    // Best-effort reap OUTSIDE the registry lock: signalling never blocks
    // other `ft` invocations and a reap failure can't roll back the prune.
    for (pid, identity) in &rec.orphans_to_reap {
        proc::terminate_orphan_with(*pid, identity).await;
    }
    for path in &rec.frp_configs {
        let _ = std::fs::remove_file(path);
    }

    if rec.stale_names.is_empty() {
        println!("No stale services.");
    } else {
        println!("Pruned {} stale service(s):", rec.stale_names.len());
        for name in &rec.stale_names {
            println!("  - {name}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Service;
    use chrono::TimeDelta;
    use std::path::PathBuf;

    fn dummy_service(id: u64, name: &str) -> Service {
        Service {
            id,
            name: name.to_string(),
            kind: crate::model::ServiceKind::Static,
            dir: Some(PathBuf::from("/tmp/dir")),
            port: 1234,
            local_url: "http://127.0.0.1:1234".to_string(),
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

    fn live_self_pid() -> u32 {
        std::process::id()
    }

    #[test]
    fn starting_entry_worker_pid_zero_is_kept() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "starting"));
        let rec = classify(&mut reg);
        assert!(rec.stale_names.is_empty());
        assert!(rec.orphans_to_reap.is_empty());
        assert_eq!(reg.services.len(), 1);
        assert_eq!(reg.services[0].name, "starting");
    }

    #[test]
    fn abandoned_reservation_past_grace_is_pruned() {
        let mut reg = Registry::default();
        let mut s = dummy_service(1, "leftover");
        s.created_at = crate::model::now_utc()
            - (TimeDelta::from_std(crate::model::START_GRACE).expect("grace fits")
                + TimeDelta::seconds(1));
        reg.services.push(s);
        let rec = classify(&mut reg);
        assert_eq!(rec.stale_names, vec!["leftover".to_string()]);
        assert!(rec.orphans_to_reap.is_empty());
        assert!(reg.services.is_empty());
    }

    #[test]
    fn background_self_pid_without_run_worker_is_stale() {
        let mut reg = Registry::default();
        let mut s = dummy_service(1, "bg");
        s.worker_pid = live_self_pid();
        reg.services.push(s);
        let rec = classify(&mut reg);
        assert_eq!(rec.stale_names, vec!["bg".to_string()]);
        assert!(reg.services.is_empty());
    }

    #[test]
    fn background_with_foreign_tunnel_pid_is_not_reaped() {
        let mut reg = Registry::default();
        let mut s = dummy_service(1, "bg-orphan");
        s.worker_pid = live_self_pid();
        s.tunnel_pid = Some(4_242_424);
        reg.services.push(s);
        let rec = classify(&mut reg);
        assert_eq!(rec.stale_names, vec!["bg-orphan".to_string()]);
        assert!(rec.orphans_to_reap.is_empty());
    }

    #[test]
    fn foreground_self_pid_without_flag_is_stale() {
        let mut reg = Registry::default();
        let mut s = dummy_service(1, "fg");
        s.foreground = true;
        s.worker_pid = live_self_pid();
        reg.services.push(s);
        let rec = classify(&mut reg);
        assert_eq!(rec.stale_names, vec!["fg".to_string()]);
    }

    #[test]
    fn foreground_dead_pid_is_stale() {
        let mut reg = Registry::default();
        let mut s = dummy_service(1, "fg-dead");
        s.foreground = true;
        s.worker_pid = 999_999;
        reg.services.push(s);
        let rec = classify(&mut reg);
        assert_eq!(rec.stale_names, vec!["fg-dead".to_string()]);
    }

    #[test]
    fn mixed_registry_reconciles_to_right_keep_set() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "starting"));
        let mut s2 = dummy_service(2, "starting-2");
        s2.worker_pid = 0;
        reg.services.push(s2);
        let mut s3 = dummy_service(3, "bg-stale");
        s3.worker_pid = live_self_pid();
        reg.services.push(s3);
        let mut s4 = dummy_service(4, "fg-stale");
        s4.foreground = true;
        s4.worker_pid = 999_999;
        reg.services.push(s4);

        let rec = classify(&mut reg);

        let kept: Vec<&str> = reg.services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(kept, vec!["starting", "starting-2"]);
        let mut stale = rec.stale_names.clone();
        stale.sort();
        assert_eq!(stale, vec!["bg-stale".to_string(), "fg-stale".to_string()]);
    }
}
