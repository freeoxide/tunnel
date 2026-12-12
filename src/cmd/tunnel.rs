use anyhow::bail;

use crate::config::{Config, ProfileConfig};
use crate::error::Result;
use crate::model::{Registry, RemoteTunnel, Service, TunnelBackendKind};
use crate::state::StateDir;

pub async fn run(target: String) -> Result<()> {
    delete(target).await
}

fn ledger_row_for_delete<'a>(
    tunnels: &'a [RemoteTunnel],
    svc: Option<&Service>,
    target: &str,
) -> std::result::Result<Option<&'a RemoteTunnel>, String> {
    if let Some(row) = tunnels.iter().find(|tunnel| tunnel.cf_tunnel_id == target) {
        return Ok(Some(row));
    }
    let by_name: Vec<&RemoteTunnel> = tunnels
        .iter()
        .filter(|tunnel| tunnel.name == target)
        .collect();
    if by_name.len() > 1 {
        let candidates = by_name
            .iter()
            .map(|tunnel| format!("{}  {}", tunnel.cf_tunnel_id, tunnel.hostname))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "'{target}' matches multiple remote tunnels; delete one by tunnel id with `ft tunnel delete <tunnel-id>`:\n{candidates}"
        ));
    }
    if let Some(svc_tunnel_id) = svc
        .and_then(|svc| svc.cf_tunnel_id.as_deref())
        .filter(|id| !id.is_empty())
    {
        return Ok(tunnels
            .iter()
            .find(|tunnel| tunnel.cf_tunnel_id == svc_tunnel_id));
    }
    Ok(by_name.first().copied())
}

pub async fn delete(target: String) -> Result<()> {
    let state = StateDir::new()?;
    let registry = Registry::load(&state)?;
    let svc = registry.find(&target).cloned();
    let ledger = ledger_row_for_delete(&registry.tunnels, svc.as_ref(), &target)
        .map_err(|message| anyhow::anyhow!("{message}"))?;
    if svc.is_none() && ledger.is_none() {
        bail!("no service matches '{target}'");
    }
    let is_tunnel_id_target = registry
        .tunnels
        .iter()
        .any(|tunnel| tunnel.cf_tunnel_id == target);
    let tunnel_id = if is_tunnel_id_target {
        target.clone()
    } else if let Some(id) = svc
        .as_ref()
        .and_then(|svc| svc.cf_tunnel_id.clone())
        .filter(|id| !id.is_empty())
    {
        id
    } else if let Some(row) = &ledger {
        row.cf_tunnel_id.clone()
    } else if let Some(svc) = &svc {
        bail!(
            "service '{}' has no Cloudflare tunnel id recorded",
            svc.name
        );
    } else {
        bail!("no service matches '{target}'");
    };
    let svc_owns_tunnel = svc.as_ref().is_some_and(|svc| {
        svc.cf_tunnel_id.as_deref().filter(|id| !id.is_empty()) == Some(tunnel_id.as_str())
            || (svc.cf_tunnel_id.as_deref().is_none_or(|id| id.is_empty()) && !is_tunnel_id_target)
    });
    if svc_owns_tunnel && let Some(svc) = &svc {
        if svc.start_in_progress() {
            bail!(
                "service '{}' is still starting; try again in a few seconds once its worker pid is recorded",
                svc.name
            );
        }
        if svc.backend != TunnelBackendKind::CloudflareNamed {
            bail!(
                "service '{}' is not a Cloudflare named tunnel; `ft tunnel delete` only removes remote Cloudflare tunnels",
                svc.name
            );
        }
    }
    let (svc_name, profile_name) = match (&svc, svc_owns_tunnel, &ledger) {
        (Some(svc), true, _) => (
            svc.name.clone(),
            svc.profile.clone().ok_or_else(|| {
                anyhow::anyhow!("service '{}' has no backend profile recorded", svc.name)
            })?,
        ),
        (_, _, Some(row)) => (row.name.clone(), row.profile.clone()),
        _ => bail!("no service matches '{target}'"),
    };
    let config = Config::load_default()?;
    let Some(ProfileConfig::CloudflareNamed(profile)) = config.profiles.get(&profile_name) else {
        bail!("profile '{profile_name}' is not a cloudflare-named profile in the config file");
    };
    let svc_for_tunnel = if svc_owns_tunnel { svc.as_ref() } else { None };
    let ledger_for_tunnel = ledger.as_ref().filter(|row| row.cf_tunnel_id == tunnel_id);
    let zone_id = svc_for_tunnel
        .and_then(|svc| svc.cf_zone_id.clone())
        .or_else(|| ledger_for_tunnel.map(|row| row.cf_zone_id.clone()))
        .unwrap_or_else(|| profile.zone_id.clone());
    let dns_record_id = svc_for_tunnel
        .and_then(|svc| svc.cf_dns_record_id.clone())
        .or_else(|| ledger_for_tunnel.and_then(|row| row.cf_dns_record_id.clone()));
    let api_token = crate::cloudflare_api::api_token_from_env(&profile.api_token_env)?;
    let base_url = profile
        .api_base_url
        .clone()
        .unwrap_or_else(|| crate::cloudflare_api::DEFAULT_API_BASE_URL.to_string());
    if svc_owns_tunnel && let Some(svc) = &svc {
        crate::cmd::kill::teardown_service(&state, svc).await;
    }
    if let Err(e) = crate::cloudflare_api::delete_tunnel_async(
        base_url,
        api_token,
        profile.account_id.clone(),
        Some(zone_id),
        dns_record_id,
        tunnel_id.clone(),
    )
    .await
    {
        let retry_target = if is_tunnel_id_target {
            tunnel_id.clone()
        } else {
            svc_name.clone()
        };
        bail!(
            "failed to delete the remote Cloudflare tunnel for '{svc_name}': {e} — the registry entry was kept; retry with `ft tunnel delete {retry_target}`"
        );
    }
    let svc_id = if svc_owns_tunnel {
        svc.as_ref().map(|svc| svc.id)
    } else {
        None
    };
    let mut remove_files = true;
    Registry::update(&state, |reg| {
        if let Some(id) = svc_id {
            reg.remove(id);
        }
        reg.tunnels
            .retain(|tunnel| tunnel.cf_tunnel_id != tunnel_id);
        remove_files = !reg.services.iter().any(|existing| {
            existing.name == svc_name
                && existing.cf_tunnel_id.as_deref() != Some(tunnel_id.as_str())
        });
    })?;
    if remove_files {
        let _ = std::fs::remove_file(state.cloudflare_token_path(&svc_name));
        let _ = std::fs::remove_file(state.cloudflare_pidfile_path(&svc_name));
    }
    println!("Deleted tunnel for {svc_name}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cfboot_remote(name: &str, hostname: &str, tunnel_id: &str) -> RemoteTunnel {
        RemoteTunnel {
            name: name.to_string(),
            profile: "work".to_string(),
            hostname: hostname.to_string(),
            cf_tunnel_id: tunnel_id.to_string(),
            cf_zone_id: "zone1".to_string(),
            cf_dns_record_id: Some("dns-1".to_string()),
        }
    }

    fn cfboot_service(name: &str, tunnel_id: Option<&str>) -> Service {
        Service {
            id: 1,
            name: name.to_string(),
            kind: crate::model::ServiceKind::Static,
            dir: Some(PathBuf::from("/tmp/site")),
            port: 3000,
            local_url: "http://127.0.0.1:3000".to_string(),
            public_url: Some("https://app.example.com".to_string()),
            worker_pid: 4242,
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
    fn tunnel_id_target_selects_exactly_that_row() {
        let tunnels = vec![
            cfboot_remote("app", "a.example.com", "tid-1"),
            cfboot_remote("app", "b.example.com", "tid-2"),
        ];
        let svc = cfboot_service("app", Some("tid-2"));
        let selected = ledger_row_for_delete(&tunnels, Some(&svc), "tid-1")
            .expect("an id target must not be ambiguous")
            .expect("tid-1 row");
        assert_eq!(selected.cf_tunnel_id, "tid-1");
        assert_eq!(selected.hostname, "a.example.com");
    }

    #[test]
    fn name_target_matching_multiple_rows_is_refused_listing_each_candidate() {
        let tunnels = vec![
            cfboot_remote("app", "a.example.com", "tid-1"),
            cfboot_remote("app", "b.example.com", "tid-2"),
        ];
        let svc = cfboot_service("app", Some("tid-2"));
        let err = ledger_row_for_delete(&tunnels, Some(&svc), "app")
            .expect_err("multiple name matches must be refused");
        assert!(err.contains("tid-1  a.example.com"), "{err}");
        assert!(err.contains("tid-2  b.example.com"), "{err}");
        assert!(err.contains("by tunnel id"), "{err}");
    }

    #[test]
    fn single_name_match_selects_the_row_without_a_service() {
        let tunnels = vec![cfboot_remote("app", "a.example.com", "tid-1")];
        let selected = ledger_row_for_delete(&tunnels, None, "app")
            .expect("a single name match must resolve")
            .expect("tid-1 row");
        assert_eq!(selected.cf_tunnel_id, "tid-1");
    }

    #[test]
    fn live_service_disambiguates_a_single_row_with_a_different_id() {
        let tunnels = vec![cfboot_remote("app", "a.example.com", "tid-1")];
        let svc = cfboot_service("app", Some("tid-2"));
        let selected = ledger_row_for_delete(&tunnels, Some(&svc), "app").expect("must resolve");
        assert!(
            selected.is_none(),
            "the other tunnel's row must not be borrowed: {selected:?}"
        );
    }

    #[test]
    fn live_service_with_the_same_id_selects_its_row() {
        let tunnels = vec![cfboot_remote("app", "a.example.com", "tid-1")];
        let svc = cfboot_service("app", Some("tid-1"));
        let selected = ledger_row_for_delete(&tunnels, Some(&svc), "app")
            .expect("must resolve")
            .expect("tid-1 row");
        assert_eq!(selected.cf_tunnel_id, "tid-1");
    }
}
