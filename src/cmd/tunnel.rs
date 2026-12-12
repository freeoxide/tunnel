use anyhow::bail;

use crate::config::{Config, ProfileConfig};
use crate::error::Result;
use crate::model::{Registry, TunnelBackendKind};
use crate::state::StateDir;

pub async fn run(target: String) -> Result<()> {
    delete(target).await
}

pub async fn delete(target: String) -> Result<()> {
    let state = StateDir::new()?;
    let registry = Registry::load(&state)?;
    let svc = registry.find(&target).cloned();
    let ledger = registry
        .tunnels
        .iter()
        .find(|tunnel| tunnel.name == target || tunnel.cf_tunnel_id == target)
        .cloned();
    if svc.is_none() && ledger.is_none() {
        bail!("no service matches '{target}'");
    }
    if let Some(svc) = &svc {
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
    let (svc_name, profile_name) = match (&svc, &ledger) {
        (Some(svc), _) => (
            svc.name.clone(),
            svc.profile.clone().ok_or_else(|| {
                anyhow::anyhow!("service '{}' has no backend profile recorded", svc.name)
            })?,
        ),
        (None, Some(ledger)) => (ledger.name.clone(), ledger.profile.clone()),
        (None, None) => bail!("no service matches '{target}'"),
    };
    let config = Config::load_default()?;
    let Some(ProfileConfig::CloudflareNamed(profile)) = config.profiles.get(&profile_name) else {
        bail!("profile '{profile_name}' is not a cloudflare-named profile in the config file");
    };
    let tunnel_id = svc
        .as_ref()
        .and_then(|svc| svc.cf_tunnel_id.clone())
        .or_else(|| ledger.as_ref().map(|entry| entry.cf_tunnel_id.clone()))
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("service '{svc_name}' has no Cloudflare tunnel id recorded")
        })?;
    let zone_id = svc
        .as_ref()
        .and_then(|svc| svc.cf_zone_id.clone())
        .or_else(|| ledger.as_ref().map(|entry| entry.cf_zone_id.clone()))
        .unwrap_or_else(|| profile.zone_id.clone());
    let dns_record_id = svc
        .as_ref()
        .and_then(|svc| svc.cf_dns_record_id.clone())
        .or_else(|| {
            ledger
                .as_ref()
                .and_then(|entry| entry.cf_dns_record_id.clone())
        });
    let api_token = crate::cloudflare_api::api_token_from_env(&profile.api_token_env)?;
    let base_url = profile
        .api_base_url
        .clone()
        .unwrap_or_else(|| crate::cloudflare_api::DEFAULT_API_BASE_URL.to_string());
    if let Some(svc) = &svc {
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
        bail!(
            "failed to delete the remote Cloudflare tunnel for '{svc_name}': {e} — the registry entry was kept; retry with `ft tunnel delete {svc_name}`"
        );
    }
    let svc_id = svc.as_ref().map(|svc| svc.id);
    Registry::update(&state, |reg| {
        if let Some(id) = svc_id {
            reg.remove(id);
        }
        reg.tunnels
            .retain(|tunnel| tunnel.cf_tunnel_id != tunnel_id);
    })?;
    let _ = std::fs::remove_file(state.cloudflare_token_path(&svc_name));
    let _ = std::fs::remove_file(state.cloudflare_pidfile_path(&svc_name));
    println!("Deleted tunnel for {svc_name}");
    Ok(())
}
