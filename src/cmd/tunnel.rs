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
    let Some(svc) = Registry::load(&state)?.find(&target).cloned() else {
        bail!("no service matches '{target}'");
    };
    if svc.backend != TunnelBackendKind::CloudflareNamed {
        bail!(
            "service '{}' is not a Cloudflare named tunnel; `ft tunnel delete` only removes remote Cloudflare tunnels",
            svc.name
        );
    }
    let config = Config::load_default()?;
    let profile_name = svc
        .profile
        .clone()
        .ok_or_else(|| anyhow::anyhow!("service '{}' has no backend profile recorded", svc.name))?;
    let Some(ProfileConfig::CloudflareNamed(profile)) = config.profiles.get(&profile_name) else {
        bail!("profile '{profile_name}' is not a cloudflare-named profile in the config file");
    };
    let tunnel_id = svc
        .cf_tunnel_id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "service '{}' has no Cloudflare tunnel id recorded",
                svc.name
            )
        })?;
    let zone_id = svc
        .cf_zone_id
        .clone()
        .unwrap_or_else(|| profile.zone_id.clone());
    let api_token = crate::cloudflare_api::api_token_from_env(&profile.api_token_env)?;
    let base_url = profile
        .api_base_url
        .clone()
        .unwrap_or_else(|| crate::cloudflare_api::DEFAULT_API_BASE_URL.to_string());
    crate::cmd::kill::teardown_service(&state, &svc).await;
    if let Err(e) = crate::cloudflare_api::delete_tunnel_async(
        base_url,
        api_token,
        profile.account_id.clone(),
        Some(zone_id),
        svc.cf_dns_record_id.clone(),
        tunnel_id,
    )
    .await
    {
        bail!(
            "failed to delete the remote Cloudflare tunnel for '{}': {e} — the registry entry was kept; retry with `ft tunnel delete {}`",
            svc.name,
            svc.name
        );
    }
    Registry::update(&state, |reg| {
        reg.remove(svc.id);
    })?;
    let _ = std::fs::remove_file(state.cloudflare_token_path(&svc.name));
    let _ = std::fs::remove_file(state.cloudflare_pidfile_path(&svc.name));
    println!("Deleted tunnel for {}", svc.name);
    Ok(())
}
