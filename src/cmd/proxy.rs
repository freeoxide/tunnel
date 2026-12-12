use anyhow::ensure;

use super::start;
use crate::cli::BackendArgs;
use crate::cmd::doctor;
use crate::config::Config;
use crate::error::Result;
use crate::model::ServiceKind;
use crate::spawn;
use crate::state::StateDir;

pub async fn run(
    port: u16,
    name: Option<String>,
    foreground: bool,
    backend_args: BackendArgs,
) -> Result<()> {
    // CLI-level convenience ONLY — the worker never probes (cloudflared
    // connects lazily); hard error in both modes, no opt-out by design.
    ensure!(
        doctor::origin_alive(port),
        "nothing is listening on 127.0.0.1:{port} — start the server you want to \
         tunnel (or double-check the port number) first"
    );

    if foreground {
        start::run_foreground(None, name, Some(port), backend_args).await
    } else {
        run_background(port, name, backend_args).await
    }
}

async fn run_background(port: u16, name: Option<String>, backend_args: BackendArgs) -> Result<()> {
    let state = StateDir::new()?;

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| format!("proxy-{port}"));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    state.ensure()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name) = match start::reserve_entry(
        &state,
        ServiceKind::Proxy,
        None,
        format!("proxy-{port}"),
        port,
        name,
        0,
        false,
        Default::default(),
        &backend_args,
        &config,
        bootstrap.clone(),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(b) = &bootstrap {
                crate::backend::cleanup_failed_named_bootstrap(
                    &state,
                    &provisional,
                    &resolved_bootstrap,
                    b,
                )
                .await;
            }
            return Err(e);
        }
    };

    if let Some(b) = &bootstrap
        && let Err(e) = crate::backend::write_cloudflare_token(&state, &name, &b.tunnel_token)
    {
        start::remove_reservation(&state, id);
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
        return Err(e);
    }

    let worker_pid = match spawn::spawn_worker(id, &name, None, port) {
        Ok(pid) => pid,
        Err(e) => {
            start::remove_reservation(&state, id);
            if let Some(b) = &bootstrap {
                crate::backend::cleanup_failed_named_bootstrap(
                    &state,
                    &name,
                    &resolved_bootstrap,
                    b,
                )
                .await;
            }
            return Err(e);
        }
    };
    if let Err(e) = start::record_worker_pid(&state, id, worker_pid) {
        start::teardown(&state, id, worker_pid, "worker pid record").await;
        if let Some(b) = &bootstrap {
            crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b)
                .await;
        }
        return Err(e);
    }

    let result = start::poll_for_url(&state, id, &name, worker_pid).await;
    if result.is_err()
        && let Some(b) = &bootstrap
    {
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
    }
    result
}
