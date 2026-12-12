use std::sync::Arc;

use anyhow::{Context, ensure};

use super::start;
use crate::backend::{DrainSink, TunnelSpec};
use crate::cli::BackendArgs;
use crate::config::Config;
use crate::error::Result;
use crate::model::ServiceKind;
use crate::port;
use crate::server::hook_server::{self, HookLog};
use crate::spawn;
use crate::state::StateDir;

pub async fn run(
    port: Option<u16>,
    name: Option<String>,
    foreground: bool,
    keep: Option<u16>,
    backend_args: BackendArgs,
) -> Result<()> {
    let port = match port {
        Some(p) => {
            ensure!(
                port::is_port_free(p),
                "port {p} is already in use — ft's hook origin needs to bind it \
                 (is another instance still running?)"
            );
            p
        }
        None => port::allocate_free_port()?,
    };
    let keep = keep.unwrap_or(hook_server::DEFAULT_KEEP);

    if foreground {
        run_foreground(port, name, keep, backend_args).await
    } else {
        run_background(port, name, keep, backend_args).await
    }
}

async fn open_hook_log(
    state: &StateDir,
    name: &str,
    keep: u16,
) -> Result<Arc<std::sync::Mutex<HookLog>>> {
    let state = state.clone();
    let name = name.to_string();
    tokio::task::spawn_blocking(move || {
        state.ensure_service_dir(&name)?;
        let path = state
            .service_dir(&name)
            .join(hook_server::REQUESTS_FILENAME);
        let log = HookLog::load(path.clone(), usize::from(keep))
            .with_context(|| format!("opening hook request store {}", path.display()))?;
        Ok(Arc::new(std::sync::Mutex::new(log)))
    })
    .await
    .context("joining the hook request store load task")?
}

async fn run_background(
    port: u16,
    name: Option<String>,
    keep: u16,
    backend_args: BackendArgs,
) -> Result<()> {
    let state = StateDir::new()?;

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| format!("hook-{port}"));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    state.ensure()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name) = match start::reserve_entry(
        &state,
        ServiceKind::Hook,
        None,
        format!("hook-{port}"),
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

    let worker_pid = match spawn::spawn_hook_worker(id, &name, port, keep) {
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

enum ReaderExit {
    ChildExited,
    Signal,
}

async fn run_foreground(
    port: u16,
    name: Option<String>,
    keep: u16,
    backend_args: BackendArgs,
) -> Result<()> {
    use crate::server::static_server;

    let state = StateDir::new()?;
    state.ensure()?;

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| format!("hook-{port}"));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name) = match start::reserve_entry(
        &state,
        ServiceKind::Hook,
        None,
        format!("hook-{port}"),
        port,
        name,
        std::process::id(),
        true,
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

    let _entry = start::EntryGuard::new(state.clone(), id);

    if let Some(b) = &bootstrap
        && let Err(e) = crate::backend::write_cloudflare_token(&state, &name, &b.tunnel_token)
    {
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
        return Err(e);
    }

    #[cfg(unix)]
    let mut sig_term =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(handler) => handler,
            Err(e) => {
                if let Some(b) = &bootstrap {
                    crate::backend::cleanup_failed_named_bootstrap(
                        &state,
                        &name,
                        &resolved_bootstrap,
                        b,
                    )
                    .await;
                }
                return Err(e).context("installing SIGTERM handler");
            }
        };

    let hook_log = match open_hook_log(&state, &name, keep).await {
        Ok(log) => log,
        Err(e) => {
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
    let router = hook_server::router(hook_log);
    let mut server_handle = tokio::spawn(async move {
        if let Err(e) = static_server::serve(router, port).await {
            tracing::error!(%e, "hook server exited with error");
        }
    });

    let resolved = match crate::backend::resolve_backend(&backend_args, &config, &name, id) {
        Ok(resolved) => resolved,
        Err(e) => {
            server_handle.abort();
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
    let spec = TunnelSpec {
        service_id: id,
        name: name.clone(),
        local_port: port,
        service_dir: state.service_dir(&name),
        tunnel_log: state.tunnel_log(&name),
    };
    let mut session = match crate::backend::spawn_and_drain(
        &state,
        &resolved,
        &spec,
        DrainSink::LogAndPrint {
            name: name.clone(),
            local_port: port,
        },
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            server_handle.abort();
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
    crate::backend::record_tunnel_pid(&state, id, session.tunnel_pid);

    #[cfg(unix)]
    let exit_reason = tokio::select! {
        status = session.child.wait() => {
            match status {
                Ok(s) => tracing::info!(?s, "cloudflared exited"),
                Err(e) => tracing::error!(%e, "waiting on cloudflared failed"),
            }
            ReaderExit::ChildExited
        }
        _ = sig_term.recv() => {
            tracing::info!("received SIGTERM, shutting down foreground hook");
            ReaderExit::Signal
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down foreground hook");
            ReaderExit::Signal
        }
    };
    #[cfg(not(unix))]
    let exit_reason = tokio::select! {
        status = session.child.wait() => {
            match status {
                Ok(s) => tracing::info!(?s, "cloudflared exited"),
                Err(e) => tracing::error!(%e, "waiting on cloudflared failed"),
            }
            ReaderExit::ChildExited
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down foreground hook");
            ReaderExit::Signal
        }
    };

    session
        .shutdown(matches!(exit_reason, ReaderExit::Signal))
        .await;

    match tokio::time::timeout(start::SERVER_SHUTDOWN_TIMEOUT, &mut server_handle).await {
        Ok(_) => {}
        Err(_) => {
            tracing::warn!(
                "hook server did not drain within {:?}, aborting",
                start::SERVER_SHUTDOWN_TIMEOUT
            );
            server_handle.abort();
        }
    }

    Ok(())
}
