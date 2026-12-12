use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, bail, ensure};

use super::{POLL_INTERVAL, POLL_TIMEOUT};
use crate::backend::{DrainSink, TunnelSpec};
use crate::cli::BackendArgs;
use crate::cmd::start::{
    EntryGuard, SERVER_SHUTDOWN_TIMEOUT, fail_start, fail_timeout, is_sensitive_dir,
    remove_reservation, resolve_dir, teardown,
};
use crate::config::Config;
use crate::error::Result;
use crate::model::{Registry, Service, ServiceKind};
use crate::name;
use crate::output;
use crate::port;
use crate::proc;
use crate::server::drop_server::{self, DropStore};
use crate::spawn;
use crate::state::StateDir;

pub async fn run(
    dir: PathBuf,
    port: Option<u16>,
    name: Option<String>,
    foreground: bool,
    token: Option<String>,
    max_size: Option<u64>,
    backend_args: BackendArgs,
) -> Result<()> {
    let dir = resolve_dir(&dir)?;
    ensure!(
        !is_sensitive_dir(&dir),
        "refusing to use {} as a drop bucket: it is a sensitive directory, and \
         uploads WRITE into it through a public tunnel",
        dir.display()
    );

    let port = match port {
        Some(p) => {
            ensure!(
                port::is_port_free(p),
                "port {p} is already in use — ft's drop origin needs to bind it \
                 (is another instance still running?)"
            );
            p
        }
        None => port::allocate_free_port()?,
    };

    let token = resolve_token(token)?;
    let max_size = max_size.unwrap_or(drop_server::DEFAULT_MAX_SIZE);

    if foreground {
        run_foreground(dir, port, name, token, max_size, backend_args).await
    } else {
        run_background(dir, port, name, token, max_size, backend_args).await
    }
}

fn resolve_token(token: Option<String>) -> Result<String> {
    match token {
        Some(t) => {
            let t = t.trim();
            ensure!(!t.is_empty(), "--token must be a non-empty secret");
            Ok(t.to_string())
        }
        None => drop_server::generate_token().context("generating an upload token"),
    }
}

async fn run_background(
    dir: PathBuf,
    port: u16,
    name: Option<String>,
    token: String,
    max_size: u64,
    backend_args: BackendArgs,
) -> Result<()> {
    let state = StateDir::new()?;

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| format!("drop-{port}"));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    state.ensure()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name, service_dir) = match reserve_entry(
        &state,
        &dir,
        port,
        name,
        0,
        false,
        &backend_args,
        &config,
        bootstrap.clone(),
    ) {
        Ok(triple) => triple,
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
        remove_reservation(&state, id);
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
        return Err(e);
    }

    if let Err(e) = drop_server::store_token(&service_dir, &token) {
        remove_reservation(&state, id);
        if let Some(b) = &bootstrap {
            crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b)
                .await;
        }
        return Err(e)
            .with_context(|| format!("storing the drop token in {}", service_dir.display()));
    }

    let worker_pid = match spawn::spawn_drop_worker(id, &name, &dir, port, max_size) {
        Ok(pid) => pid,
        Err(e) => {
            remove_reservation(&state, id);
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
    if let Err(e) = Registry::update(&state, |reg| {
        if let Some(svc) = reg.find_mut(&id.to_string()) {
            svc.worker_pid = worker_pid;
        }
    }) {
        teardown(&state, id, worker_pid, "worker pid record").await;
        if let Some(b) = &bootstrap {
            crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b)
                .await;
        }
        return Err(e);
    }

    let result = poll_for_published_service(&state, id, &name, worker_pid).await;
    if result.is_err()
        && let Some(b) = &bootstrap
    {
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
    }
    let svc = result?;
    output::print_started(&svc);
    output::print_drop_token(&token, svc.public_url.as_deref().unwrap_or(""));
    Ok(())
}

async fn poll_for_published_service(
    state: &StateDir,
    id: u64,
    name: &str,
    worker_pid: u32,
) -> Result<Service> {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            break;
        }

        let snapshot = match Registry::load(state) {
            Ok(reg) => reg.find(&id.to_string()).cloned(),
            Err(e) => {
                teardown(state, id, worker_pid, "registry read error").await;
                return Err(e).context("re-reading the registry during the drop start poll");
            }
        };

        match snapshot {
            Some(svc) if svc.public_url.is_some() => return Ok(svc),
            Some(svc) if !proc::pid_alive(svc.worker_pid) => {
                fail_start(state, id, name, worker_pid).await?;
            }
            Some(_) => {
                if !proc::pid_alive(worker_pid) {
                    fail_start(state, id, name, worker_pid).await?;
                }
            }
            None => {
                fail_start(state, id, name, worker_pid).await?;
            }
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    fail_timeout(state, id, name, worker_pid)
        .await
        .map(|()| unreachable!("fail_timeout always returns Err"))
}

#[allow(clippy::too_many_arguments)]
fn reserve_entry(
    state: &StateDir,
    dir: &Path,
    port: u16,
    name: Option<String>,
    worker_pid: u32,
    foreground: bool,
    backend_args: &BackendArgs,
    config: &Config,
    bootstrap: Option<crate::backend::NamedBootstrap>,
) -> Result<(u64, String, PathBuf)> {
    Registry::update(state, |reg| -> Result<(u64, String, PathBuf)> {
        if let Some(other) = find_drop_dir_conflict(reg, dir) {
            bail!(
                "directory {} is already the upload target of drop service \
                 '{other}' — one bucket, one owner (a second drop origin on \
                 the same directory would race its writes and stack its \
                 total-cap allowance)",
                dir.display()
            );
        }
        let name = match &name {
            Some(n) => {
                name::validate_name(n)?;
                ensure!(!reg.name_exists(n), "a service named '{n}' already exists");
                n.clone()
            }
            None => name::unique_name(reg, &format!("drop-{port}")),
        };
        let service_dir = state.ensure_service_dir(&name)?;
        let id = reg.allocate_id();
        let resolved = crate::backend::resolve_backend(backend_args, config, &name, id)?;
        if let Some(b) = &bootstrap
            && let Some(profile) = resolved.profile()
            && let Some(hostname) = resolved.hostname()
        {
            reg.upsert_remote_tunnel(crate::model::RemoteTunnel {
                name: name.clone(),
                profile: profile.to_string(),
                hostname: hostname.to_string(),
                cf_tunnel_id: b.tunnel_id.clone(),
                cf_zone_id: b.zone_id.clone(),
                cf_dns_record_id: b.dns_record_id.clone(),
            });
        }
        reg.services.push(Service {
            id,
            name: name.clone(),
            kind: ServiceKind::Drop,
            dir: Some(dir.to_path_buf()),
            port,
            local_url: format!("http://127.0.0.1:{port}"),
            public_url: None,
            worker_pid,
            tunnel_pid: None,
            command_pid: None,
            static_flags: Default::default(),
            created_at: crate::model::now_utc(),
            state_dir: service_dir.clone(),
            foreground,
            backend: resolved.kind(),
            profile: resolved.profile().map(str::to_string),
            hostname: resolved.hostname().map(str::to_string),
            subdomain: resolved.subdomain().map(str::to_string),
            cf_tunnel_id: bootstrap
                .as_ref()
                .map(|b| b.tunnel_id.clone())
                .or(match &resolved {
                    crate::backend::ResolvedBackend::CloudflareNamed(p) => p.cf_tunnel_id.clone(),
                    _ => None,
                }),
            cf_zone_id: bootstrap
                .as_ref()
                .map(|b| b.zone_id.clone())
                .or(match &resolved {
                    crate::backend::ResolvedBackend::CloudflareNamed(p) => Some(p.zone_id.clone()),
                    _ => None,
                }),
            cf_dns_record_id: bootstrap.and_then(|b| b.dns_record_id.clone()),
        });
        Ok((id, name, service_dir))
    })?
}

fn find_drop_dir_conflict(reg: &Registry, dir: &Path) -> Option<String> {
    let target = std::fs::canonicalize(dir).ok()?;
    reg.services
        .iter()
        .filter(|svc| svc.kind == ServiceKind::Drop)
        .find_map(|svc| {
            let d = svc.dir.as_ref()?;
            std::fs::canonicalize(d)
                .is_ok_and(|resolved| resolved == target)
                .then(|| svc.name.clone())
        })
}

enum ReaderExit {
    ChildExited,
    Signal,
}

async fn run_foreground(
    dir: PathBuf,
    port: u16,
    name: Option<String>,
    token: String,
    max_size: u64,
    backend_args: BackendArgs,
) -> Result<()> {
    use crate::server::static_server;

    let state = StateDir::new()?;
    state.ensure()?;

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| format!("drop-{port}"));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name, service_dir) = match reserve_entry(
        &state,
        &dir,
        port,
        name,
        std::process::id(),
        true,
        &backend_args,
        &config,
        bootstrap.clone(),
    ) {
        Ok(triple) => triple,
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

    let _entry = EntryGuard::new(state.clone(), id);

    if let Some(b) = &bootstrap
        && let Err(e) = crate::backend::write_cloudflare_token(&state, &name, &b.tunnel_token)
    {
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
        return Err(e);
    }

    if let Err(e) = drop_server::store_token(&service_dir, &token) {
        if let Some(b) = &bootstrap {
            crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b)
                .await;
        }
        return Err(e)
            .with_context(|| format!("storing the drop token in {}", service_dir.display()));
    }

    // Install the SIGTERM handler BEFORE spawning server + cloudflared: on
    // failure the `?` leaves only the guard-protected entry, no orphans.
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

    let store = match DropStore::open(&dir, token.clone(), max_size, drop_server::MAX_TOTAL_STORE) {
        Ok(store) => store,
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
            return Err(e).with_context(|| format!("opening the drop bucket at {}", dir.display()));
        }
    };
    let router = drop_server::router(store);
    let mut server_handle = tokio::spawn(async move {
        if let Err(e) = static_server::serve(router, port).await {
            tracing::error!(%e, "drop server exited with error");
        }
    });

    output::print_drop_token(&token, &format!("http://127.0.0.1:{port}"));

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
        service_dir: service_dir.clone(),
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
            tracing::info!("received SIGTERM, shutting down foreground drop");
            ReaderExit::Signal
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down foreground drop");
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
            tracing::info!("received Ctrl-C, shutting down foreground drop");
            ReaderExit::Signal
        }
    };

    session
        .shutdown(matches!(exit_reason, ReaderExit::Signal))
        .await;

    match tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, &mut server_handle).await {
        Ok(_) => {}
        Err(_) => {
            tracing::warn!(
                "drop server did not drain within {:?}, aborting",
                SERVER_SHUTDOWN_TIMEOUT
            );
            server_handle.abort();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn drop_service(id: u64, name: &str, dir: Option<PathBuf>) -> Service {
        Service {
            id,
            name: name.to_string(),
            kind: ServiceKind::Drop,
            dir,
            port: 9000,
            local_url: "http://127.0.0.1:9000".to_string(),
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

    fn static_service(id: u64, name: &str, dir: Option<PathBuf>) -> Service {
        Service {
            kind: ServiceKind::Static,
            ..drop_service(id, name, dir)
        }
    }

    fn registry_of(services: Vec<Service>) -> Registry {
        Registry {
            next_id: services.len() as u64 + 1,
            services,
            tunnels: Vec::new(),
        }
    }

    #[test]
    fn resolve_token_trims_once_and_refuses_whitespace_only() {
        assert_eq!(
            resolve_token(Some("  sekrit  ".to_string())).expect("padded token"),
            "sekrit",
            "edge whitespace must be trimmed exactly once, at this boundary"
        );
        assert_eq!(
            resolve_token(Some("tok".to_string())).expect("clean token"),
            "tok",
            "a clean token passes through unchanged"
        );
        let err = resolve_token(Some("   ".to_string()))
            .expect_err("a whitespace-only token authenticates nothing");
        assert!(
            err.to_string()
                .contains("--token must be a non-empty secret"),
            "the refusal must name the rule, got: {err}"
        );
    }

    #[test]
    fn resolve_token_mints_when_omitted() {
        let minted = resolve_token(None).expect("minted token");
        assert_eq!(minted.len(), 64);
        assert!(
            minted
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn conflict_found_for_the_same_directory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bucket = tmp.path().join("bucket");
        std::fs::create_dir_all(&bucket).expect("mkdir");
        let reg = registry_of(vec![drop_service(1, "first", Some(bucket.clone()))]);
        assert_eq!(
            find_drop_dir_conflict(&reg, &bucket).as_deref(),
            Some("first")
        );
    }

    #[test]
    fn conflict_found_through_path_aliases() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).expect("mkdir");
        let reg = registry_of(vec![drop_service(1, "first", Some(real.clone()))]);

        std::fs::create_dir_all(tmp.path().join("other")).expect("mkdir other");
        let dotted = tmp.path().join("other").join("..").join("real");
        assert_eq!(
            find_drop_dir_conflict(&reg, &dotted).as_deref(),
            Some("first"),
            "a ..-spelled alias must resolve to the same bucket"
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, tmp.path().join("alias")).expect("symlink");
            assert_eq!(
                find_drop_dir_conflict(&reg, &tmp.path().join("alias")).as_deref(),
                Some("first"),
                "a symlinked alias must resolve to the same bucket"
            );
        }
    }

    #[test]
    fn different_directory_is_no_conflict() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).expect("mkdir a");
        std::fs::create_dir_all(&b).expect("mkdir b");
        let reg = registry_of(vec![drop_service(1, "first", Some(a))]);
        assert_eq!(find_drop_dir_conflict(&reg, &b), None);
    }

    #[test]
    fn static_publish_of_the_same_directory_is_no_conflict() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bucket = tmp.path().join("bucket");
        std::fs::create_dir_all(&bucket).expect("mkdir");
        let reg = registry_of(vec![static_service(1, "site", Some(bucket.clone()))]);
        assert_eq!(find_drop_dir_conflict(&reg, &bucket), None);
    }

    #[test]
    fn unresolvable_existing_dir_is_no_conflict() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bucket = tmp.path().join("bucket");
        std::fs::create_dir_all(&bucket).expect("mkdir");
        let reg = registry_of(vec![
            drop_service(1, "ghost", Some(tmp.path().join("missing"))),
            drop_service(2, "hand-edited", None),
        ]);
        assert_eq!(find_drop_dir_conflict(&reg, &bucket), None);
    }

    #[test]
    fn unresolvable_requested_dir_is_no_conflict() {
        let reg = registry_of(vec![drop_service(1, "first", None)]);
        assert_eq!(
            find_drop_dir_conflict(&reg, std::path::Path::new("/no/such/dir")),
            None
        );
    }

    #[cfg(unix)]
    struct DropPollDecoyWorker {
        child: std::process::Child,
    }

    #[cfg(unix)]
    impl DropPollDecoyWorker {
        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    #[cfg(unix)]
    impl Drop for DropPollDecoyWorker {
        fn drop(&mut self) {
            let pgid = self.child.id();
            let _ = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("kill -9 -{pgid}"))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = self.child.wait();
        }
    }

    #[cfg(unix)]
    fn spawn_drop_poll_decoy_worker() -> DropPollDecoyWorker {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("sh")
            .args(["-c", "while :; do sleep 30; done", "run-worker"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawning decoy drop poll worker");
        let decoy = DropPollDecoyWorker { child };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if crate::proc::pid_alive(decoy.pid()) {
                return decoy;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("decoy worker {} never became probe-ready", decoy.pid());
    }

    #[cfg(unix)]
    fn drop_poll_state() -> (tempfile::TempDir, StateDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure state dir");
        Registry::default()
            .save(&state)
            .expect("seed empty registry");
        (tmp, state)
    }

    #[cfg(unix)]
    fn seed_drop_poll_entry(state: &StateDir, id: u64, worker_pid: u32) {
        Registry::update(state, |reg| {
            let mut svc = drop_service(id, &format!("svc-{id}"), None);
            svc.worker_pid = worker_pid;
            reg.services.push(svc);
        })
        .expect("seed drop poll entry");
    }

    #[cfg(unix)]
    fn wait_for_drop_poll_decoy_exit(child: &mut std::process::Child) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if child.try_wait().expect("try_wait decoy").is_some() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        child.try_wait().expect("try_wait decoy").is_some()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn poll_for_published_service_observes_a_url_published_without_an_mtime_change() {
        let (_tmp, state) = drop_poll_state();
        let decoy = spawn_drop_poll_decoy_worker();
        let id = 81;
        seed_drop_poll_entry(&state, id, decoy.pid());
        let registry = state.registry_path();
        let mtime = std::fs::metadata(&registry)
            .expect("registry metadata")
            .modified()
            .expect("registry mtime");
        Registry::update(&state, |reg| {
            if let Some(svc) = reg.find_mut(&id.to_string()) {
                svc.public_url = Some("https://drop-poll.example.com".to_string());
            }
        })
        .expect("publish the URL");
        std::fs::File::options()
            .write(true)
            .open(&registry)
            .expect("open registry")
            .set_modified(mtime)
            .expect("restore the registry mtime");

        let svc = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::poll_for_published_service(&state, id, &format!("svc-{id}"), decoy.pid()),
        )
        .await
        .expect("the poll must observe the published URL promptly")
        .expect("the poll must return the published service");
        assert_eq!(
            svc.public_url.as_deref(),
            Some("https://drop-poll.example.com")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn poll_for_published_service_tears_down_the_worker_when_the_registry_is_unreadable() {
        let (_tmp, state) = drop_poll_state();
        let mut decoy = spawn_drop_poll_decoy_worker();
        let id = 82;
        seed_drop_poll_entry(&state, id, decoy.pid());
        let registry = state.registry_path();
        std::fs::write(&registry, b"@@garbage@@").expect("corrupt the registry");
        std::fs::write(registry.with_extension("json.bak"), b"@@garbage@@")
            .expect("corrupt the registry backup");

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::poll_for_published_service(&state, id, &format!("svc-{id}"), decoy.pid()),
        )
        .await
        .expect("the poll must fail promptly on an unreadable registry");
        let err = result.expect_err("an unreadable registry must fail the poll");
        assert!(
            format!("{err:#}").contains("re-reading the registry during the drop start poll"),
            "the read error must name the drop start poll: {err:#}"
        );
        assert!(
            wait_for_drop_poll_decoy_exit(&mut decoy.child),
            "the unreadable-registry poll must tear the worker down"
        );
    }
}
