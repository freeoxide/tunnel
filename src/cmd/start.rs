use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use tokio::io::{AsyncBufReadExt, BufReader};

use super::{POLL_INTERVAL, POLL_TIMEOUT};
use crate::backend::{DrainSink, TunnelSpec};
use crate::cli::BackendArgs;
use crate::config::Config;
use crate::error::Result;
use crate::model::{Registry, Service, ServiceKind, StaticFlags};
use crate::name;
use crate::output;
use crate::port;
use crate::proc;
use crate::spawn;
use crate::state::StateDir;

const LAST_REASON_CAP: u64 = 16 * 1024;
/// Bound on draining in-flight requests on Ctrl-C before the server task is
/// aborted, so a stuck request can't hang the foreground. Shared by the
/// foreground flows (hook, drop) and the worker.
pub(crate) const SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

/// Entry point for the START command. `dir` defaults to `.`; an empty
/// `--token` value is refused (empty secret = lockout or "no auth" misread).
pub async fn run(
    dir: Option<PathBuf>,
    name: Option<String>,
    port: Option<u16>,
    foreground: bool,
    yes: bool,
    static_flags: StaticFlags,
    backend_args: BackendArgs,
) -> Result<()> {
    let dir = dir.unwrap_or_else(|| PathBuf::from("."));
    let dir = resolve_dir(&dir)?;
    confirm_sensitive(&dir, yes)?;
    if let Some(token) = &static_flags.token {
        ensure!(
            !token.trim().is_empty(),
            "--token must be a non-empty secret"
        );
    }

    if foreground {
        run_foreground_with_options(dir.as_path(), name, port, static_flags, backend_args).await
    } else {
        run_background(&dir, name, port, static_flags, backend_args).await
    }
}

fn confirm_sensitive(dir: &Path, yes: bool) -> Result<()> {
    if !is_sensitive_dir(dir) {
        return Ok(());
    }
    use std::io::{IsTerminal, Write};
    eprintln!(
        "[!] Publishing '{}' to the PUBLIC internet via a public tunnel.",
        dir.display()
    );
    eprintln!("    Anyone with the URL can read its contents. Dotfiles are refused by default.");

    if yes {
        eprintln!("    (--yes given; proceeding)");
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "refusing to publish a sensitive directory ({}) non-interactively; \
             re-run with --yes to confirm",
            dir.display()
        );
    }
    eprint!("    Proceed? [y/N] ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    if !line.trim().eq_ignore_ascii_case("y") {
        bail!("aborted");
    }
    Ok(())
}

/// True for dirs whose wholesale public exposure is almost certainly a
/// mistake: root and well-known system dirs, `$HOME` or any ancestor, and
/// anything overlapping ft's state tree; unresolvable paths fail CLOSED.
pub(crate) fn is_sensitive_dir(dir: &Path) -> bool {
    let Ok(dir) = std::fs::canonicalize(dir) else {
        return true;
    };

    const DENYLIST: &[&str] = &[
        "/", "/etc", "/root", "/var", "/home", "/Users", "/proc", "/sys", "/dev",
    ];
    if DENYLIST
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .any(|d| dir == d)
    {
        return true;
    }

    let home_overlapped = match directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) {
        Some(home) => {
            let home = std::fs::canonicalize(&home).unwrap_or(home);
            home.starts_with(&dir)
        }
        None => true,
    };

    let state_overlap = match crate::state::StateDir::new() {
        Ok(state) => state_overlapped(&dir, state.root()),
        Err(_) => true,
    };

    home_overlapped || state_overlap
}

fn canonicalize_ancestor(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            return match path.strip_prefix(ancestor) {
                Ok(suffix) => canonical.join(suffix),
                Err(_) => canonical,
            };
        }
    }
    path.to_path_buf()
}

fn state_overlapped(dir: &Path, root: &Path) -> bool {
    let root = canonicalize_ancestor(root);
    dir == root || dir.starts_with(&root) || root.starts_with(dir)
}

pub(crate) fn resolve_dir(dir: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(dir)
        .with_context(|| format!("resolving directory {}", dir.display()))?;

    if !abs.exists() {
        bail!("directory '{}' does not exist", abs.display());
    }
    if !abs.is_dir() {
        bail!("'{}' is not a directory", abs.display());
    }
    if !is_readable(&abs) {
        bail!("directory '{}' is not readable", abs.display());
    }
    Ok(abs)
}

fn is_readable(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok()
}

async fn run_background(
    dir: &Path,
    name: Option<String>,
    port: Option<u16>,
    static_flags: StaticFlags,
    backend_args: BackendArgs,
) -> Result<()> {
    let state = StateDir::new()?;

    let port = match port {
        Some(p) => {
            ensure!(
                p != 0,
                "port 0 is reserved; pass an explicit port (1-65535) or omit --port"
            );
            ensure!(port::is_port_free(p), "port {p} is already in use");
            p
        }
        None => port::allocate_free_port()?,
    };

    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| name::generate_name(dir));
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;

    state.ensure()?;

    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;

    let (id, name) = match reserve_entry(
        &state,
        ServiceKind::Static,
        Some(dir),
        name::generate_name(dir),
        port,
        name,
        0,
        false,
        static_flags,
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
        remove_reservation(&state, id);
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
        return Err(e);
    }

    let worker_pid = match spawn::spawn_worker(id, &name, Some(dir), port) {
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
    if let Err(e) = record_worker_pid(&state, id, worker_pid) {
        teardown(&state, id, worker_pid, "worker pid record").await;
        if let Some(b) = &bootstrap {
            crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b)
                .await;
        }
        return Err(e);
    }

    let result = poll_for_url(&state, id, &name, worker_pid).await;
    if result.is_err()
        && let Some(b) = &bootstrap
    {
        crate::backend::cleanup_failed_named_bootstrap(&state, &name, &resolved_bootstrap, b).await;
    }
    result
}

/// Reserve name, id, and entry atomically under the registry lock — shared
/// by every start flow. `worker_pid: 0` + fresh `created_at` hold the entry
/// inside START_GRACE until the real pid lands; removal by id bypasses it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reserve_entry(
    state: &StateDir,
    kind: ServiceKind,
    dir: Option<&Path>,
    base: String,
    port: u16,
    name: Option<String>,
    worker_pid: u32,
    foreground: bool,
    static_flags: StaticFlags,
    backend_args: &BackendArgs,
    config: &Config,
    bootstrap: Option<crate::backend::NamedBootstrap>,
) -> Result<(u64, String)> {
    Registry::update(state, |reg| -> Result<(u64, String)> {
        let name = match &name {
            Some(n) => {
                name::validate_name(n)?;
                ensure!(!reg.name_exists(n), "a service named '{n}' already exists");
                n.clone()
            }
            None => name::unique_name(reg, &base),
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
            kind,
            dir: dir.map(|d| d.to_path_buf()),
            port,
            local_url: format!("http://127.0.0.1:{port}"),
            public_url: None,
            worker_pid,
            tunnel_pid: None,
            command_pid: None,
            static_flags,
            created_at: crate::model::now_utc(),
            state_dir: service_dir,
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
        Ok((id, name))
    })?
}

/// Release a reserved entry after the worker spawn failed (best-effort).
pub(crate) fn remove_reservation(state: &StateDir, id: u64) {
    if let Err(cleanup_err) = Registry::update(state, |reg| {
        reg.remove(id);
    }) {
        tracing::warn!(%cleanup_err, id, "failed to clean up registry entry after spawn failure");
    }
}

/// Record the real worker pid under the lock, keyed by id — a name may be
/// reused after a kill; an id is immune and matches the worker's lookup.
pub(crate) fn record_worker_pid(state: &StateDir, id: u64, worker_pid: u32) -> Result<()> {
    Registry::update(state, |reg| {
        if let Some(svc) = reg.find_mut(&id.to_string()) {
            svc.worker_pid = worker_pid;
        }
    })
}

/// Poll the registry for the worker's published public URL, failing fast if
/// the worker dies or the entry vanishes; a registry read error tears the
/// just-started service down and returns the error.
pub(crate) async fn poll_for_url(
    state: &StateDir,
    id: u64,
    name: &str,
    worker_pid: u32,
) -> Result<()> {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            break;
        }

        let snapshot = match Registry::load(state) {
            Ok(reg) => reg.find(&id.to_string()).cloned(),
            Err(e) => {
                teardown(state, id, worker_pid, "registry read error").await;
                return Err(e);
            }
        };

        match snapshot {
            Some(svc) if svc.public_url.is_some() => {
                output::print_started(&svc);
                return Ok(());
            }
            Some(svc) if !proc::pid_alive(svc.worker_pid) => {
                return fail_start(state, id, name, worker_pid).await;
            }
            Some(_) => {
                if !proc::pid_alive(worker_pid) {
                    return fail_start(state, id, name, worker_pid).await;
                }
            }
            None => {
                return fail_start(state, id, name, worker_pid).await;
            }
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    fail_timeout(state, id, name, worker_pid)
        .await
        .map(|never| match never {})
}

/// Group-kill the worker, remove the entry by id (bypasses the start-grace
/// guard — removing our own reservation is always allowed).
pub(crate) async fn teardown(state: &StateDir, id: u64, worker_pid: u32, what: &str) {
    proc::shutdown_process_group(worker_pid).await;
    if let Err(cleanup_err) = Registry::update(state, |reg| {
        reg.remove(id);
    }) {
        tracing::warn!(%cleanup_err, id, "failed to clean up registry entry after {what}");
    }
}

/// Tear the just-started service down and fail — the shared fail-fast arm of
/// the poll loops (worker death, vanished entry).
pub(crate) async fn fail_start(
    state: &StateDir,
    id: u64,
    name: &str,
    worker_pid: u32,
) -> Result<()> {
    teardown(state, id, worker_pid, "worker death").await;
    let reason = last_reason(state, name);
    bail!("worker for '{name}' exited before the tunnel came up{reason}")
}

/// Timed out waiting for the URL: tear the live worker down, remove the
/// entry, and bail.
pub(crate) async fn fail_timeout(
    state: &StateDir,
    id: u64,
    name: &str,
    worker_pid: u32,
) -> Result<std::convert::Infallible> {
    teardown(state, id, worker_pid, "URL timeout").await;
    let reason = last_reason(state, name);
    bail!("timed out waiting for the tunnel URL{reason}")
}

/// Best-effort last non-empty log line for a start-failure message:
/// `tunnel.log` first (cloudflared errors), then `worker.log`.
pub(crate) fn last_reason(state: &StateDir, name: &str) -> String {
    let pick = [state.tunnel_log(name), state.worker_log(name)]
        .into_iter()
        .find_map(|p| last_line(&p));
    match pick {
        Some(line) => format!(":\n  {line}"),
        None => String::new(),
    }
}

/// The last non-empty line of `path`, reading at most `LAST_REASON_CAP`
/// trailing bytes so a chatty log cannot slurp megabytes into memory.
pub(crate) fn last_line(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > LAST_REASON_CAP {
        file.seek(SeekFrom::Start(len - LAST_REASON_CAP)).ok()?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let text: &str = if len > LAST_REASON_CAP {
        match text.find('\n') {
            Some(i) => &text[i + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };
    text.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(str::to_owned)
}

/// RAII guard removing a reserved entry on drop — every exit path (early `?`,
/// spawn failure, panic, return). Shared with the hook foreground flow.
pub(crate) struct EntryGuard {
    state: StateDir,
    id: u64,
}

impl EntryGuard {
    pub(crate) fn new(state: StateDir, id: u64) -> Self {
        Self { state, id }
    }
}

impl Drop for EntryGuard {
    fn drop(&mut self) {
        if let Err(e) = Registry::update(&self.state, |reg| {
            reg.remove(self.id);
        }) {
            tracing::warn!(%e, id = self.id, "failed to clean up foreground registry entry on drop");
        }
    }
}

/// Foreground flow: run origin + tunnel in-process until cloudflared exits,
/// Ctrl-C, or (Unix) SIGTERM — what `ft kill` uses from another terminal.
pub(crate) async fn run_foreground(
    dir: Option<&Path>,
    name: Option<String>,
    port: Option<u16>,
    backend_args: BackendArgs,
) -> Result<()> {
    run_foreground_inner(dir, name, port, None, StaticFlags::default(), backend_args).await
}

/// `ft <dir> --foreground` with static-origin flags applied to the server
/// and persisted on the reserved entry.
pub(crate) async fn run_foreground_with_options(
    dir: &Path,
    name: Option<String>,
    port: Option<u16>,
    static_flags: StaticFlags,
    backend_args: BackendArgs,
) -> Result<()> {
    run_foreground_inner(Some(dir), name, port, None, static_flags, backend_args).await
}

/// `ft run --port <p> -- <cmd> --foreground`: `ft` spawns `command` (PORT
/// exported) as the origin and owns it — it dies with the tunnel, any exit.
pub(crate) async fn run_foreground_with_command(
    name: Option<String>,
    port: Option<u16>,
    command: &[OsString],
    backend_args: BackendArgs,
) -> Result<()> {
    run_foreground_inner(
        None,
        name,
        port,
        Some(command),
        StaticFlags::default(),
        backend_args,
    )
    .await
}

async fn run_foreground_inner(
    dir: Option<&Path>,
    name: Option<String>,
    port: Option<u16>,
    command: Option<&[OsString]>,
    static_flags: StaticFlags,
    backend_args: BackendArgs,
) -> Result<()> {
    use crate::server::static_server;
    use tokio::sync::Mutex;

    let state = StateDir::new()?;
    state.ensure()?;

    let kind = if dir.is_some() {
        ServiceKind::Static
    } else if command.is_some() {
        ServiceKind::Run
    } else {
        ServiceKind::Proxy
    };

    let port = match dir {
        Some(_) => match port {
            Some(p) => {
                ensure!(
                    p != 0,
                    "port 0 is reserved; pass an explicit port (1-65535) or omit --port"
                );
                ensure!(port::is_port_free(p), "port {p} is already in use");
                p
            }
            None => port::allocate_free_port()?,
        },
        None => match port {
            Some(p) => {
                ensure!(
                    p != 0,
                    "port 0 is reserved; pass an explicit port (1-65535)"
                );
                p
            }
            None => bail!("a proxy or run service needs an explicit port to front"),
        },
    };

    let base = match (dir, command) {
        (Some(d), _) => name::generate_name(d),
        (None, Some(_)) => format!("run-{port}"),
        (None, None) => format!("proxy-{port}"),
    };
    let config = Config::load_default()?;
    let provisional = name.clone().unwrap_or_else(|| base.clone());
    let resolved_bootstrap =
        crate::backend::resolve_backend(&backend_args, &config, &provisional, 0)?;
    resolved_bootstrap.ensure_installed()?;
    let bootstrap =
        crate::backend::prepare_named_tunnel(&state, &resolved_bootstrap, &provisional, port)
            .await?;
    // The foreground entry records our own pid so `ft kill` signals this
    // single pid, never the group (which includes the operator's shell).
    let (id, name) = match reserve_entry(
        &state,
        kind,
        dir,
        base,
        port,
        name,
        std::process::id(),
        true,
        static_flags.clone(),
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

    let _entry = EntryGuard::new(state.clone(), id);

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

    let mut server_handle = dir.map(|dir| {
        let router = static_server::router_with(dir.to_path_buf(), static_flags.clone());
        // `serve` installs its own Ctrl-C handler and drains in-flight
        // requests; the handle bounds that drain below.
        tokio::spawn(async move {
            if let Err(e) = static_server::serve(router, port).await {
                tracing::error!(%e, "static server exited with error");
            }
        })
    });

    let command_writer = match command {
        Some(_) => {
            let command_log = state.worker_log(&name);
            let log_file = match crate::fsutil::open_private_append_async(&command_log).await {
                Ok(file) => file,
                Err(e) => {
                    if let Some(server) = server_handle.as_mut() {
                        server.abort();
                    }
                    if let Some(b) = &bootstrap {
                        crate::backend::cleanup_failed_named_bootstrap(
                            &state,
                            &name,
                            &resolved_bootstrap,
                            b,
                        )
                        .await;
                    }
                    return Err(e)
                        .with_context(|| format!("opening worker log {}", command_log.display()));
                }
            };
            Some(Arc::new(Mutex::new(log_file)))
        }
        None => None,
    };

    let (command_pid, mut command_monitor, command_out) = match command {
        Some(cmd) => {
            let mut child = match crate::proc::spawn_command_child(cmd, port) {
                Ok(child) => child,
                Err(e) => {
                    if let Some(server) = server_handle.as_mut() {
                        server.abort();
                    }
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
            let pid = child.id();
            let stdout = child.stdout.take();
            let stderr = child.stderr.take();
            let monitor = crate::proc::spawn_wait_monitor(child);
            (pid, monitor, (stdout, stderr))
        }
        None => (
            None,
            crate::proc::command_monitor_placeholder(),
            (None, None),
        ),
    };
    if let Some(pid) = command_pid
        && let Err(e) = Registry::update(&state, |reg| {
            if let Some(svc) = reg.find_mut(&id.to_string()) {
                svc.command_pid = Some(pid);
            }
        })
    {
        tracing::warn!(%e, id, "failed to record the command pid on the registry entry");
    }

    let (command_stdout, command_stderr) = command_out;
    let mut command_tasks = Vec::new();
    if let Some(command_writer) = command_writer {
        if let Some(out) = command_stdout {
            command_tasks.push(tokio::spawn(drain_to_log(
                BufReader::new(out),
                command_writer.clone(),
            )));
        }
        if let Some(err) = command_stderr {
            command_tasks.push(tokio::spawn(drain_to_log(
                BufReader::new(err),
                command_writer,
            )));
        }
    }

    let resolved = match crate::backend::resolve_backend(&backend_args, &config, &name, id) {
        Ok(resolved) => resolved,
        Err(e) => {
            if let Some(server) = server_handle.as_mut() {
                server.abort();
            }
            crate::proc::shutdown_child_command(command_pid, &mut command_monitor).await;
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
            if let Some(server) = server_handle.as_mut() {
                server.abort();
            }
            crate::proc::shutdown_child_command(command_pid, &mut command_monitor).await;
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
        _ = &mut command_monitor => {
            tracing::info!("command child exited, shutting down foreground tunnel");
            ReaderExit::CommandExited
        }
        _ = sig_term.recv() => {
            tracing::info!("received SIGTERM, shutting down foreground tunnel");
            ReaderExit::Signal
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down foreground tunnel");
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
        _ = &mut command_monitor => {
            tracing::info!("command child exited, shutting down foreground tunnel");
            ReaderExit::CommandExited
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down foreground tunnel");
            ReaderExit::Signal
        }
    };

    session
        .shutdown(foreground_shutdown_should_signal(&exit_reason))
        .await;

    crate::proc::shutdown_child_command(command_pid, &mut command_monitor).await;

    for task in command_tasks {
        task.abort();
    }

    if let Some(server) = server_handle.as_mut() {
        match tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, &mut *server).await {
            Ok(_) => {}
            Err(_) => {
                tracing::warn!(
                    "static server did not drain within {:?}, aborting",
                    SERVER_SHUTDOWN_TIMEOUT
                );
                server.abort();
            }
        }
    }

    if matches!(exit_reason, ReaderExit::CommandExited) {
        let bin = command
            .and_then(|c| c.first())
            .map(|b| b.to_string_lossy().into_owned())
            .unwrap_or_default();
        bail!("command '{bin}' exited — tunnel torn down");
    }

    Ok(())
}

enum ReaderExit {
    ChildExited,
    CommandExited,
    Signal,
}

fn foreground_shutdown_should_signal(exit_reason: &ReaderExit) -> bool {
    matches!(exit_reason, ReaderExit::Signal | ReaderExit::CommandExited)
}

async fn drain_to_log<R>(reader: BufReader<R>, log_writer: Arc<tokio::sync::Mutex<tokio::fs::File>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let mut lines = reader.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        println!("{line}");
        {
            let mut f = log_writer.lock().await;
            let _ = f.write_all(line.as_bytes()).await;
            let _ = f.write_all(b"\n").await;
            let _ = f.flush().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryGuard, is_sensitive_dir, state_overlapped};
    use crate::model::{Registry, Service, ServiceKind, StaticFlags};
    use crate::state::StateDir;
    #[cfg(unix)]
    use std::path::Path;
    use std::path::PathBuf;

    #[test]
    fn sensitive_home_and_its_ancestor() {
        let home = directories::BaseDirs::new()
            .expect("home dir")
            .home_dir()
            .to_path_buf();
        assert!(is_sensitive_dir(&home), "$HOME itself must be sensitive");
        if let Some(parent) = home.parent() {
            assert!(
                is_sensitive_dir(parent),
                "{parent:?} should be sensitive (ancestor of $HOME)"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_system_dirs() {
        for d in ["/etc", "/var", "/dev", "/proc", "/sys"] {
            if Path::new(d).exists() {
                assert!(is_sensitive_dir(Path::new(d)), "{d} should be sensitive");
            }
        }
    }

    #[test]
    fn normal_dir_not_sensitive() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!is_sensitive_dir(dir.path()));
    }

    fn fresh_state() -> (tempfile::TempDir, StateDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure state dir");
        Registry::default()
            .save(&state)
            .expect("seed empty registry");
        (tmp, state)
    }

    fn seed_entry(state: &StateDir, id: u64) {
        Registry::update(state, |reg| {
            reg.services.push(Service {
                id,
                name: format!("svc-{id}"),
                kind: ServiceKind::Static,
                dir: Some(PathBuf::from("/tmp")),
                port: 8000,
                local_url: "http://127.0.0.1:8000".to_string(),
                public_url: None,
                worker_pid: 0,
                tunnel_pid: None,
                command_pid: None,
                static_flags: StaticFlags::default(),
                created_at: crate::model::now_utc(),
                state_dir: PathBuf::from("/tmp"),
                foreground: true,
                backend: Default::default(),
                profile: None,
                hostname: None,
                subdomain: None,
                cf_tunnel_id: None,
                cf_zone_id: None,
                cf_dns_record_id: None,
            });
        })
        .expect("seed entry");
    }

    fn entry_present(state: &StateDir, id: u64) -> bool {
        Registry::load(state)
            .map(|reg| reg.find(&id.to_string()).is_some())
            .unwrap_or(false)
    }

    #[test]
    fn entry_guard_removes_entry_on_drop() {
        let (_tmp, state) = fresh_state();
        let id = 42;
        seed_entry(&state, id);
        assert!(entry_present(&state, id), "entry should exist before drop");

        {
            let _entry = EntryGuard::new(state.clone(), id);
        }

        assert!(
            !entry_present(&state, id),
            "EntryGuard must remove the registry entry on drop"
        );
    }

    #[test]
    fn entry_guard_removes_entry_on_panic() {
        let (_tmp, state) = fresh_state();
        let id = 7;
        seed_entry(&state, id);

        let guard_state = state.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _entry = EntryGuard::new(guard_state, id);
            panic!("simulated failure between reserve and explicit removal");
        }));
        assert!(result.is_err(), "the closure should have panicked");

        assert!(
            !entry_present(&state, id),
            "EntryGuard must remove the registry entry even on panic"
        );
    }

    #[cfg(unix)]
    #[test]
    fn state_overlap_refuses_dir_under_symlinked_ancestor_of_nonexistent_root() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).expect("mkdir real");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink ancestor");
        let root = link.join("freeoxide").join("tunnel");
        assert!(!root.exists(), "root must not exist yet");
        let dir = std::fs::canonicalize(&real).expect("canonicalize real");
        assert!(
            state_overlapped(&dir, &root),
            "ancestor of a not-yet-existing root under a symlinked ancestor must overlap"
        );
    }

    #[test]
    fn state_overlap_leaves_unrelated_dir_alone() {
        let dir_tmp = tempfile::tempdir().expect("tempdir");
        let root_tmp = tempfile::tempdir().expect("tempdir");
        let dir = std::fs::canonicalize(dir_tmp.path()).expect("canonicalize dir");
        let root = root_tmp.path().join("ft-state");
        assert!(
            !state_overlapped(&dir, &root),
            "unrelated dir must not overlap a nonexistent root elsewhere"
        );
    }

    #[test]
    fn state_overlap_covers_existing_subtree() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("ft-state");
        let sub = root.join("services");
        std::fs::create_dir_all(&sub).expect("mkdir existing root subtree");
        let canonical_root = std::fs::canonicalize(&root).expect("canonicalize root");
        let canonical_sub = std::fs::canonicalize(&sub).expect("canonicalize sub");
        assert!(
            state_overlapped(&canonical_sub, &root),
            "a dir inside the existing root must overlap"
        );
        assert!(
            state_overlapped(&canonical_root, &root),
            "the existing root itself must overlap"
        );
    }

    #[test]
    fn last_line_returns_the_last_nonempty_trimmed_line_across_the_read_window() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let small = tmp.path().join("small.log");
        std::fs::write(&small, "a\nb\n\n").expect("write small log");
        assert_eq!(super::last_line(&small).as_deref(), Some("b"));
        let final_line = format!("last-{}", "y".repeat(8000));
        let big = tmp.path().join("big.log");
        std::fs::write(&big, format!("{}\n{}\n", "p".repeat(10000), final_line))
            .expect("write big log");
        assert_eq!(super::last_line(&big).as_deref(), Some(final_line.as_str()));
    }

    #[test]
    fn last_reason_prefers_tunnel_log_and_is_empty_when_both_logs_are_absent() {
        let (_tmp, state) = fresh_state();
        let id = 91;
        seed_entry(&state, id);
        let name = format!("svc-{id}");
        state.ensure_service_dir(&name).expect("ensure service dir");
        std::fs::write(
            state.tunnel_log(&name),
            "tunnel-first\ntunnel-last-marker\n",
        )
        .expect("write tunnel log");
        std::fs::write(
            state.worker_log(&name),
            "worker-first\nworker-last-marker\n",
        )
        .expect("write worker log");
        assert_eq!(super::last_reason(&state, &name), ":\n  tunnel-last-marker");
        assert_eq!(super::last_reason(&state, "svc-absent"), "");
    }

    #[tokio::test]
    async fn fail_timeout_removes_the_entry_and_reports_the_url_timeout() {
        let (_tmp, state) = fresh_state();
        let id = 61;
        seed_entry(&state, id);
        assert!(entry_present(&state, id));
        let err = super::fail_timeout(&state, id, "svc-61", 4_000_000)
            .await
            .expect_err("a timed-out start must fail");
        assert!(
            format!("{err:#}").contains("timed out waiting for the tunnel URL"),
            "the timeout must be named: {err:#}"
        );
        assert!(
            !entry_present(&state, id),
            "a timed-out start must leave no entry behind"
        );
    }

    #[test]
    fn remove_reservation_removes_the_reserved_entry() {
        let (_tmp, state) = fresh_state();
        let id = 62;
        seed_entry(&state, id);
        assert!(entry_present(&state, id));
        super::remove_reservation(&state, id);
        assert!(
            !entry_present(&state, id),
            "a failed spawn must leave no ghost reservation"
        );
    }

    #[test]
    fn foreground_shutdown_signals_on_signal_and_command_exit_only() {
        assert!(super::foreground_shutdown_should_signal(
            &super::ReaderExit::Signal
        ));
        assert!(super::foreground_shutdown_should_signal(
            &super::ReaderExit::CommandExited
        ));
        assert!(!super::foreground_shutdown_should_signal(
            &super::ReaderExit::ChildExited
        ));
    }

    #[cfg(unix)]
    struct PollDecoyWorker {
        child: std::process::Child,
    }

    #[cfg(unix)]
    impl PollDecoyWorker {
        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    #[cfg(unix)]
    impl Drop for PollDecoyWorker {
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
    fn spawn_poll_decoy_worker() -> PollDecoyWorker {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("sh")
            .args(["-c", "while :; do sleep 30; done", "run-worker"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawning decoy poll worker");
        let decoy = PollDecoyWorker { child };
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
    fn seed_poll_entry(state: &StateDir, id: u64, worker_pid: u32) {
        seed_entry(state, id);
        Registry::update(state, |reg| {
            if let Some(svc) = reg.find_mut(&id.to_string()) {
                svc.worker_pid = worker_pid;
            }
        })
        .expect("record decoy worker pid");
    }

    #[cfg(unix)]
    fn wait_for_poll_decoy_exit(child: &mut std::process::Child) -> bool {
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
    async fn poll_for_url_observes_a_url_published_without_an_mtime_change() {
        let (_tmp, state) = fresh_state();
        let decoy = spawn_poll_decoy_worker();
        let id = 71;
        seed_poll_entry(&state, id, decoy.pid());
        let registry = state.registry_path();
        let mtime = std::fs::metadata(&registry)
            .expect("registry metadata")
            .modified()
            .expect("registry mtime");
        Registry::update(&state, |reg| {
            if let Some(svc) = reg.find_mut(&id.to_string()) {
                svc.public_url = Some("https://poll.example.com".to_string());
            }
        })
        .expect("publish the URL");
        std::fs::File::options()
            .write(true)
            .open(&registry)
            .expect("open registry")
            .set_modified(mtime)
            .expect("restore the registry mtime");

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::poll_for_url(&state, id, &format!("svc-{id}"), decoy.pid()),
        )
        .await
        .expect("the poll must observe the published URL promptly");
        result.expect("the poll must succeed once the URL is published");
        assert!(
            entry_present(&state, id),
            "a successful poll must leave the published entry in place"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn poll_for_url_tears_down_the_worker_when_the_registry_is_unreadable() {
        let (_tmp, state) = fresh_state();
        let mut decoy = spawn_poll_decoy_worker();
        let id = 72;
        seed_poll_entry(&state, id, decoy.pid());
        let registry = state.registry_path();
        std::fs::write(&registry, b"@@garbage@@").expect("corrupt the registry");
        std::fs::write(registry.with_extension("json.bak"), b"@@garbage@@")
            .expect("corrupt the registry backup");

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::poll_for_url(&state, id, &format!("svc-{id}"), decoy.pid()),
        )
        .await
        .expect("the poll must fail promptly on an unreadable registry");
        let err = result.expect_err("an unreadable registry must fail the poll");
        assert!(
            format!("{err:#}").contains("corrupted"),
            "the read error must name the corruption: {err:#}"
        );
        assert!(
            wait_for_poll_decoy_exit(&mut decoy.child),
            "the unreadable-registry poll must tear the worker down"
        );
    }
}
