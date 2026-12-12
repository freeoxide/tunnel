#![cfg(unix)] // proc::pid_alive uses a Unix-only cmdline identity probe.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;

fn ft_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ft"))
}

fn registry_path(xdg_root: &std::path::Path) -> PathBuf {
    xdg_root
        .join("freeoxide")
        .join("tunnel")
        .join("registry.json")
}

fn registry_json(worker_pid: u32, foreground: bool, public_url: Option<&str>) -> String {
    let url_field = match public_url {
        Some(u) => format!("{u:?}"),
        None => "null".to_string(),
    };
    format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-svc",
      "kind": "static",
      "dir": "/tmp/seed-dir",
      "port": 8080,
      "local_url": "http://127.0.0.1:8080",
      "public_url": {url_field},
      "worker_pid": {worker_pid},
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-state",
      "foreground": {foreground}
    }}
  ]
}}"#
    )
}

fn proxy_registry_json(worker_pid: u32, created_at: &str, public_url: Option<&str>) -> String {
    let url_field = match public_url {
        Some(u) => format!("{u:?}"),
        None => "null".to_string(),
    };
    format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-proxy",
      "kind": "proxy",
      "dir": null,
      "port": 3000,
      "local_url": "http://127.0.0.1:3000",
      "public_url": {url_field},
      "worker_pid": {worker_pid},
      "tunnel_pid": null,
      "created_at": "{created_at}",
      "state_dir": "/tmp/seed-proxy-state",
      "foreground": false
    }}
  ]
}}"#
    )
}

fn foreground_proxy_json(pid: u32, port: u16) -> String {
    format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-proxy",
      "kind": "proxy",
      "dir": null,
      "port": {port},
      "local_url": "http://127.0.0.1:{port}",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": {pid},
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-proxy-state",
      "foreground": true
    }}
  ]
}}"#
    )
}

struct DecoyWorker {
    child: std::process::Child,
}

impl DecoyWorker {
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for DecoyWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_foreground_token(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last_seen = String::from("`ps` has not completed a poll yet");
    while std::time::Instant::now() < deadline {
        let poll = Command::new("ps")
            .arg("-o")
            .arg("command=")
            .arg("-p")
            .arg(pid.to_string())
            .output();
        match poll {
            Ok(out) => {
                let command = String::from_utf8_lossy(&out.stdout).into_owned();
                if command.contains("--foreground") {
                    return;
                }
                last_seen = format!("`ps` reports {command:?}");
            }
            Err(e) => last_seen = format!("`ps` itself failed to run: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("decoy never became probe-ready for pid {pid}: {last_seen}");
}

fn spawn_foreground_worker() -> DecoyWorker {
    // Build the guard BEFORE the barrier: if the barrier panics, unwinding
    // reaps the decoy — a bare `Child`'s Drop is a no-op and would leak the loop.
    let worker = DecoyWorker {
        child: Command::new("sh")
            .arg("-c")
            .arg("while :; do sleep 30; done")
            .arg("--foreground")
            .spawn()
            .expect("spawning decoy foreground worker"),
    };
    wait_for_foreground_token(worker.pid());
    worker
}

fn seed_registry(xdg_root: &std::path::Path, body: &str) -> PathBuf {
    let path = registry_path(xdg_root);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    path
}

fn run_ft(xdg_root: &std::path::Path, args: &[&str]) -> (bool, String) {
    let output = Command::new(ft_bin())
        .args(args)
        .env("XDG_STATE_HOME", xdg_root)
        // Hermeticity: a stray RUST_LOG would pollute the asserted-on stdout.
        .env("RUST_LOG", "")
        .output()
        .expect("spawning `ft` binary");
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), combined)
}

fn run_ft_with_env(
    xdg_root: &std::path::Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (bool, String) {
    let mut cmd = Command::new(ft_bin());
    cmd.args(args)
        .env("XDG_STATE_HOME", xdg_root)
        .env("RUST_LOG", "");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawning `ft` binary");
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), combined)
}

fn dead_loopback_port() -> u16 {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

fn time_wait_loopback_port() -> u16 {
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
    let accepted = listener.accept().expect("accept").0;
    drop(listener);
    drop(accepted);
    drop(client);
    port
}

const PUBLISHING_CLOUDFLARED: &str =
    "#!/bin/sh\necho https://fake-e2e-words.trycloudflare.com\nexec sleep 300\n";
const DYING_CLOUDFLARED: &str = "#!/bin/sh\necho fake cloudflared failed\nexit 1\n";
const DELAYED_PUBLISHING_CLOUDFLARED: &str =
    "#!/bin/sh\nsleep 4\necho https://fake-e2e-words.trycloudflare.com\nexec sleep 300\n";

fn install_fake_cloudflared(bin_dir: &std::path::Path, script: &str) {
    fs::create_dir_all(bin_dir).unwrap();
    let fake = bin_dir.join("cloudflared");
    fs::write(&fake, script).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

fn path_env_prepending(bin_dir: &std::path::Path) -> String {
    format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

fn process_alive_zombie_aware(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        match stat
            .rfind(')')
            .and_then(|close| stat[close + 1..].trim_start().chars().next())
        {
            None | Some('Z') => false,
            Some(_) => true,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Command::new("sh")
            .arg("-c")
            .arg(format!("kill -0 {pid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

fn wait_for_process_death(pid: u32) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if !process_alive_zombie_aware(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    !process_alive_zombie_aware(pid)
}

fn wait_for_registry_entry(xdg_root: &std::path::Path, needle: &str) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let seeded = fs::read_to_string(registry_path(xdg_root))
            .map(|body| body.contains(needle))
            .unwrap_or(false);
        if seeded {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    false
}

fn wait_for_recorded_worker_pid(xdg_root: &std::path::Path, name: &str) -> bool {
    let needle = format!("\"{name}\"");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let recorded = fs::read_to_string(registry_path(xdg_root))
            .ok()
            .and_then(|body| {
                body.find(&needle)
                    .and_then(|at| json_u64_field(&body[at..], "worker_pid"))
            })
            .is_some_and(|pid| pid > 0);
        if recorded {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    false
}

fn wait_for_port_accept(port: u16) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

fn wait_for_port_refusal(port: u16) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err()
}

fn json_u64_field(body: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\":");
    let rest = &body[body.find(&needle)? + needle.len()..];
    let digits = &rest[..rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len())];
    digits.parse().ok()
}

fn json_str_field(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = body.find(&needle)? + needle.len();
    let end = start + body[start..].find('"')?;
    Some(body[start..end].to_string())
}

fn tree_paths(root: &std::path::Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path.clone());
                }
                paths.push(path);
            }
        }
    }
    paths
}

fn now_rfc3339() -> String {
    fn civil_from_days(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after 1970")
        .as_secs() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[test]
fn ls_on_empty_registry_reports_no_services() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["ls"]);
    assert!(ok, "`ft ls` on an empty registry failed: {out}");
    assert!(
        out.contains("(no services)"),
        "expected the empty-registry sentinel, got: {out}"
    );
}

#[test]
fn prune_reaps_stale_entry_and_persists() {
    let dir = TempDir::new().unwrap();
    let reg = seed_registry(dir.path(), &registry_json(4_000_000, false, None));

    let (ok, out) = run_ft(dir.path(), &["prune"]);
    assert!(ok, "`ft prune` failed: {out}");
    assert!(
        out.contains("Pruned 1 stale service"),
        "expected prune to report one reaped service, got: {out}"
    );
    assert!(
        out.contains("seed-svc"),
        "expected the pruned service's name in the output, got: {out}"
    );

    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-svc"),
        "prune should have removed the stale entry, but registry is still: {after}"
    );

    let (ok2, out2) = run_ft(dir.path(), &["prune"]);
    assert!(ok2, "second `ft prune` failed: {out2}");
    assert!(
        out2.contains("No stale services"),
        "expected idempotent empty prune, got: {out2}"
    );
}

// Linux/macOS only: the "stale" expectation hinges on pid_alive's cmdline
// needle; other Unix falls back to signal-0 and reads the live child as alive.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ls_reports_status_through_real_proc_probe() {
    let dir = TempDir::new().unwrap();
    let mut sleep = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawning `sleep 30`");
    let live_pid = sleep.id();

    let body = format!(
        r#"{{
  "next_id": 3,
  "services": [
    {{
      "id": 1,
      "name": "starting-entry",
      "kind": "static",
      "dir": "/tmp/a",
      "port": 8001,
      "local_url": "http://127.0.0.1:8001",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/a-state",
      "foreground": false
    }},
    {{
      "id": 2,
      "name": "foreign-pid",
      "kind": "static",
      "dir": "/tmp/b",
      "port": 8002,
      "local_url": "http://127.0.0.1:8002",
      "public_url": null,
      "worker_pid": {live_pid},
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/b-state",
      "foreground": false
    }}
  ]
}}"#
    );
    seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["ls"]);
    let _ = sleep.kill();
    let _ = sleep.wait();

    assert!(ok, "`ft ls` failed: {out}");
    assert!(
        out.contains("starting-entry") && out.contains("starting"),
        "expected the worker_pid==0 entry to read as starting, got: {out}"
    );
    assert!(
        out.contains("foreign-pid") && out.contains("stale"),
        "expected a foreign (non-`run-worker`) pid to read as stale, got: {out}"
    );
}

#[test]
fn detail_round_trips_a_seeded_entry() {
    let dir = TempDir::new().unwrap();
    seed_registry(
        dir.path(),
        &registry_json(4_000_000, false, Some("https://x.trycloudflare.com")),
    );

    let (ok_by_id, out_by_id) = run_ft(dir.path(), &["detail", "1"]);
    assert!(ok_by_id, "`ft detail 1` failed: {out_by_id}");
    assert!(
        out_by_id.contains("seed-svc"),
        "missing name in: {out_by_id}"
    );
    assert!(
        out_by_id.contains("Public URL:"),
        "missing public url field in: {out_by_id}"
    );
    assert!(
        out_by_id.contains("https://x.trycloudflare.com"),
        "expected the seeded public url, got: {out_by_id}"
    );

    let (ok_by_name, out_by_name) = run_ft(dir.path(), &["detail", "seed-svc"]);
    assert!(ok_by_name, "`ft detail seed-svc` failed: {out_by_name}");
    assert!(
        out_by_name.contains("seed-svc"),
        "name target did not resolve to the entry: {out_by_name}"
    );
}

#[test]
fn proxy_dead_upstream_fails_friendly_and_leaves_no_state() {
    let dir = TempDir::new().unwrap();
    let port = dead_loopback_port();
    let port_arg = port.to_string();

    let (ok, out) = run_ft(dir.path(), &["proxy", &port_arg]);
    assert!(!ok, "a dead upstream must fail `ft proxy`, got: {out}");
    assert!(
        out.contains(&format!("nothing is listening on 127.0.0.1:{port}")),
        "expected the friendly pre-flight error naming the port, got: {out}"
    );

    let (ok_fg, out_fg) = run_ft(dir.path(), &["proxy", &port_arg, "--foreground"]);
    assert!(
        !ok_fg,
        "foreground pre-flight must also fail, got: {out_fg}"
    );
    assert!(
        out_fg.contains(&format!("nothing is listening on 127.0.0.1:{port}")),
        "expected the same friendly error in foreground mode, got: {out_fg}"
    );

    assert!(
        tree_paths(dir.path()).is_empty(),
        "a failed proxy start must leave no state, found: {:?}",
        tree_paths(dir.path())
    );

    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` after a failed proxy start failed: {out_ls}");
    assert!(
        out_ls.contains("(no services)"),
        "expected an untouched empty registry, got: {out_ls}"
    );
}

#[test]
fn proxy_help_documents_the_command() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["proxy", "--help"]);
    assert!(ok, "`ft proxy --help` failed: {out}");
    assert!(
        out.contains("Usage: ft proxy"),
        "missing the usage line in: {out}"
    );
    assert!(
        out.contains("<PORT>"),
        "missing the PORT argument in: {out}"
    );
    assert!(out.contains("--name"), "missing --name in: {out}");
    assert!(
        out.contains("--foreground"),
        "missing --foreground in: {out}"
    );
}

#[test]
fn proxy_rejects_missing_and_invalid_ports_with_usage_errors() {
    let dir = TempDir::new().unwrap();
    for (args, expected) in [
        (&["proxy"][..], "required arguments were not provided"),
        (&["proxy", "abc"][..], "invalid digit found in string"),
        (&["proxy", "0"][..], "0 is not in 1..=65535"),
        (&["proxy", "70000"][..], "70000 is not in 1..=65535"),
    ] {
        let (ok, out) = run_ft(dir.path(), args);
        assert!(
            !ok,
            "expected a usage error for `ft {}`, got: {out}",
            args.join(" ")
        );
        assert!(
            out.contains(expected),
            "expected `{expected}` in the usage error for `ft {}`, got: {out}",
            args.join(" ")
        );
    }
    assert!(
        tree_paths(dir.path()).is_empty(),
        "usage errors must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn proxy_fixture_renders_in_ls_and_detail() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "next_id": 3,
  "services": [
    {
      "id": 1,
      "name": "seed-svc",
      "kind": "static",
      "dir": "/tmp/seed-dir",
      "port": 8080,
      "local_url": "http://127.0.0.1:8080",
      "public_url": null,
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-state",
      "foreground": false
    },
    {
      "id": 2,
      "name": "seed-proxy",
      "kind": "proxy",
      "dir": null,
      "port": 3000,
      "local_url": "http://127.0.0.1:3000",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-proxy-state",
      "foreground": false
    }
  ]
}"#;
    seed_registry(dir.path(), body);

    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` on a mixed registry failed: {out_ls}");
    assert!(
        out_ls.contains("seed-svc") && out_ls.contains("seed-proxy"),
        "expected both rows in the list, got: {out_ls}"
    );
    assert!(
        out_ls.contains("3000"),
        "expected the proxy's upstream port in its row, got: {out_ls}"
    );

    let (ok, out) = run_ft(dir.path(), &["detail", "seed-proxy"]);
    assert!(ok, "`ft detail seed-proxy` failed: {out}");
    assert!(
        out.contains("Mode:         proxy"),
        "expected the proxy Mode row, got: {out}"
    );
    assert!(
        out.contains("Upstream:     http://127.0.0.1:3000"),
        "expected the Upstream row, got: {out}"
    );
    assert!(
        !out.contains("Directory:"),
        "a proxy entry must not render a Directory row: {out}"
    );
    assert!(
        out.contains("worker.log") && out.contains("tunnel.log"),
        "expected worker/tunnel logs listed, got: {out}"
    );
    assert!(
        !out.contains("server.log"),
        "a proxy entry must not list server.log: {out}"
    );
    assert!(
        out.contains("https://x.trycloudflare.com"),
        "expected the seeded public url, got: {out}"
    );

    let (ok_static, out_static) = run_ft(dir.path(), &["detail", "seed-svc"]);
    assert!(ok_static, "`ft detail seed-svc` failed: {out_static}");
    assert!(
        out_static.contains("Directory:    /tmp/seed-dir"),
        "expected the static Directory row, got: {out_static}"
    );
    assert!(
        out_static.contains("server.log"),
        "a static entry still lists server.log, got: {out_static}"
    );
}

struct ProcOrphanTunnelDecoy {
    child: std::process::Child,
}

impl ProcOrphanTunnelDecoy {
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ProcOrphanTunnelDecoy {
    fn drop(&mut self) {
        let pgid = self.child.id();
        let _ = Command::new("sh")
            .arg("-c")
            .arg(format!("kill -9 -{pgid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

fn proc_orphan_spawn_tunnel_decoy() -> ProcOrphanTunnelDecoy {
    use std::os::unix::process::CommandExt;
    let child = Command::new("sh")
        .arg0("cloudflared")
        .arg("-c")
        .arg("trap '' TERM; while :; do sleep 30; done")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning orphan tunnel decoy");
    let decoy = ProcOrphanTunnelDecoy { child };
    wait_for_cmdline_token(decoy.pid(), "while :; do sleep 30; done");
    decoy
}

fn proc_orphan_registry_json(tunnel_pid: u32) -> String {
    format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "orphan-svc",
      "kind": "proxy",
      "dir": null,
      "port": 3000,
      "local_url": "http://127.0.0.1:3000",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": {tunnel_pid},
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/orphan-svc-state",
      "foreground": false
    }}
  ]
}}"#
    )
}

#[test]
fn sanitize_kills_a_live_tunnel_orphan_of_a_dead_worker() {
    let dir = TempDir::new().unwrap();
    let mut decoy = proc_orphan_spawn_tunnel_decoy();
    let reg = seed_registry(dir.path(), &proc_orphan_registry_json(decoy.pid()));

    let (ok, out) = run_ft(dir.path(), &["sanitize"]);
    let reaped = wait_for_decoy_exit(&mut decoy.child);

    assert!(
        ok,
        "`ft sanitize` on a dead worker with a live tunnel failed: {out}"
    );
    assert!(
        out.contains("Sanitized 1 service(s)") && out.contains("orphan-svc"),
        "expected sanitize to report the orphaned entry, got: {out}"
    );
    assert!(
        reaped,
        "sanitize must kill the live tunnel orphan (pid {})",
        decoy.pid()
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("orphan-svc"),
        "sanitize should have removed the orphaned entry, registry: {after}"
    );
}

#[test]
fn kill_kills_a_live_tunnel_orphan_of_a_dead_worker() {
    let dir = TempDir::new().unwrap();
    let mut decoy = proc_orphan_spawn_tunnel_decoy();
    let reg = seed_registry(dir.path(), &proc_orphan_registry_json(decoy.pid()));

    let (ok, out) = run_ft(dir.path(), &["kill", "orphan-svc"]);
    let reaped = wait_for_decoy_exit(&mut decoy.child);

    assert!(
        ok,
        "`ft kill` on a dead worker with a live tunnel failed: {out}"
    );
    assert!(
        out.contains("Removed stale service orphan-svc."),
        "expected the stale-removal message, got: {out}"
    );
    assert!(
        reaped,
        "kill must kill the live tunnel orphan (pid {})",
        decoy.pid()
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("orphan-svc"),
        "kill should have removed the orphaned entry, registry: {after}"
    );
}

#[test]
fn kill_removes_a_stale_proxy_entry_like_a_static_one() {
    let dir = TempDir::new().unwrap();
    let reg = seed_registry(
        dir.path(),
        &proxy_registry_json(4_000_000, "2026-07-21T00:00:00Z", None),
    );

    let (ok, out) = run_ft(dir.path(), &["kill", "seed-proxy"]);
    assert!(ok, "`ft kill` on a stale proxy entry failed: {out}");
    assert!(
        out.contains("Removed stale service seed-proxy."),
        "expected the stale-removal message, got: {out}"
    );

    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-proxy"),
        "kill should have removed the proxy entry, but registry is: {after}"
    );
}

#[test]
fn kill_refuses_a_fresh_proxy_reservation_within_the_start_grace() {
    let dir = TempDir::new().unwrap();
    let reg = seed_registry(dir.path(), &proxy_registry_json(0, &now_rfc3339(), None));

    let (ok, out) = run_ft(dir.path(), &["kill", "seed-proxy"]);
    assert!(
        !ok,
        "kill inside the start-grace window must fail, got: {out}"
    );
    assert!(
        out.contains("still starting"),
        "expected the still-starting refusal, got: {out}"
    );

    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        after.contains("seed-proxy"),
        "the reserved proxy entry must survive a refused kill, registry: {after}"
    );
    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` after a refused kill failed: {out_ls}");
    assert!(
        out_ls.contains("seed-proxy") && out_ls.contains("starting"),
        "expected the reserved proxy entry to still list as starting, got: {out_ls}"
    );
}

#[test]
fn prune_keeps_a_fresh_proxy_reservation_and_reaps_an_expired_one() {
    let dir = TempDir::new().unwrap();
    let body = format!(
        r#"{{
  "next_id": 3,
  "services": [
    {{
      "id": 1,
      "name": "proxy-fresh",
      "kind": "proxy",
      "dir": null,
      "port": 3001,
      "local_url": "http://127.0.0.1:3001",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "{fresh}",
      "state_dir": "/tmp/proxy-fresh-state",
      "foreground": false
    }},
    {{
      "id": 2,
      "name": "proxy-expired",
      "kind": "proxy",
      "dir": null,
      "port": 3002,
      "local_url": "http://127.0.0.1:3002",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/proxy-expired-state",
      "foreground": false
    }}
  ]
}}"#,
        fresh = now_rfc3339()
    );
    let reg = seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["prune"]);
    assert!(ok, "`ft prune` failed: {out}");
    assert!(
        out.contains("Pruned 1 stale service") && out.contains("proxy-expired"),
        "expected exactly the expired reservation reaped, got: {out}"
    );
    assert!(
        !out.contains("proxy-fresh"),
        "the fresh reservation must not be reported stale, got: {out}"
    );

    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        after.contains("proxy-fresh") && !after.contains("proxy-expired"),
        "prune must keep the fresh and drop the expired reservation, registry: {after}"
    );
}

#[test]
fn run_help_documents_the_command() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["run", "--help"]);
    assert!(ok, "`ft run --help` failed: {out}");
    assert!(
        out.contains("Usage: ft run"),
        "missing the usage line in: {out}"
    );
    assert!(out.contains("--port"), "missing --port in: {out}");
    assert!(
        out.contains("<COMMAND>"),
        "missing the COMMAND placeholder in: {out}"
    );
    assert!(out.contains("--name"), "missing --name in: {out}");
    assert!(
        out.contains("--foreground"),
        "missing --foreground in: {out}"
    );
}

#[test]
fn run_usage_errors_leave_no_state() {
    let dir = TempDir::new().unwrap();
    for (args, expected) in [
        (&["run"][..], "required arguments were not provided"),
        (
            &["run", "--port", "abc"][..],
            "invalid digit found in string",
        ),
        (
            &["run", "--port", "0", "--", "x"][..],
            "0 is not in 1..=65535",
        ),
        (
            &["run", "--port", "70000", "--", "x"][..],
            "70000 is not in 1..=65535",
        ),
        (
            &["run", "--port", "3000"][..],
            "no command given after `--`",
        ),
        (
            &["run", "--port", "3000", "--"][..],
            "no command given after `--`",
        ),
    ] {
        let (ok, out) = run_ft(dir.path(), args);
        assert!(
            !ok,
            "expected a failure for `ft {}`, got: {out}",
            args.join(" ")
        );
        assert!(
            out.contains(expected),
            "expected `{expected}` for `ft {}`, got: {out}",
            args.join(" ")
        );
    }
    assert!(
        tree_paths(dir.path()).is_empty(),
        "rejected runs must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn run_refuses_an_occupied_port_and_leaves_no_state() {
    let dir = TempDir::new().unwrap();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let port_arg = port.to_string();

    let (ok, out) = run_ft(
        dir.path(),
        &["run", "--port", &port_arg, "--", "sleep", "30"],
    );
    // The listener must outlive the run: the probe happens inside it.
    drop(listener);

    assert!(!ok, "an occupied port must fail `ft run`, got: {out}");
    assert!(
        out.contains(&format!("port {port} is already in use")),
        "expected the occupied-port error naming the port, got: {out}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "a refused run must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn run_accepts_a_port_a_just_stopped_server_left_in_time_wait() {
    // Empty PATH stops the run at the cloudflared lookup (right after the
    // port pre-flight); with cloudflared installed it would spawn a real worker.
    let dir = TempDir::new().unwrap();
    let port = time_wait_loopback_port();
    let port_arg = port.to_string();

    let output = Command::new(ft_bin())
        .args(["run", "--port", &port_arg, "--", "sleep", "30"])
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .env("PATH", "")
        .output()
        .expect("spawning `ft` binary");
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));

    assert!(
        !output.status.success(),
        "the run must stop at the cloudflared lookup, got: {combined}"
    );
    assert!(
        !combined.contains(&format!("port {port} is already in use")),
        "a TIME_WAIT-only port must not read as occupied, got: {combined}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "a run stopped at the cloudflared lookup must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn run_fixture_renders_in_ls_and_detail() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "next_id": 3,
  "services": [
    {
      "id": 1,
      "name": "seed-run",
      "kind": "run",
      "dir": null,
      "port": 3000,
      "local_url": "http://127.0.0.1:3000",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "command_pid": 4242,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-run-state",
      "foreground": false
    }
  ]
}"#;
    seed_registry(dir.path(), body);

    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` on a run registry failed: {out_ls}");
    assert!(
        out_ls.contains("seed-run") && out_ls.contains("stale") && out_ls.contains("3000"),
        "expected the run entry listed with its recorded-but-dead worker status \
         and port, got: {out_ls}"
    );

    let (ok, out) = run_ft(dir.path(), &["detail", "seed-run"]);
    assert!(ok, "`ft detail seed-run` failed: {out}");
    assert!(
        out.contains("Mode:         run"),
        "expected the run Mode row, got: {out}"
    );
    assert!(
        out.contains("Command PID:  4242"),
        "expected the recorded command pid, got: {out}"
    );
    assert!(
        !out.contains("Directory:"),
        "a run entry must not render a Directory row: {out}"
    );
    assert!(
        !out.contains("Upstream:"),
        "a run entry is not a proxy and must not render an Upstream row: {out}"
    );
    assert!(
        out.contains("worker.log") && out.contains("tunnel.log"),
        "expected worker/tunnel logs listed, got: {out}"
    );
    assert!(
        !out.contains("server.log"),
        "a run entry must not list server.log: {out}"
    );
    assert!(
        out.contains("https://x.trycloudflare.com"),
        "expected the seeded public url, got: {out}"
    );

    let reg = registry_path(dir.path());
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "seed-run"]);
    assert!(ok_kill, "`ft kill seed-run` failed: {out_kill}");
    assert!(
        out_kill.contains("Removed stale service seed-run."),
        "expected the stale-removal message, got: {out_kill}"
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-run"),
        "kill should have removed the run entry, but registry is: {after}"
    );
}

#[test]
fn drop_help_documents_the_command() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["drop", "--help"]);
    assert!(ok, "`ft drop --help` failed: {out}");
    assert!(
        out.contains("Usage: ft drop"),
        "missing the usage line in: {out}"
    );
    assert!(
        out.contains("<DIR>"),
        "missing the DIR positional in: {out}"
    );
    assert!(out.contains("--port"), "missing --port in: {out}");
    assert!(out.contains("--name"), "missing --name in: {out}");
    assert!(
        out.contains("--foreground"),
        "missing --foreground in: {out}"
    );
    assert!(out.contains("--token"), "missing --token in: {out}");
    assert!(out.contains("--max-size"), "missing --max-size in: {out}");
    assert!(
        out.contains("[env: FT_TOKEN]"),
        "missing the FT_TOKEN env pin in: {out}"
    );
    assert!(
        out.contains("token"),
        "the help must mention the token in: {out}"
    );
    assert!(
        out.to_lowercase().contains("printed"),
        "the help must say the generated token is printed: {out}"
    );
}

#[test]
fn drop_usage_errors_and_preflight_refusals_leave_no_state() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist");
    let missing = missing.to_string_lossy().into_owned();
    // A sibling tempdir, not an ancestor of ft's state root — an ancestor
    // would (correctly) be refused as sensitive.
    let neutral = TempDir::new().unwrap();
    let neutral_arg = neutral.path().to_string_lossy().into_owned();
    for (args, expected) in [
        (&["drop"][..], "required arguments were not provided"),
        (
            &["drop", "inbox", "--port", "abc"][..],
            "invalid digit found in string",
        ),
        (
            &["drop", "inbox", "--port", "0"][..],
            "0 is not in 1..=65535",
        ),
        (
            &["drop", "inbox", "--max-size", "0"][..],
            "0 is not in 1..=1073741824",
        ),
        (
            &["drop", "inbox", "--max-size", "1073741825"][..],
            "1073741825 is not in 1..=1073741824",
        ),
        (&["drop", &missing][..], "does not exist"),
        (&["drop", "/"][..], "sensitive directory"),
        (
            &["drop", &neutral_arg, "--token", ""][..],
            "--token must be a non-empty secret",
        ),
        (
            &["drop", &neutral_arg, "--token", "   "][..],
            "--token must be a non-empty secret",
        ),
    ] {
        let (ok, out) = run_ft(dir.path(), args);
        assert!(
            !ok,
            "expected a failure for `ft {}`, got: {out}",
            args.join(" ")
        );
        assert!(
            out.contains(expected),
            "expected `{expected}` for `ft {}`, got: {out}",
            args.join(" ")
        );
    }
    assert!(
        tree_paths(dir.path()).is_empty(),
        "rejected drops must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn drop_refuses_an_occupied_port_and_leaves_no_state() {
    let dir = TempDir::new().unwrap();
    let bucket = TempDir::new().unwrap();
    let bucket_arg = bucket.path().to_string_lossy().into_owned();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let port_arg = port.to_string();

    let (ok, out) = run_ft(
        dir.path(),
        &[
            "drop",
            &bucket_arg,
            "--port",
            &port_arg,
            "--token",
            "sekrit",
        ],
    );
    // The listener must outlive the run: the probe happens inside it.
    drop(listener);

    assert!(!ok, "an occupied port must fail `ft drop`, got: {out}");
    assert!(
        out.contains(&format!("port {port} is already in use")),
        "expected the occupied-port error naming the port, got: {out}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "a refused drop must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn drop_refuses_fts_own_state_tree_in_every_overlap() {
    // SECURITY: a bucket on ft's own state tree would expose registry.json,
    // logs, and token files via unauthenticated GETs — refuse every overlap.
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("freeoxide").join("tunnel");
    let services = state_root.join("services");
    let ancestor = dir.path().join("freeoxide");
    fs::create_dir_all(&services).unwrap();

    for bucket in [state_root.clone(), services.clone(), ancestor.clone()] {
        let arg = bucket.to_string_lossy().into_owned();
        let (ok, out) = run_ft(dir.path(), &["drop", &arg]);
        assert!(
            !ok,
            "dropping onto ft's state tree at {} must be refused: {out}",
            bucket.display()
        );
        assert!(
            out.contains("sensitive directory"),
            "expected the sensitive-dir refusal for {}, got: {out}",
            bucket.display()
        );
    }

    assert!(
        !registry_path(dir.path()).exists(),
        "a refused drop must not create a registry"
    );
    assert!(
        tree_paths(&services).is_empty(),
        "a refused drop must not touch the state tree, found: {:?}",
        tree_paths(&services)
    );
}

#[test]
fn start_refuses_fts_own_state_dir_noninteractively() {
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("freeoxide").join("tunnel");
    fs::create_dir_all(&state_root).unwrap();
    let arg = state_root.to_string_lossy().into_owned();

    let (ok, out) = run_ft(dir.path(), &[arg.as_str()]);

    assert!(
        !ok,
        "starting a tunnel on ft's own state dir must be refused: {out}"
    );
    assert!(
        out.contains("refusing to publish a sensitive directory"),
        "expected the non-interactive sensitive-dir refusal, got: {out}"
    );
    assert!(
        !registry_path(dir.path()).exists(),
        "a refused start must not create a registry"
    );
}

#[test]
fn drop_fixture_renders_in_ls_detail_and_kill() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("seed-drop-state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("drop-token"), "tok-seeded-abc\n").unwrap();
    let state_dir_arg = state_dir.to_string_lossy().into_owned();
    let body = format!(
        r#"{{
  "next_id": 3,
  "services": [
    {{
      "id": 1,
      "name": "seed-drop",
      "kind": "drop",
      "dir": "/tmp/seed-bucket",
      "port": 9100,
      "local_url": "http://127.0.0.1:9100",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "{state_dir_arg}",
      "foreground": false
    }}
  ]
}}"#
    );
    seed_registry(dir.path(), &body);

    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` on a drop registry failed: {out_ls}");
    assert!(
        out_ls.contains("seed-drop") && out_ls.contains("stale") && out_ls.contains("9100"),
        "expected the drop entry listed with its recorded-but-dead worker status \
         and port, got: {out_ls}"
    );

    let (ok, out) = run_ft(dir.path(), &["detail", "seed-drop"]);
    assert!(ok, "`ft detail seed-drop` failed: {out}");
    assert!(
        out.contains("Mode:         drop"),
        "expected the drop Mode row, got: {out}"
    );
    assert!(
        out.contains("Directory:    /tmp/seed-bucket"),
        "expected the bucket Directory row, got: {out}"
    );
    assert!(
        out.contains("Token:        tok-seeded-abc"),
        "expected the token row reading the private token file, got: {out}"
    );
    assert!(
        !out.contains("Upstream:"),
        "a drop entry is not a proxy and must not render an Upstream row: {out}"
    );
    assert!(
        out.contains("worker.log") && out.contains("tunnel.log"),
        "expected worker/tunnel logs listed, got: {out}"
    );
    assert!(
        !out.contains("server.log"),
        "a drop entry must not list server.log: {out}"
    );
    assert!(
        out.contains("https://x.trycloudflare.com"),
        "expected the seeded public url, got: {out}"
    );

    let reg = registry_path(dir.path());
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "seed-drop"]);
    assert!(ok_kill, "`ft kill seed-drop` failed: {out_kill}");
    assert!(
        out_kill.contains("Removed stale service seed-drop."),
        "expected the stale-removal message, got: {out_kill}"
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-drop"),
        "kill should have removed the drop entry, but registry is: {after}"
    );
}

#[test]
fn doctor_on_a_missing_registry_exits_zero_with_no_service_checks() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["doctor"]);
    assert!(
        ok,
        "`ft doctor` must exit 0 — findings are informational, got: {out}"
    );
    assert!(
        out.contains("cloudflared"),
        "expected the cloudflared check line, got: {out}"
    );
    assert!(
        !out.contains("worker "),
        "no service checks may run without services, got: {out}"
    );
    assert!(
        out.contains("all checks passed") || out.contains("problem(s)"),
        "expected a summary line (which one depends on cloudflared), got: {out}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "doctor must create nothing, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn doctor_flags_a_live_proxy_whose_upstream_port_is_dead() {
    // Doctor's worker check is plain existence, so the test's own pid reads
    // Running here — unlike sanitize's `--foreground` cmdline probe.
    let dir = TempDir::new().unwrap();
    let port = dead_loopback_port();
    let body = format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-proxy",
      "kind": "proxy",
      "dir": null,
      "port": {port},
      "local_url": "http://127.0.0.1:{port}",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": {pid},
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-proxy-state",
      "foreground": true
    }}
  ]
}}"#,
        pid = std::process::id()
    );
    seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["doctor"]);
    assert!(
        ok,
        "a finding is not a command failure — doctor exits 0, got: {out}"
    );
    assert!(
        out.contains(&format!("proxying {port} but nothing is listening")),
        "expected the dead-upstream finding naming the port, got: {out}"
    );
    assert!(
        out.contains("502"),
        "expected the 502 explanation, got: {out}"
    );
    assert!(
        out.contains(
            "hint: start the upstream server, or stop the service (`ft kill seed-proxy` — `ft \
             sanitize` cleans background dead-upstream tunnels; stop a foreground one with \
             Ctrl-C in its terminal)"
        ),
        "expected the remediation hint verbatim, got: {out}"
    );
    assert!(
        out.contains("problem(s)"),
        "the summary must count the finding, got: {out}"
    );
    assert!(
        out.contains("worker seed-proxy: worker pid") && out.contains("fail origin seed-proxy:"),
        "expected an ok worker line and a fail origin line, got: {out}"
    );
    let after = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after.contains("seed-proxy"),
        "doctor must not mutate the registry, got: {after}"
    );
}

#[test]
fn doctor_flags_a_stale_run_service_whose_command_is_still_running() {
    let dir = TempDir::new().unwrap();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let body = format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-run",
      "kind": "run",
      "dir": null,
      "port": {port},
      "local_url": "http://127.0.0.1:{port}",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "command_pid": {pid},
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-run-state",
      "foreground": false
    }}
  ]
}}"#,
        pid = std::process::id()
    );
    seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["doctor"]);
    // The listener must outlive the run: the orphan cross-check probes it.
    drop(listener);

    assert!(
        ok,
        "a finding is not a command failure — doctor exits 0, got: {out}"
    );
    assert!(
        out.contains("command seed-run: tunnel dead, command still running"),
        "expected the orphan finding for the run command, got: {out}"
    );
    assert!(
        out.contains(&format!("pid {} is alive", std::process::id()))
            && out.contains(&format!("127.0.0.1:{port} still answers")),
        "expected the confident branch's evidence (live pid + answering port), got: {out}"
    );
    assert!(
        out.contains("stop it if it is the command") && out.contains("`ft kill seed-run`"),
        "expected the shared verify-first hint naming the kill, got: {out}"
    );
    let after = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after.contains("seed-run"),
        "doctor must not mutate the registry, got: {after}"
    );
}

#[test]
fn sanitize_on_a_missing_registry_reports_nothing_and_creates_no_state() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["sanitize"]);
    assert!(ok, "`ft sanitize` on a fresh machine failed: {out}");
    assert!(
        out.contains("Nothing to clean."),
        "expected the nothing-to-clean message, got: {out}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "a no-op sanitize must create nothing, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn sanitize_keeps_a_healthy_live_service() {
    let dir = TempDir::new().unwrap();
    let worker = spawn_foreground_worker();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    seed_registry(dir.path(), &foreground_proxy_json(worker.pid(), port));

    let (ok, out) = run_ft(dir.path(), &["sanitize"]);
    // The listener (and worker) must outlive the run: the probes happen inside it.
    drop(listener);
    drop(worker);

    assert!(ok, "`ft sanitize` on a healthy registry failed: {out}");
    assert!(
        out.contains("Nothing to clean."),
        "expected the nothing-to-clean message, got: {out}"
    );
    assert!(
        !out.contains("Sanitized") && !out.contains("Left"),
        "nothing may be reported removed or skipped, got: {out}"
    );
    let after = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after.contains("seed-proxy"),
        "the healthy entry must survive untouched, registry: {after}"
    );
}

#[test]
fn sanitize_reports_but_never_removes_a_foreground_zombie() {
    let dir = TempDir::new().unwrap();
    let worker = spawn_foreground_worker();
    let port = dead_loopback_port();
    seed_registry(dir.path(), &foreground_proxy_json(worker.pid(), port));

    let (ok, out) = run_ft(dir.path(), &["sanitize"]);
    // The decoy must outlive the run: the liveness probe reads its cmdline
    // inside it.
    drop(worker);

    assert!(ok, "a skipped foreground zombie is not a failure: {out}");
    assert!(
        out.contains("Left 1 foreground service"),
        "expected the left-alone note, got: {out}"
    );
    assert!(
        out.contains("seed-proxy"),
        "the skipped service must be named, got: {out}"
    );
    assert!(
        !out.contains("Sanitized"),
        "nothing may be reported removed, got: {out}"
    );
    let after = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after.contains("seed-proxy"),
        "a foreground zombie must never be removed, registry: {after}"
    );
}

#[test]
fn sanitize_reaps_a_stale_proxy_entry() {
    let dir = TempDir::new().unwrap();
    let reg = seed_registry(
        dir.path(),
        &proxy_registry_json(4_000_000, "2026-07-21T00:00:00Z", None),
    );

    let (ok, out) = run_ft(dir.path(), &["clean"]);

    assert!(ok, "`ft clean` on a stale proxy registry failed: {out}");
    assert!(
        out.contains("Sanitized 1 service(s)"),
        "expected one reaped service, got: {out}"
    );
    assert!(
        out.contains("- seed-proxy (worker no longer running)"),
        "expected the per-entry reason bullet, got: {out}"
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-proxy"),
        "sanitize should have removed the stale entry, registry: {after}"
    );
}

#[test]
fn sanitize_keeps_a_fresh_reservation_and_reaps_an_expired_one() {
    let dir = TempDir::new().unwrap();
    let body = format!(
        r#"{{
  "next_id": 3,
  "services": [
    {{
      "id": 1,
      "name": "proxy-fresh",
      "kind": "proxy",
      "dir": null,
      "port": 3001,
      "local_url": "http://127.0.0.1:3001",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "{fresh}",
      "state_dir": "/tmp/proxy-fresh-state",
      "foreground": false
    }},
    {{
      "id": 2,
      "name": "proxy-expired",
      "kind": "proxy",
      "dir": null,
      "port": 3002,
      "local_url": "http://127.0.0.1:3002",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/proxy-expired-state",
      "foreground": false
    }}
  ]
}}"#,
        fresh = now_rfc3339()
    );
    let reg = seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["sanitize"]);

    assert!(ok, "`ft sanitize` on the reservations failed: {out}");
    assert!(
        out.contains("Sanitized 1 service(s)") && out.contains("proxy-expired"),
        "expected exactly the expired reservation reaped, got: {out}"
    );
    assert!(
        out.contains("(worker pid was never recorded"),
        "expected the abandoned-reservation reason, got: {out}"
    );
    assert!(
        !out.contains("proxy-fresh"),
        "the fresh reservation must not be reported, got: {out}"
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        after.contains("proxy-fresh") && !after.contains("proxy-expired"),
        "sanitize must keep the fresh and drop the expired reservation, registry: {after}"
    );
}

#[test]
fn hook_help_documents_the_command() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["hook", "--help"]);
    assert!(ok, "`ft hook --help` failed: {out}");
    assert!(
        out.contains("Usage: ft hook"),
        "missing the usage line in: {out}"
    );
    assert!(out.contains("--port"), "missing --port in: {out}");
    assert!(out.contains("--name"), "missing --name in: {out}");
    assert!(
        out.contains("--foreground"),
        "missing --foreground in: {out}"
    );
    assert!(out.contains("--keep"), "missing --keep in: {out}");
    assert!(
        out.contains("/__inspect"),
        "the help must document the inspection paths in: {out}"
    );
}

#[test]
fn hook_usage_errors_leave_no_state() {
    let dir = TempDir::new().unwrap();
    for (args, expected) in [
        (
            &["hook", "--port", "abc"][..],
            "invalid digit found in string",
        ),
        (&["hook", "--port", "0"][..], "0 is not in 1..=65535"),
        (
            &["hook", "--port", "70000"][..],
            "70000 is not in 1..=65535",
        ),
        (&["hook", "--keep", "0"][..], "0 is not in 1..=1000"),
        (&["hook", "--keep", "1001"][..], "1001 is not in 1..=1000"),
    ] {
        let (ok, out) = run_ft(dir.path(), args);
        assert!(
            !ok,
            "expected a failure for `ft {}`, got: {out}",
            args.join(" ")
        );
        assert!(
            out.contains(expected),
            "expected `{expected}` for `ft {}`, got: {out}",
            args.join(" ")
        );
    }
    assert!(
        tree_paths(dir.path()).is_empty(),
        "rejected hooks must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn hook_refuses_an_occupied_port_and_leaves_no_state() {
    let dir = TempDir::new().unwrap();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let port_arg = port.to_string();

    let (ok, out) = run_ft(dir.path(), &["hook", "--port", &port_arg]);
    // The listener must outlive the run: the probe happens inside it.
    drop(listener);

    assert!(!ok, "an occupied port must fail `ft hook`, got: {out}");
    assert!(
        out.contains(&format!("port {port} is already in use")),
        "expected the occupied-port error naming the port, got: {out}"
    );
    assert!(
        tree_paths(dir.path()).is_empty(),
        "a refused hook must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn hook_fixture_renders_in_ls_and_detail() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "next_id": 3,
  "services": [
    {
      "id": 1,
      "name": "seed-hook",
      "kind": "hook",
      "dir": null,
      "port": 9000,
      "local_url": "http://127.0.0.1:9000",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-hook-state",
      "foreground": false
    }
  ]
}"#;
    seed_registry(dir.path(), body);

    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` on a hook registry failed: {out_ls}");
    assert!(
        out_ls.contains("seed-hook") && out_ls.contains("stale") && out_ls.contains("9000"),
        "expected the hook entry listed with its recorded-but-dead worker status \
         and port, got: {out_ls}"
    );

    let (ok, out) = run_ft(dir.path(), &["detail", "seed-hook"]);
    assert!(ok, "`ft detail seed-hook` failed: {out}");
    assert!(
        out.contains("Mode:         hook"),
        "expected the hook Mode row, got: {out}"
    );
    assert!(
        !out.contains("Directory:"),
        "a hook entry must not render a Directory row: {out}"
    );
    assert!(
        !out.contains("Upstream:"),
        "a hook entry is not a proxy and must not render an Upstream row: {out}"
    );
    assert!(
        out.contains("requests.json"),
        "expected the hook request store listed, got: {out}"
    );
    assert!(
        out.contains("worker.log") && out.contains("tunnel.log"),
        "expected worker/tunnel logs listed, got: {out}"
    );
    assert!(
        !out.contains("server.log"),
        "a hook entry must not list server.log: {out}"
    );
    assert!(
        out.contains("https://x.trycloudflare.com"),
        "expected the seeded public url, got: {out}"
    );

    let reg = registry_path(dir.path());
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "seed-hook"]);
    assert!(ok_kill, "`ft kill seed-hook` failed: {out_kill}");
    assert!(
        out_kill.contains("Removed stale service seed-hook."),
        "expected the stale-removal message, got: {out_kill}"
    );
    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        !after.contains("seed-hook"),
        "kill should have removed the hook entry, but registry is: {after}"
    );
}

#[test]
fn start_help_documents_the_static_origin_flags() {
    let dir = TempDir::new().unwrap();
    let (ok, out) = run_ft(dir.path(), &["--help"]);
    assert!(ok, "`ft --help` failed: {out}");
    assert!(out.contains("--spa"), "missing --spa in: {out}");
    assert!(out.contains("--cors"), "missing --cors in: {out}");
    assert!(out.contains("--token"), "missing --token in: {out}");
    assert!(
        out.contains("[env: FT_TOKEN]"),
        "missing the FT_TOKEN env pin in: {out}"
    );
}

#[test]
fn token_flags_read_the_ft_token_env() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    let inbox = dir.path().join("inbox");
    fs::create_dir_all(&inbox).unwrap();
    let site = site.to_string_lossy().into_owned();
    let inbox = inbox.to_string_lossy().into_owned();

    let (ok, out) = run_ft_with_env(dir.path(), &[&site], &[("FT_TOKEN", "   ")]);
    assert!(
        !ok,
        "a whitespace-only FT_TOKEN must fail the static start: {out}"
    );
    assert!(
        out.contains("--token must be a non-empty secret"),
        "the static origin must surface the env-fed token refusal, got: {out}"
    );

    let (ok, out) = run_ft_with_env(dir.path(), &["drop", &inbox], &[("FT_TOKEN", "   ")]);
    assert!(
        !ok,
        "a whitespace-only FT_TOKEN must fail the drop start: {out}"
    );
    assert!(
        out.contains("--token must be a non-empty secret"),
        "the drop origin must surface the env-fed token refusal, got: {out}"
    );

    for args in [
        vec![&site, "--token", "  "],
        vec!["drop", &inbox, "--token", "  "],
    ] {
        let (ok, out) = run_ft_with_env(dir.path(), &args, &[("FT_TOKEN", "a-valid-env-secret")]);
        assert!(
            !ok,
            "the argv --token must take precedence over FT_TOKEN for `ft {}`: {out}",
            args.join(" ")
        );
        assert!(
            out.contains("--token must be a non-empty secret"),
            "expected the argv value (not the env one) to be checked for `ft {}`, got: {out}",
            args.join(" ")
        );
    }
}

#[test]
fn printing_commands_piped_to_head_exit_quietly() {
    // Rust ignores SIGPIPE, so `ft logs | head` used to panic with
    // "Broken pipe"; printing commands restore the default disposition.
    let dir = TempDir::new().unwrap();
    seed_registry(
        dir.path(),
        &registry_json(4000000, false, Some("https://x.trycloudflare.com")),
    );
    // Logs exceed the 64 KiB pipe buffer so writes continue past `head`
    // exiting — the broken pipe is actually hit.
    let svc = dir.path().join("freeoxide/tunnel/services/seed-svc");
    fs::create_dir_all(&svc).unwrap();
    let fat_line = format!("{}\n", "x".repeat(2048));
    for log in ["tunnel.log", "worker.log"] {
        let mut body = String::new();
        while body.len() < 96 * 1024 {
            body.push_str(&fat_line);
        }
        fs::write(svc.join(log), body).unwrap();
    }
    let out = Command::new("sh")
        .arg("-c")
        .arg("\"$1\" logs seed-svc | head -1")
        .arg("ft")
        .arg(ft_bin())
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .output()
        .expect("spawning the piped ft command");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked") && !stderr.contains("Broken pipe"),
        "a printing command piped to head must not panic, stderr: {stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("--- tunnel ---"),
        "head should have received the first line, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn proxy_takes_no_static_origin_flags() {
    let dir = TempDir::new().unwrap();
    for args in [
        vec!["proxy", "--help"],
        vec!["proxy", "3000", "--spa"],
        vec!["proxy", "3000", "--cors"],
        vec!["proxy", "3000", "--token", "sekrit"],
    ] {
        let (ok, out) = run_ft(dir.path(), &args);
        if args == vec!["proxy", "--help"] {
            assert!(ok, "`ft proxy --help` failed: {out}");
            assert!(
                !out.contains("--spa") && !out.contains("--cors") && !out.contains("--token"),
                "proxy help must not advertise static-origin flags: {out}"
            );
        } else {
            assert!(
                !ok,
                "expected a usage error for `ft {}`, got: {out}",
                args.join(" ")
            );
            assert!(
                out.contains("unexpected argument"),
                "expected a clap unknown-argument error for `ft {}`, got: {out}",
                args.join(" ")
            );
        }
    }
    assert!(
        tree_paths(dir.path()).is_empty(),
        "rejected proxy invocations must leave no state, found: {:?}",
        tree_paths(dir.path())
    );
}

#[test]
fn static_flags_fixture_renders_in_detail() {
    let dir = TempDir::new().unwrap();
    let body = r#"{
  "next_id": 3,
  "services": [
    {
      "id": 1,
      "name": "flagged-svc",
      "kind": "static",
      "dir": "/tmp/seed-dir",
      "port": 8080,
      "local_url": "http://127.0.0.1:8080",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "static_flags": { "spa": true, "cors": true, "token": "hunter2" },
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-state",
      "foreground": false
    },
    {
      "id": 2,
      "name": "plain-svc",
      "kind": "static",
      "dir": "/tmp/plain-dir",
      "port": 8081,
      "local_url": "http://127.0.0.1:8081",
      "public_url": null,
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/plain-state",
      "foreground": false
    }
  ]
}"#;
    seed_registry(dir.path(), body);

    let (ok, out) = run_ft(dir.path(), &["detail", "flagged-svc"]);
    assert!(ok, "`ft detail flagged-svc` failed: {out}");
    assert!(
        out.contains("SPA:          on"),
        "expected the SPA row on, got: {out}"
    );
    assert!(
        out.contains("CORS:         on"),
        "expected the CORS row on, got: {out}"
    );
    assert!(
        out.contains("Token:        hunter2"),
        "expected the configured token row, got: {out}"
    );

    let (ok_plain, out_plain) = run_ft(dir.path(), &["detail", "plain-svc"]);
    assert!(ok_plain, "`ft detail plain-svc` failed: {out_plain}");
    assert!(
        out_plain.contains("SPA:          off") && out_plain.contains("CORS:         off"),
        "a plain static entry must render both flags off, got: {out_plain}"
    );
    assert!(
        !out_plain.contains("Token:"),
        "a plain static entry must not render a Token row: {out_plain}"
    );
}

#[test]
fn static_flags_persist_through_a_full_registry_rewrite() {
    let dir = TempDir::new().unwrap();
    let body = format!(
        r#"{{
  "next_id": 3,
  "services": [
    {{
      "id": 1,
      "name": "flagged-fresh",
      "kind": "static",
      "dir": "/tmp/seed-dir",
      "port": 8080,
      "local_url": "http://127.0.0.1:8080",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "static_flags": {{ "spa": true, "cors": true, "token": "hunter2" }},
      "created_at": "{fresh}",
      "state_dir": "/tmp/seed-state",
      "foreground": false
    }},
    {{
      "id": 2,
      "name": "expired-reservation",
      "kind": "static",
      "dir": "/tmp/old-dir",
      "port": 8081,
      "local_url": "http://127.0.0.1:8081",
      "public_url": null,
      "worker_pid": 0,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/old-state",
      "foreground": false
    }}
  ]
}}"#,
        fresh = now_rfc3339()
    );
    let reg = seed_registry(dir.path(), &body);

    let (ok, out) = run_ft(dir.path(), &["prune"]);
    assert!(ok, "`ft prune` failed: {out}");
    assert!(
        out.contains("Pruned 1 stale service") && out.contains("expired-reservation"),
        "expected exactly the expired reservation reaped, got: {out}"
    );

    let after = fs::read_to_string(&reg).unwrap();
    assert!(
        after.contains("flagged-fresh")
            && after.contains("static_flags")
            && after.contains("\"spa\":true")
            && after.contains("\"cors\":true")
            && after.contains("\"token\":\"hunter2\""),
        "the flagged entry must survive the rewrite with its flags, registry: {after}"
    );
    assert!(
        !after.contains("expired-reservation"),
        "the expired reservation must be gone, registry: {after}"
    );
}

#[test]
fn start_fails_fast_when_cloudflared_dies_first_and_publishes_when_the_url_lands() {
    let dir = TempDir::new().unwrap();
    let site_a = dir.path().join("site-a");
    let site_b = dir.path().join("site-b");
    fs::create_dir_all(&site_a).unwrap();
    fs::create_dir_all(&site_b).unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, DYING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let site_a_arg = site_a.to_string_lossy().into_owned();

    let fail_started = std::time::Instant::now();
    let (ok_fail, out_fail) = run_ft_with_env(dir.path(), &[&site_a_arg], &[("PATH", &path_env)]);
    let fail_elapsed = fail_started.elapsed();
    assert!(
        !ok_fail,
        "a cloudflared dying before the URL must fail the start, got: {out_fail}"
    );
    assert!(
        out_fail.contains("exited before the tunnel came up"),
        "expected the fail-fast message, got: {out_fail}"
    );
    assert!(
        out_fail.contains("fake cloudflared failed"),
        "expected the fake's last log line surfaced as the inline reason, got: {out_fail}"
    );
    assert!(
        fail_elapsed < std::time::Duration::from_secs(10),
        "the dead-worker failure must be fail-fast, not a poll timeout, took {fail_elapsed:?}"
    );
    let after_fail = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    assert!(
        !after_fail.contains("site-a"),
        "the failed start must tear its reservation down, registry: {after_fail}"
    );

    install_fake_cloudflared(&bin_dir, DELAYED_PUBLISHING_CLOUDFLARED);
    seed_registry(dir.path(), &registry_json(4_000_000, false, None));
    let site_b_arg = site_b.to_string_lossy().into_owned();
    let start_child = Command::new(ft_bin())
        .arg(&site_b_arg)
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &path_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning the delayed start");
    assert!(
        wait_for_recorded_worker_pid(dir.path(), "site-b"),
        "the start must reserve its entry and record the worker pid"
    );
    let (ok_prune, out_prune) = run_ft(dir.path(), &["prune"]);
    let start_output = start_child
        .wait_with_output()
        .expect("waiting for the delayed start");
    let ok_start = start_output.status.success();
    let mut out_start = String::from_utf8_lossy(&start_output.stdout).into_owned();
    out_start.push_str(&String::from_utf8_lossy(&start_output.stderr));
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let worker_live_at_start =
        process_alive_zombie_aware(u32::try_from(worker_pid).unwrap_or(u32::MAX));
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "site-b"]);

    assert!(
        ok_prune && out_prune.contains("Pruned 1 stale service"),
        "a concurrent registry rewrite (prune) must not disturb the start, got: {out_prune}"
    );
    assert!(
        ok_start,
        "a publishing cloudflared must start the service, got: {out_start}"
    );
    assert!(
        out_start.contains("Started site-b"),
        "expected the service name line, got: {out_start}"
    );
    assert!(
        out_start.contains("Public:  https://fake-e2e-words.trycloudflare.com"),
        "expected the discovered public URL in the start output, got: {out_start}"
    );
    assert!(
        registry_at_start.contains("\"kind\":\"static\"")
            && registry_at_start.contains("https://fake-e2e-words.trycloudflare.com"),
        "expected the entry with its public URL, registry: {registry_at_start}"
    );
    assert!(
        worker_pid > 1,
        "the entry must record a real worker pid, registry: {registry_at_start}"
    );
    assert!(
        worker_live_at_start,
        "the recorded worker pid {worker_pid} must belong to a live process at start time"
    );
    assert!(ok_kill, "`ft kill site-b` failed: {out_kill}");
    let after_kill = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after_kill.contains("\"services\":[]"),
        "kill must empty the registry, got: {after_kill}"
    );
    assert!(
        wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX)),
        "worker pid {worker_pid} must be dead after `ft kill`"
    );
}

#[test]
fn run_publishes_the_tunnel_once_the_origin_accepts_and_kill_stops_the_whole_tree() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    seed_registry(dir.path(), &registry_json(4_000_000, false, None));
    install_fake_cloudflared(&bin_dir, DELAYED_PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let port_arg = port.to_string();

    let run_child = Command::new(ft_bin())
        .args(["run", "--port", &port_arg, "--", "sleep", "30"])
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &path_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning the delayed run");
    assert!(
        wait_for_registry_entry(dir.path(), "\"kind\":\"run\""),
        "the run must reserve its entry"
    );
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("bind the origin port");
    assert!(
        wait_for_port_accept(port),
        "the origin must be accepting before the URL lands"
    );
    let (ok_prune, out_prune) = run_ft(dir.path(), &["prune"]);
    let run_output = run_child
        .wait_with_output()
        .expect("waiting for the delayed run");
    let ok = run_output.status.success();
    let mut out = String::from_utf8_lossy(&run_output.stdout).into_owned();
    out.push_str(&String::from_utf8_lossy(&run_output.stderr));
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let command_pid = json_u64_field(&registry_at_start, "command_pid").unwrap_or(0);
    let tunnel_pid = json_u64_field(&registry_at_start, "tunnel_pid").unwrap_or(0);
    let name = json_str_field(&registry_at_start, "name").unwrap_or_default();
    let worker_live_at_start =
        process_alive_zombie_aware(u32::try_from(worker_pid).unwrap_or(u32::MAX));
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", &name]);

    assert!(
        ok_prune && out_prune.contains("Pruned 1 stale service"),
        "a concurrent registry rewrite (prune) must not disturb the run, got: {out_prune}"
    );
    assert!(
        ok,
        "the run must succeed once the origin accepts, got: {out}"
    );
    assert!(
        out.contains("https://fake-e2e-words.trycloudflare.com"),
        "expected the fake tunnel URL in the run output, got: {out}"
    );
    assert!(
        registry_at_start.contains("\"kind\":\"run\"")
            && registry_at_start.contains("https://fake-e2e-words.trycloudflare.com"),
        "expected a run-kind entry with its public URL, registry: {registry_at_start}"
    );
    assert!(
        worker_pid > 1,
        "the entry must record the worker pid, registry: {registry_at_start}"
    );
    assert!(
        worker_live_at_start,
        "the recorded worker pid {worker_pid} must belong to a live process at start time"
    );
    assert!(
        command_pid > 0,
        "the entry must record the spawned command pid, registry: {registry_at_start}"
    );
    assert!(
        tunnel_pid > 0,
        "the entry must record the tunnel pid, registry: {registry_at_start}"
    );
    assert!(ok_kill, "`ft kill {name}` failed: {out_kill}");
    let after_kill = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after_kill.contains("\"services\":[]"),
        "kill must empty the registry, got: {after_kill}"
    );
    assert!(
        wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX)),
        "worker pid {worker_pid} must be dead after `ft kill`"
    );
    drop(origin);
    assert!(
        wait_for_port_refusal(port),
        "the command's origin port must stop accepting after `ft kill`"
    );
}

#[test]
fn run_succeeds_when_the_origin_starts_listening_after_the_url_was_published() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    seed_registry(dir.path(), "{\"next_id\":2,\"services\":[]}");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let port_arg = port.to_string();

    let started = std::time::Instant::now();
    let run_child = Command::new(ft_bin())
        .args([
            "run",
            "--port",
            &port_arg,
            "--name",
            "poll-late-origin",
            "--",
            "sleep",
            "30",
        ])
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &path_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning the late-origin run");
    assert!(
        wait_for_registry_entry(dir.path(), "\"poll-late-origin\""),
        "the run must reserve its entry"
    );
    std::thread::sleep(std::time::Duration::from_secs(2));
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("bind the origin port");
    assert!(
        wait_for_port_accept(port),
        "the origin must be accepting once bound"
    );
    let run_output = run_child
        .wait_with_output()
        .expect("waiting for the late-origin run");
    let elapsed = started.elapsed();
    let ok = run_output.status.success();
    let mut out = String::from_utf8_lossy(&run_output.stdout).into_owned();
    out.push_str(&String::from_utf8_lossy(&run_output.stderr));
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let worker_live_at_start =
        process_alive_zombie_aware(u32::try_from(worker_pid).unwrap_or(u32::MAX));

    assert!(
        ok,
        "the run must succeed once the late origin accepts, got: {out}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "the run must succeed promptly after the origin binds, not at the 30 s poll timeout, took {elapsed:?}"
    );
    assert!(
        out.contains("Started poll-late-origin"),
        "expected the started line, got: {out}"
    );
    assert!(
        out.contains("https://fake-e2e-words.trycloudflare.com"),
        "expected the fake tunnel URL in the run output, got: {out}"
    );
    assert!(
        registry_at_start.contains("\"name\":\"poll-late-origin\"")
            && registry_at_start.contains("https://fake-e2e-words.trycloudflare.com"),
        "expected the published run entry to stay registered, registry: {registry_at_start}"
    );
    assert!(
        worker_pid > 1 && worker_live_at_start,
        "the published service must stay up after ft run exits, worker pid {worker_pid}"
    );

    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "poll-late-origin"]);
    assert!(ok_kill, "ft kill poll-late-origin failed: {out_kill}");
    let after_kill = fs::read_to_string(registry_path(dir.path())).unwrap();
    assert!(
        after_kill.contains("\"services\":[]"),
        "kill must empty the registry, got: {after_kill}"
    );
    assert!(
        wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX)),
        "worker pid {worker_pid} must be dead after ft kill"
    );
    drop(origin);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn start_answering_no_to_the_sensitive_prompt_aborts_without_publishing() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let ft_arg = ft_bin().to_string_lossy().into_owned();
    let home_arg = home.to_string_lossy().into_owned();

    let mut script = Command::new("script");
    if cfg!(target_os = "macos") {
        script.args(["-q", "/dev/null"]).arg(&ft_arg).arg(&home_arg);
    } else {
        script
            .arg("-qec")
            .arg(format!("'{ft_arg}' '{home_arg}'"))
            .arg("/dev/null");
    }
    let mut child = script
        .env("HOME", &home)
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &path_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning the pty session");
    let mut stdin = child.stdin.take().expect("the pty session's stdin");
    let _ = stdin.write_all(b"n\n");
    drop(stdin);
    let output = child
        .wait_with_output()
        .expect("waiting for the pty session");
    let mut pty_out = String::from_utf8_lossy(&output.stdout).into_owned();
    pty_out.push_str(&String::from_utf8_lossy(&output.stderr));

    let seeded = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    if let Some(name) = json_str_field(&seeded, "name") {
        let _ = run_ft(dir.path(), &["kill", &name]);
    }

    assert!(
        !output.status.success(),
        "answering n to the sensitive prompt must abort the start, got: {pty_out}"
    );
    assert!(
        pty_out.contains("Proceed? [y/N]"),
        "the pty must deliver the interactive prompt, got: {pty_out}"
    );
    assert!(
        pty_out.contains("aborted"),
        "expected the abort notice, got: {pty_out}"
    );
    assert!(
        !registry_path(dir.path()).exists(),
        "an aborted start must not create a registry"
    );
}

#[test]
fn open_refuses_a_tampered_public_url() {
    let dir = TempDir::new().unwrap();
    seed_registry(
        dir.path(),
        &registry_json(4_000_000, false, Some("https://evil.example.com")),
    );

    let (ok, out) = run_ft(dir.path(), &["open", "seed-svc"]);
    assert!(!ok, "a tampered public URL must fail `ft open`, got: {out}");
    assert!(
        out.contains("malformed public URL"),
        "expected the malformed-URL refusal, got: {out}"
    );
    assert!(
        !out.contains("evil.example.com"),
        "the tampered URL must never be printed as opened, got: {out}"
    );
}

#[test]
fn open_refuses_tampered_trycloudflare_bypass_urls() {
    for tampered in [
        "https://evil.com#.trycloudflare.com",
        "https://evil.com\\.trycloudflare.com",
    ] {
        let dir = TempDir::new().unwrap();
        seed_registry(dir.path(), &registry_json(4_000_000, false, Some(tampered)));
        let (ok, out) = run_ft(dir.path(), &["open", "seed-svc"]);
        assert!(!ok, "tampered {tampered} must fail `ft open`, got: {out}");
        assert!(
            out.contains("malformed public URL"),
            "expected the malformed-URL refusal for {tampered}, got: {out}"
        );
        assert!(
            !out.contains("evil.com"),
            "the tampered URL must never be printed as opened, got: {out}"
        );
    }
}

#[test]
fn logs_prints_each_tail_with_the_missing_notice_and_follows_appends() {
    use std::io::BufRead;

    let dir = TempDir::new().unwrap();
    seed_registry(dir.path(), &registry_json(4_000_000, false, None));
    let svc = dir.path().join("freeoxide/tunnel/services/seed-svc");
    fs::create_dir_all(&svc).unwrap();
    let mut tunnel_body = String::from("tunnel-first-line-marker\n");
    let mut line_no = 0;
    while tunnel_body.len() < 100 * 1024 {
        line_no += 1;
        tunnel_body.push_str(&format!("tunnel-line-{line_no:06}\n"));
    }
    tunnel_body.push_str("tunnel-final-line-marker\n");
    fs::write(svc.join("tunnel.log"), &tunnel_body).unwrap();

    let (ok, out) = run_ft(dir.path(), &["logs", "seed-svc"]);
    assert!(ok, "`ft logs seed-svc` failed: {out}");
    assert!(
        out.contains("--- tunnel ---"),
        "expected the tunnel section header, got: {out}"
    );
    assert!(
        out.contains("tunnel-final-line-marker"),
        "expected the log's last line tailed, got: {out}"
    );
    assert!(
        !out.contains("tunnel-first-line-marker"),
        "a 100 KiB log's first line must fall outside the tail window, got: {out}"
    );
    assert!(
        out.contains("(no worker.log yet)"),
        "expected the missing worker.log notice, got: {out}"
    );

    fs::create_dir_all(svc.join("worker.log")).unwrap();
    let (ok_dir, out_dir) = run_ft(dir.path(), &["logs", "seed-svc"]);
    assert!(
        !ok_dir,
        "a directory at the worker.log path must fail `ft logs`, got: {out_dir}"
    );
    assert!(
        out_dir.contains("reading log file"),
        "expected the read failure surfaced, got: {out_dir}"
    );
    assert!(
        !out_dir.contains("(no worker.log yet)"),
        "a directory must not be confused with an absent log, got: {out_dir}"
    );
    fs::remove_dir(svc.join("worker.log")).unwrap();

    let mut child = Command::new(ft_bin())
        .args(["logs", "seed-svc", "-f"])
        .env("XDG_STATE_HOME", dir.path())
        .env("RUST_LOG", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning `ft logs seed-svc -f`");
    let stdout = child.stdout.take().expect("the followed logs stdout");
    let seen = Arc::new(Mutex::new(String::new()));
    let reader_seen = Arc::clone(&seen);
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            match line {
                Ok(l) => reader_seen.lock().unwrap().push_str(&l),
                Err(_) => break,
            }
        }
    });

    let mut reached_follow = false;
    let tail_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < tail_deadline {
        if seen.lock().unwrap().contains("(no worker.log yet)") {
            reached_follow = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));

    let mut tunnel_log = fs::OpenOptions::new()
        .append(true)
        .open(svc.join("tunnel.log"))
        .unwrap();
    tunnel_log.write_all(b"a-late-appended-line\n").unwrap();
    drop(tunnel_log);

    let mut followed = false;
    let follow_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < follow_deadline {
        if seen.lock().unwrap().contains("a-late-appended-line") {
            followed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();

    assert!(
        reached_follow,
        "the followed child never finished its initial tails, stdout so far: {}",
        seen.lock().unwrap()
    );
    assert!(
        followed,
        "an appended tunnel.log line must arrive on the followed stdout, stdout so far: {}",
        seen.lock().unwrap()
    );
}

fn wait_for_cmdline_token(pid: u32, token: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last_seen = String::from("`ps` has not completed a poll yet");
    while std::time::Instant::now() < deadline {
        let poll = Command::new("ps")
            .arg("-o")
            .arg("command=")
            .arg("-p")
            .arg(pid.to_string())
            .output();
        match poll {
            Ok(out) => {
                let command = String::from_utf8_lossy(&out.stdout).into_owned();
                if command.contains(token) {
                    return;
                }
                last_seen = format!("`ps` reports {command:?}");
            }
            Err(e) => last_seen = format!("`ps` itself failed to run: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("decoy never became probe-ready for pid {pid}: {last_seen}");
}

struct RunWorkerGroupDecoy {
    child: std::process::Child,
}

impl RunWorkerGroupDecoy {
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for RunWorkerGroupDecoy {
    fn drop(&mut self) {
        let pgid = self.child.id();
        let _ = Command::new("sh")
            .arg("-c")
            .arg(format!("kill -9 -{pgid}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

fn spawn_run_worker_group() -> RunWorkerGroupDecoy {
    use std::os::unix::process::CommandExt;
    let child = Command::new("sh")
        .args(["-c", "while :; do sleep 30; done", "run-worker"])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawning decoy run-worker group");
    let decoy = RunWorkerGroupDecoy { child };
    wait_for_cmdline_token(decoy.pid(), "run-worker");
    decoy
}

fn wait_for_decoy_exit(child: &mut std::process::Child) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if child.try_wait().expect("try_wait the decoy").is_some() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.try_wait().expect("try_wait the decoy").is_some()
}

#[test]
fn kill_and_sanitize_tear_down_a_live_run_worker_group() {
    let dir_a = TempDir::new().unwrap();
    let mut decoy_a = spawn_run_worker_group();
    seed_registry(
        dir_a.path(),
        &registry_json(decoy_a.pid(), false, Some("https://x.trycloudflare.com")),
    );

    let (ok_kill, out_kill) = run_ft(dir_a.path(), &["kill", "seed-svc"]);
    let kill_reaped = wait_for_decoy_exit(&mut decoy_a.child);
    let after_kill = fs::read_to_string(registry_path(dir_a.path())).unwrap_or_default();

    assert!(ok_kill, "`ft kill seed-svc` failed: {out_kill}");
    assert!(
        out_kill.contains("Stopped seed-svc."),
        "expected the live worker's stopped message, got: {out_kill}"
    );
    assert!(
        kill_reaped,
        "`ft kill` must tear down the live run-worker group (pid {})",
        decoy_a.pid()
    );
    assert!(
        !after_kill.contains("seed-svc"),
        "kill must remove the entry, registry: {after_kill}"
    );

    let dir_b = TempDir::new().unwrap();
    let mut decoy_b = spawn_run_worker_group();
    let port = dead_loopback_port();
    let body = format!(
        r#"{{
  "next_id": 2,
  "services": [
    {{
      "id": 1,
      "name": "seed-run",
      "kind": "run",
      "dir": null,
      "port": {port},
      "local_url": "http://127.0.0.1:{port}",
      "public_url": "https://x.trycloudflare.com",
      "worker_pid": {worker_pid},
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-run-state",
      "foreground": false
    }}
  ]
}}"#,
        worker_pid = decoy_b.pid()
    );
    seed_registry(dir_b.path(), &body);

    let (ok_sanitize, out_sanitize) = run_ft(dir_b.path(), &["sanitize"]);
    let sanitize_reaped = wait_for_decoy_exit(&mut decoy_b.child);
    let after_sanitize = fs::read_to_string(registry_path(dir_b.path())).unwrap_or_default();

    assert!(ok_sanitize, "`ft sanitize` failed: {out_sanitize}");
    assert!(
        out_sanitize.contains(&format!("- seed-run (upstream 127.0.0.1:{port} is dead")),
        "expected the zombie bullet naming the dead upstream, got: {out_sanitize}"
    );
    assert!(
        sanitize_reaped,
        "`ft sanitize` must tear down the live run-worker group (pid {})",
        decoy_b.pid()
    );
    assert!(
        !after_sanitize.contains("seed-run"),
        "sanitize must remove the zombie entry, registry: {after_sanitize}"
    );
}
struct GuardedChild {
    child: std::process::Child,
    tunnel_pid: Option<u32>,
    command_pid: Option<u32>,
}

impl GuardedChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for GuardedChild {
    fn drop(&mut self) {
        for pid in [self.tunnel_pid, self.command_pid].into_iter().flatten() {
            if pid > 0 {
                let _ = Command::new("sh")
                    .arg("-c")
                    .arg(format!("kill -9 {pid}"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_guarded_ft(
    args: &[String],
    xdg_root: &std::path::Path,
    path_env: &str,
) -> (
    GuardedChild,
    Arc<Mutex<String>>,
    Vec<std::thread::JoinHandle<()>>,
) {
    let mut child = Command::new(ft_bin())
        .args(args)
        .env("XDG_STATE_HOME", xdg_root)
        .env("RUST_LOG", "")
        .env("PATH", path_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning guarded ft child");
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let seen = Arc::new(Mutex::new(String::new()));
    let guarded = GuardedChild {
        child,
        tunnel_pid: None,
        command_pid: None,
    };
    let mut readers = Vec::new();
    if let Some(stdout) = stdout {
        let seen_clone = Arc::clone(&seen);
        readers.push(std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        let mut captured = seen_clone.lock().unwrap();
                        captured.push_str(&line);
                        captured.push('\n');
                    }
                    Err(_) => break,
                }
            }
        }));
    }
    if let Some(stderr) = stderr {
        let seen_clone = Arc::clone(&seen);
        readers.push(std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stderr).lines() {
                match line {
                    Ok(line) => {
                        let mut captured = seen_clone.lock().unwrap();
                        captured.push_str(&line);
                        captured.push('\n');
                    }
                    Err(_) => break,
                }
            }
        }));
    }
    (guarded, seen, readers)
}

fn wait_for_captured_output(seen: &Arc<Mutex<String>>, needles: &[&str]) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let captured = seen.lock().unwrap().clone();
        if needles.iter().all(|needle| captured.contains(needle)) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let captured = seen.lock().unwrap().clone();
    needles.iter().all(|needle| captured.contains(needle))
}

fn captured_child_exit(child: &mut std::process::Child) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.try_wait().unwrap_or_default()
}

fn signal_single_pid(pid: u32, signal: &str) -> bool {
    if pid == 0 {
        return false;
    }
    Command::new("sh")
        .arg("-c")
        .arg(format!("kill -{signal} {pid}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn registry_service_slice<'a>(body: &'a str, name: &str) -> &'a str {
    match body.find(&format!("\"{name}\"")) {
        Some(at) => &body[at..],
        None => "",
    }
}

fn service_pid_field(body: &str, name: &str, field: &str) -> u32 {
    json_u64_field(registry_service_slice(body, name), field)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0)
}

fn service_str_field(body: &str, name: &str, field: &str) -> Option<String> {
    json_str_field(registry_service_slice(body, name), field)
}

fn wait_for_file_contains(path: &std::path::Path, needle: &str, timeout_secs: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    while std::time::Instant::now() < deadline {
        if fs::read_to_string(path)
            .map(|body| body.contains(needle))
            .unwrap_or(false)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    fs::read_to_string(path)
        .map(|body| body.contains(needle))
        .unwrap_or(false)
}

fn raw_http_exchange(port: u16, request: &str) -> String {
    let mut stream = match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
        Ok(stream) => stream,
        Err(_) => return String::new(),
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    if stream.write_all(request.as_bytes()).is_err() {
        return String::new();
    }
    use std::io::Read;
    let mut response = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                response.push_str(&String::from_utf8_lossy(&buf[..count]));
                if response.contains("\r\n\r\n") && response.len() > 4096 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    response
}

fn tunnel_pid_for_port(port: u16) -> Option<u32> {
    let output = Command::new("ps")
        .args(["-ax", "-o", "pid=,command="])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let needle = format!("http://127.0.0.1:{port}");
    for line in text.lines() {
        if line.contains("cloudflared") && line.contains(&needle) {
            for token in line.split_whitespace() {
                if let Ok(pid) = token.parse::<u32>() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn wait_for_tunnel_pid_for_port(port: u16) -> Option<u32> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Some(pid) = tunnel_pid_for_port(port) {
            return Some(pid);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    tunnel_pid_for_port(port)
}

#[test]
fn foreground_static_announces_registers_serves_and_sigterm_removes_everything() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "foreground static marker\n").unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let args = vec![
        site.to_string_lossy().into_owned(),
        "--foreground".to_string(),
        "--name".to_string(),
        "fg-site".to_string(),
        "--port".to_string(),
        port.to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let child_pid = guarded.pid();
    let announced = wait_for_captured_output(
        &seen,
        &[
            "Started fg-site",
            "Public:  https://fake-e2e-words.trycloudflare.com",
        ],
    );
    let registry_at_announce = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let recorded_worker_pid = service_pid_field(&registry_at_announce, "fg-site", "worker_pid");
    let recorded_public_url = service_str_field(&registry_at_announce, "fg-site", "public_url");
    let tunnel_pid = service_pid_field(&registry_at_announce, "fg-site", "tunnel_pid");
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    let origin_accepts = wait_for_port_accept(port);
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let stdout_final = seen.lock().unwrap().clone();
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let tunnel_dead = tunnel_pid > 0 && wait_for_process_death(tunnel_pid);
    let port_refused = wait_for_port_refusal(port);
    assert!(
        announced,
        "foreground static must announce Started and Public: {stdout_final}"
    );
    assert!(
        stdout_final.contains("Started fg-site")
            && stdout_final.contains("Public:  https://fake-e2e-words.trycloudflare.com"),
        "foreground static stdout must carry the announcement: {stdout_final}"
    );
    assert!(
        registry_at_announce.contains("\"foreground\":true")
            && registry_at_announce.contains("\"kind\":\"static\""),
        "foreground static must register as foreground static: {registry_at_announce}"
    );
    assert_eq!(recorded_worker_pid, child_pid);
    assert_eq!(
        recorded_public_url.as_deref(),
        Some("https://fake-e2e-words.trycloudflare.com")
    );
    assert!(
        tunnel_pid > 0,
        "foreground static must record a tunnel pid: {registry_at_announce}"
    );
    assert!(
        origin_accepts,
        "foreground static origin must accept connections"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the foreground child"
    );
    assert!(
        exit_status.is_some_and(|status| status.success()),
        "SIGTERM must take the foreground static down cleanly: {exit_status:?}"
    );
    assert!(
        !registry_after.contains("fg-site"),
        "the foreground entry must be removed on exit: {registry_after}"
    );
    assert!(
        tunnel_dead,
        "the foreground tunnel pid {tunnel_pid} must be dead"
    );
    assert!(
        port_refused,
        "the foreground static port must refuse after exit"
    );
}

#[test]
fn drop_background_publishes_token_and_kill_cleans_worker_and_port() {
    let dir = TempDir::new().unwrap();
    let bucket = dir.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let port_arg = port.to_string();
    let bucket_arg = bucket.to_string_lossy().into_owned();
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &[
            "drop",
            &bucket_arg,
            "--name",
            "drop-e2e",
            "--port",
            &port_arg,
            "--token",
            "e2e-drop-token",
        ],
        &[("PATH", &path_env)],
    );
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = service_pid_field(&registry_at_start, "drop-e2e", "worker_pid");
    let worker_live_at_start = worker_pid > 1 && process_alive_zombie_aware(worker_pid);
    let recorded_public_url = service_str_field(&registry_at_start, "drop-e2e", "public_url");
    let token_path = dir
        .path()
        .join("freeoxide/tunnel/services/drop-e2e/drop-token");
    let stored_token = fs::read_to_string(&token_path)
        .map(|body| body.trim().to_string())
        .unwrap_or_default();
    let service_dir = dir.path().join("freeoxide/tunnel/services/drop-e2e");
    let server_log_exists_at_start = service_dir.join("server.log").exists();
    let origin_accepts = wait_for_port_accept(port);
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "drop-e2e"]);
    let registry_after_kill = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_dead_after_kill = worker_pid > 0 && wait_for_process_death(worker_pid);
    let port_refused_after_kill = wait_for_port_refusal(port);
    assert!(ok_start, "background drop must start: {out_start}");
    assert!(
        out_start.contains("Started drop-e2e")
            && out_start.contains("Public:  https://fake-e2e-words.trycloudflare.com")
            && out_start.contains("Token:   e2e-drop-token"),
        "background drop must print Started, Public, and Token: {out_start}"
    );
    assert!(
        registry_at_start.contains("\"kind\":\"drop\""),
        "background drop must register kind drop: {registry_at_start}"
    );
    assert_eq!(
        recorded_public_url.as_deref(),
        Some("https://fake-e2e-words.trycloudflare.com")
    );
    assert!(
        worker_pid > 1,
        "background drop must record a real worker pid: {registry_at_start}"
    );
    assert!(
        worker_live_at_start,
        "the drop worker pid {worker_pid} must be live at start"
    );
    assert_eq!(stored_token, "e2e-drop-token");
    assert!(
        !server_log_exists_at_start,
        "a live drop worker must not create server.log"
    );
    assert!(origin_accepts, "the drop origin must accept connections");
    assert!(ok_kill, "ft kill must clean up the drop worker: {out_kill}");
    assert!(
        !registry_after_kill.contains("drop-e2e"),
        "ft kill must remove the drop entry: {registry_after_kill}"
    );
    assert!(
        worker_dead_after_kill,
        "the drop worker pid {worker_pid} must be dead after kill"
    );
    assert!(
        port_refused_after_kill,
        "the drop port must refuse after kill"
    );
}

#[test]
fn hook_background_records_marker_and_kill_cleans_worker_and_port() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let port_arg = port.to_string();
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &["hook", "--name", "hook-e2e", "--port", &port_arg],
        &[("PATH", &path_env)],
    );
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = service_pid_field(&registry_at_start, "hook-e2e", "worker_pid");
    let worker_live_at_start = worker_pid > 1 && process_alive_zombie_aware(worker_pid);
    let service_dir = dir.path().join("freeoxide/tunnel/services/hook-e2e");
    let server_log_exists_at_start = service_dir.join("server.log").exists();
    let body = "hook-body-marker";
    let post_request = format!(
        "POST /marker HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let post_response = raw_http_exchange(port, &post_request);
    let requests_contains_marker =
        wait_for_file_contains(&service_dir.join("requests.json"), body, 5);
    let inspect_request =
        "GET /__inspect.json HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n";
    let inspect_response = raw_http_exchange(port, inspect_request);
    let inspect_contains_marker = inspect_response.contains(body);
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "hook-e2e"]);
    let registry_after_kill = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_dead_after_kill = worker_pid > 0 && wait_for_process_death(worker_pid);
    let port_refused_after_kill = wait_for_port_refusal(port);
    assert!(ok_start, "background hook must start: {out_start}");
    assert!(
        out_start.contains("Started hook-e2e")
            && out_start.contains("Public:  https://fake-e2e-words.trycloudflare.com"),
        "background hook must print Started and Public: {out_start}"
    );
    assert!(
        registry_at_start.contains("\"kind\":\"hook\""),
        "background hook must register kind hook: {registry_at_start}"
    );
    assert!(
        worker_pid > 1,
        "background hook must record a real worker pid: {registry_at_start}"
    );
    assert!(
        worker_live_at_start,
        "the hook worker pid {worker_pid} must be live at start"
    );
    assert!(
        post_response.contains("200") && post_response.contains("recorded"),
        "the hook POST must answer 200 recorded: {post_response}"
    );
    assert!(
        requests_contains_marker,
        "requests.json must contain the hook marker"
    );
    assert!(
        inspect_contains_marker,
        "inspect JSON must contain the hook marker: {inspect_response}"
    );
    assert!(
        !server_log_exists_at_start,
        "a live hook worker must not create server.log"
    );
    assert!(ok_kill, "ft kill must clean up the hook worker: {out_kill}");
    assert!(
        !registry_after_kill.contains("hook-e2e"),
        "ft kill must remove the hook entry: {registry_after_kill}"
    );
    assert!(
        worker_dead_after_kill,
        "the hook worker pid {worker_pid} must be dead after kill"
    );
    assert!(
        port_refused_after_kill,
        "the hook port must refuse after kill"
    );
}

#[test]
fn proxy_background_leaves_upstream_owned_and_static_worker_writes_server_log() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let upstream =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral upstream listener");
    let proxy_port = upstream.local_addr().expect("local addr").port();
    let proxy_port_arg = proxy_port.to_string();
    let (ok_proxy_start, out_proxy_start) = run_ft_with_env(
        dir.path(),
        &["proxy", &proxy_port_arg, "--name", "proxy-e2e"],
        &[("PATH", &path_env)],
    );
    let registry_proxy = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let proxy_worker_pid = service_pid_field(&registry_proxy, "proxy-e2e", "worker_pid");
    let proxy_tunnel_pid = service_pid_field(&registry_proxy, "proxy-e2e", "tunnel_pid");
    let proxy_worker_live = proxy_worker_pid > 1 && process_alive_zombie_aware(proxy_worker_pid);
    let proxy_service_dir = dir.path().join("freeoxide/tunnel/services/proxy-e2e");
    let proxy_worker_log_exists = proxy_service_dir.join("worker.log").exists();
    let proxy_server_log_exists = proxy_service_dir.join("server.log").exists();
    let (ok_proxy_kill, out_proxy_kill) = run_ft(dir.path(), &["kill", "proxy-e2e"]);
    let registry_after_proxy_kill =
        fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let proxy_worker_dead = proxy_worker_pid > 0 && wait_for_process_death(proxy_worker_pid);
    let upstream_accepts_after_kill = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).is_ok();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "static server log control\n").unwrap();
    let static_port = dead_loopback_port();
    let static_port_arg = static_port.to_string();
    let site_arg = site.to_string_lossy().into_owned();
    let (ok_static_start, out_static_start) = run_ft_with_env(
        dir.path(),
        &[
            &site_arg,
            "--name",
            "static-log-control",
            "--port",
            &static_port_arg,
        ],
        &[("PATH", &path_env)],
    );
    let registry_static = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let static_worker_pid = service_pid_field(&registry_static, "static-log-control", "worker_pid");
    let static_worker_live = static_worker_pid > 1 && process_alive_zombie_aware(static_worker_pid);
    let static_service_dir = dir
        .path()
        .join("freeoxide/tunnel/services/static-log-control");
    let static_server_log_exists = static_service_dir.join("server.log").exists();
    let static_origin_accepts = wait_for_port_accept(static_port);
    let (ok_static_kill, out_static_kill) = run_ft(dir.path(), &["kill", "static-log-control"]);
    let registry_after_static_kill =
        fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let static_worker_dead = static_worker_pid > 0 && wait_for_process_death(static_worker_pid);
    let static_port_refused = wait_for_port_refusal(static_port);
    assert!(
        ok_proxy_start,
        "background proxy must start: {out_proxy_start}"
    );
    assert!(
        out_proxy_start.contains("Started proxy-e2e")
            && out_proxy_start.contains("Public:  https://fake-e2e-words.trycloudflare.com"),
        "background proxy must print Started and Public: {out_proxy_start}"
    );
    assert!(
        registry_proxy.contains("\"kind\":\"proxy\""),
        "background proxy must register kind proxy: {registry_proxy}"
    );
    assert!(
        proxy_worker_pid > 1,
        "background proxy must record a real worker pid: {registry_proxy}"
    );
    assert!(
        proxy_worker_live,
        "the proxy worker pid {proxy_worker_pid} must be live at start"
    );
    assert!(
        proxy_tunnel_pid > 0,
        "background proxy must record a tunnel pid: {registry_proxy}"
    );
    assert!(
        proxy_worker_log_exists,
        "a live proxy worker must create worker.log"
    );
    assert!(
        !proxy_server_log_exists,
        "a live proxy worker must not create server.log"
    );
    assert!(
        ok_proxy_kill,
        "ft kill must clean up the proxy worker: {out_proxy_kill}"
    );
    assert!(
        !registry_after_proxy_kill.contains("proxy-e2e"),
        "ft kill must remove the proxy entry: {registry_after_proxy_kill}"
    );
    assert!(
        proxy_worker_dead,
        "the proxy worker pid {proxy_worker_pid} must be dead after kill"
    );
    assert!(
        upstream_accepts_after_kill,
        "the operator upstream listener must still accept after the proxy worker is killed"
    );
    assert!(
        ok_static_start,
        "the static control start must succeed: {out_static_start}"
    );
    assert!(
        out_static_start.contains("Started static-log-control"),
        "the static control must announce its start: {out_static_start}"
    );
    assert!(
        static_worker_live,
        "the static control worker pid {static_worker_pid} must be live at start"
    );
    assert!(
        static_server_log_exists,
        "a live static worker must create server.log as the positive control"
    );
    assert!(
        static_origin_accepts,
        "the static control origin must accept connections"
    );
    assert!(
        ok_static_kill,
        "ft kill must clean up the static control: {out_static_kill}"
    );
    assert!(
        !registry_after_static_kill.contains("static-log-control"),
        "ft kill must remove the static control entry: {registry_after_static_kill}"
    );
    assert!(
        static_worker_dead,
        "the static control worker pid {static_worker_pid} must be dead after kill"
    );
    assert!(
        static_port_refused,
        "the static control port must refuse after kill"
    );
}
#[test]
fn run_worker_death_after_reserve_fails_parent_and_tears_down_command() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, DELAYED_PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let args = vec![
        "run".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--name".to_string(),
        "run-death".to_string(),
        "--".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        "echo run-cmd-marker; exec sleep 30".to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let reserved = wait_for_recorded_worker_pid(dir.path(), "run-death");
    let origin_listener = if reserved {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()
    } else {
        None
    };
    let origin_bound = origin_listener.is_some();
    let worker_log_path = dir
        .path()
        .join("freeoxide/tunnel/services/run-death/worker.log");
    let marker_in_worker_log = wait_for_file_contains(&worker_log_path, "run-cmd-marker", 10);
    let registry_at_kill = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = service_pid_field(&registry_at_kill, "run-death", "worker_pid");
    let command_pid = service_pid_field(&registry_at_kill, "run-death", "command_pid");
    let tunnel_pid_registry = service_pid_field(&registry_at_kill, "run-death", "tunnel_pid");
    let tunnel_pid_ps = wait_for_tunnel_pid_for_port(port).unwrap_or(0);
    let tunnel_pid = if tunnel_pid_registry > 0 {
        tunnel_pid_registry
    } else {
        tunnel_pid_ps
    };
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    guarded.command_pid = (command_pid > 0).then_some(command_pid);
    let signaled = worker_pid > 0 && signal_single_pid(worker_pid, "TERM");
    let worker_dead = worker_pid > 0 && wait_for_process_death(worker_pid);
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let parent_output = seen.lock().unwrap().clone();
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let command_dead = command_pid > 0 && wait_for_process_death(command_pid);
    if tunnel_pid > 0 {
        let _ = signal_single_pid(tunnel_pid, "KILL");
    }
    drop(origin_listener);
    assert!(
        reserved,
        "the run must reserve its entry and record the worker pid"
    );
    assert!(
        origin_bound,
        "the test origin must bind after the reservation"
    );
    assert!(
        marker_in_worker_log,
        "worker.log must contain the run command marker before the worker is killed"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the recorded worker pid {worker_pid}"
    );
    assert!(
        worker_dead,
        "the recorded worker pid {worker_pid} must die after SIGTERM"
    );
    assert!(
        exit_status.is_some_and(|status| !status.success()),
        "the run parent must exit nonzero when its worker dies: {exit_status:?}"
    );
    assert!(
        parent_output.contains("worker for 'run-death' exited before the tunnel came up"),
        "the run parent must name the worker death: {parent_output}"
    );
    assert!(
        !registry_after.contains("run-death"),
        "the failed run must leave no entry behind: {registry_after}"
    );
    assert!(
        command_pid > 0,
        "the run must record a command pid before death: {registry_at_kill}"
    );
    assert!(
        command_dead,
        "the command pid {command_pid} must be dead after the worker death"
    );
}

#[test]
fn foreground_run_announces_tees_command_and_sigterm_kills_command() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let args = vec![
        "run".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--name".to_string(),
        "fg-run".to_string(),
        "--foreground".to_string(),
        "--".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        "echo fg-run-marker; exec sleep 30".to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let child_pid = guarded.pid();
    let announced = wait_for_captured_output(
        &seen,
        &[
            "fg-run-marker",
            "Started fg-run",
            "Public:  https://fake-e2e-words.trycloudflare.com",
        ],
    );
    let registry_at_announce = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let recorded_worker_pid = service_pid_field(&registry_at_announce, "fg-run", "worker_pid");
    let command_pid = service_pid_field(&registry_at_announce, "fg-run", "command_pid");
    let tunnel_pid = service_pid_field(&registry_at_announce, "fg-run", "tunnel_pid");
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    guarded.command_pid = (command_pid > 0).then_some(command_pid);
    let worker_log_path = dir
        .path()
        .join("freeoxide/tunnel/services/fg-run/worker.log");
    let marker_in_worker_log = wait_for_file_contains(&worker_log_path, "fg-run-marker", 5);
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let stdout_final = seen.lock().unwrap().clone();
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let command_dead = command_pid > 0 && wait_for_process_death(command_pid);
    let marker_in_worker_log_after = fs::read_to_string(&worker_log_path)
        .map(|body| body.contains("fg-run-marker"))
        .unwrap_or(false);
    assert!(
        announced,
        "foreground run must tee the marker and announce Started and Public: {stdout_final}"
    );
    assert!(
        stdout_final.contains("fg-run-marker"),
        "foreground run stdout must carry the command marker: {stdout_final}"
    );
    assert!(
        stdout_final.contains("Started fg-run")
            && stdout_final.contains("Public:  https://fake-e2e-words.trycloudflare.com"),
        "foreground run must announce Started and Public: {stdout_final}"
    );
    assert!(
        registry_at_announce.contains("\"kind\":\"run\"")
            && registry_at_announce.contains("\"foreground\":true"),
        "foreground run must register kind run foreground: {registry_at_announce}"
    );
    assert_eq!(recorded_worker_pid, child_pid);
    assert!(
        command_pid > 0,
        "foreground run must record the command pid: {registry_at_announce}"
    );
    assert!(
        marker_in_worker_log,
        "foreground run worker.log must contain the marker while live"
    );
    assert!(
        marker_in_worker_log_after,
        "foreground run worker.log must keep the marker after exit"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the foreground run child"
    );
    assert!(
        exit_status.is_some_and(|status| status.success()),
        "SIGTERM must take the foreground run down cleanly: {exit_status:?}"
    );
    assert!(
        command_dead,
        "the foreground run command pid {command_pid} must be dead after SIGTERM"
    );
    assert!(
        !registry_after.contains("fg-run"),
        "the foreground run entry must be removed on exit: {registry_after}"
    );
}

#[test]
fn foreground_hook_announces_records_and_sigterm_cleans_up() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let args = vec![
        "hook".to_string(),
        "--foreground".to_string(),
        "--name".to_string(),
        "fg-hook".to_string(),
        "--port".to_string(),
        port.to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let child_pid = guarded.pid();
    let announced = wait_for_captured_output(
        &seen,
        &[
            "Started fg-hook",
            "Public:  https://fake-e2e-words.trycloudflare.com",
        ],
    );
    let registry_at_announce = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let recorded_worker_pid = service_pid_field(&registry_at_announce, "fg-hook", "worker_pid");
    let tunnel_pid = service_pid_field(&registry_at_announce, "fg-hook", "tunnel_pid");
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    let body = "fg-hook-marker";
    let post_request = format!(
        "POST /marker HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let post_response = raw_http_exchange(port, &post_request);
    let requests_path = dir
        .path()
        .join("freeoxide/tunnel/services/fg-hook/requests.json");
    let requests_contains_marker = wait_for_file_contains(&requests_path, body, 5);
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let stdout_final = seen.lock().unwrap().clone();
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let port_refused_after = wait_for_port_refusal(port);
    assert!(
        announced,
        "foreground hook must announce Started and Public: {stdout_final}"
    );
    assert!(
        registry_at_announce.contains("\"kind\":\"hook\"")
            && registry_at_announce.contains("\"foreground\":true"),
        "foreground hook must register kind hook foreground: {registry_at_announce}"
    );
    assert_eq!(recorded_worker_pid, child_pid);
    assert!(
        tunnel_pid > 0,
        "foreground hook must record a tunnel pid: {registry_at_announce}"
    );
    assert!(
        post_response.contains("200") && post_response.contains("recorded"),
        "the foreground hook POST must answer 200 recorded: {post_response}"
    );
    assert!(
        requests_contains_marker,
        "foreground hook requests.json must contain the marker"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the foreground hook child"
    );
    assert!(
        exit_status.is_some_and(|status| status.success()),
        "SIGTERM must take the foreground hook down cleanly: {exit_status:?}"
    );
    assert!(
        !registry_after.contains("fg-hook"),
        "the foreground hook entry must be removed on exit: {registry_after}"
    );
    assert!(
        port_refused_after,
        "the foreground hook port must refuse after exit"
    );
}

#[test]
fn foreground_drop_announces_token_and_sigterm_cleans_up() {
    let dir = TempDir::new().unwrap();
    let bucket = dir.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let port = dead_loopback_port();
    let bucket_arg = bucket.to_string_lossy().into_owned();
    let args = vec![
        "drop".to_string(),
        bucket_arg,
        "--foreground".to_string(),
        "--name".to_string(),
        "fg-drop".to_string(),
        "--port".to_string(),
        port.to_string(),
        "--token".to_string(),
        "e2e-drop-token".to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let child_pid = guarded.pid();
    let announced = wait_for_captured_output(
        &seen,
        &[
            "Token:   e2e-drop-token",
            "Started fg-drop",
            "Public:  https://fake-e2e-words.trycloudflare.com",
        ],
    );
    let registry_at_announce = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let recorded_worker_pid = service_pid_field(&registry_at_announce, "fg-drop", "worker_pid");
    let tunnel_pid = service_pid_field(&registry_at_announce, "fg-drop", "tunnel_pid");
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    let token_path = dir
        .path()
        .join("freeoxide/tunnel/services/fg-drop/drop-token");
    let stored_token = fs::read_to_string(&token_path)
        .map(|body| body.trim().to_string())
        .unwrap_or_default();
    let origin_accepts = wait_for_port_accept(port);
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let stdout_final = seen.lock().unwrap().clone();
    let token_at = stdout_final.find("Token:");
    let started_at = stdout_final.find("Started fg-drop");
    let token_before_started = match (token_at, started_at) {
        (Some(token_pos), Some(started_pos)) => token_pos < started_pos,
        _ => false,
    };
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let port_refused_after = wait_for_port_refusal(port);
    assert!(
        announced,
        "foreground drop must print Token and announce Started and Public: {stdout_final}"
    );
    assert!(
        token_before_started,
        "foreground drop must print its token before Started: {stdout_final}"
    );
    assert!(
        registry_at_announce.contains("\"kind\":\"drop\"")
            && registry_at_announce.contains("\"foreground\":true"),
        "foreground drop must register kind drop foreground: {registry_at_announce}"
    );
    assert_eq!(recorded_worker_pid, child_pid);
    assert!(
        tunnel_pid > 0,
        "foreground drop must record a tunnel pid: {registry_at_announce}"
    );
    assert_eq!(stored_token, "e2e-drop-token");
    assert!(
        origin_accepts,
        "the foreground drop origin must accept connections"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the foreground drop child"
    );
    assert!(
        exit_status.is_some_and(|status| status.success()),
        "SIGTERM must take the foreground drop down cleanly: {exit_status:?}"
    );
    assert!(
        !registry_after.contains("fg-drop"),
        "the foreground drop entry must be removed on exit: {registry_after}"
    );
    assert!(
        port_refused_after,
        "the foreground drop port must refuse after exit"
    );
}

#[test]
fn foreground_proxy_announces_and_sigterm_leaves_upstream_accepting() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let upstream =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral upstream listener");
    let port = upstream.local_addr().expect("local addr").port();
    let args = vec![
        "proxy".to_string(),
        port.to_string(),
        "--foreground".to_string(),
        "--name".to_string(),
        "fg-proxy".to_string(),
    ];
    let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
    let child_pid = guarded.pid();
    let announced = wait_for_captured_output(
        &seen,
        &[
            "Started fg-proxy",
            "Public:  https://fake-e2e-words.trycloudflare.com",
        ],
    );
    let registry_at_announce = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let recorded_worker_pid = service_pid_field(&registry_at_announce, "fg-proxy", "worker_pid");
    let tunnel_pid = service_pid_field(&registry_at_announce, "fg-proxy", "tunnel_pid");
    guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_status = captured_child_exit(&mut guarded.child);
    for reader in readers {
        let _ = reader.join();
    }
    let stdout_final = seen.lock().unwrap().clone();
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let upstream_accepts_after = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok();
    assert!(
        announced,
        "foreground proxy must announce Started and Public: {stdout_final}"
    );
    assert!(
        registry_at_announce.contains("\"kind\":\"proxy\"")
            && registry_at_announce.contains("\"foreground\":true"),
        "foreground proxy must register kind proxy foreground: {registry_at_announce}"
    );
    assert_eq!(recorded_worker_pid, child_pid);
    assert!(
        tunnel_pid > 0,
        "foreground proxy must record a tunnel pid: {registry_at_announce}"
    );
    assert!(
        signaled,
        "SIGTERM must be delivered to the foreground proxy child"
    );
    assert!(
        exit_status.is_some_and(|status| status.success()),
        "SIGTERM must take the foreground proxy down cleanly: {exit_status:?}"
    );
    assert!(
        !registry_after.contains("fg-proxy"),
        "the foreground proxy entry must be removed on exit: {registry_after}"
    );
    assert!(
        upstream_accepts_after,
        "the operator upstream listener must still accept after foreground proxy exit"
    );
}

#[test]
fn vanished_registry_entry_fails_static_and_run_parents_before_tunnel_up() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, DELAYED_PUBLISHING_CLOUDFLARED);
    let path_env = path_env_prepending(&bin_dir);
    let phase_a = {
        let site = dir.path().join("site-a");
        fs::create_dir_all(&site).unwrap();
        let port = dead_loopback_port();
        let args = vec![
            site.to_string_lossy().into_owned(),
            "--name".to_string(),
            "vanish-static".to_string(),
            "--port".to_string(),
            port.to_string(),
        ];
        let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
        let reserved = wait_for_recorded_worker_pid(dir.path(), "vanish-static");
        let registry_at_vanish = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
        let worker_pid = service_pid_field(&registry_at_vanish, "vanish-static", "worker_pid");
        let tunnel_pid = wait_for_tunnel_pid_for_port(port).unwrap_or(0);
        guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
        if reserved {
            seed_registry(dir.path(), "{\"next_id\":2,\"services\":[]}");
        }
        let exit_status = captured_child_exit(&mut guarded.child);
        for reader in readers {
            let _ = reader.join();
        }
        let output = seen.lock().unwrap().clone();
        let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
        let worker_dead = worker_pid > 0 && wait_for_process_death(worker_pid);
        let tunnel_dead = tunnel_pid > 0 && wait_for_process_death(tunnel_pid);
        (
            reserved,
            worker_pid,
            tunnel_pid,
            exit_status,
            output,
            registry_after,
            worker_dead,
            tunnel_dead,
        )
    };
    let phase_b = {
        let port = dead_loopback_port();
        let args = vec![
            "run".to_string(),
            "--port".to_string(),
            port.to_string(),
            "--name".to_string(),
            "vanish-run".to_string(),
            "--".to_string(),
            "sleep".to_string(),
            "30".to_string(),
        ];
        let (mut guarded, seen, readers) = spawn_guarded_ft(&args, dir.path(), &path_env);
        let reserved = wait_for_recorded_worker_pid(dir.path(), "vanish-run");
        let origin_listener = if reserved {
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()
        } else {
            None
        };
        let origin_bound = origin_listener.is_some();
        let registry_at_vanish = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
        let worker_pid = service_pid_field(&registry_at_vanish, "vanish-run", "worker_pid");
        let command_pid = service_pid_field(&registry_at_vanish, "vanish-run", "command_pid");
        let tunnel_pid = wait_for_tunnel_pid_for_port(port).unwrap_or(0);
        guarded.tunnel_pid = (tunnel_pid > 0).then_some(tunnel_pid);
        guarded.command_pid = (command_pid > 0).then_some(command_pid);
        if reserved {
            seed_registry(dir.path(), "{\"next_id\":2,\"services\":[]}");
        }
        let exit_status = captured_child_exit(&mut guarded.child);
        for reader in readers {
            let _ = reader.join();
        }
        let output = seen.lock().unwrap().clone();
        let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
        let worker_dead = worker_pid > 0 && wait_for_process_death(worker_pid);
        let tunnel_dead = tunnel_pid > 0 && wait_for_process_death(tunnel_pid);
        drop(origin_listener);
        (
            reserved,
            origin_bound,
            worker_pid,
            tunnel_pid,
            exit_status,
            output,
            registry_after,
            worker_dead,
            tunnel_dead,
        )
    };
    let (
        a_reserved,
        a_worker_pid,
        a_tunnel_pid,
        a_exit_status,
        a_output,
        a_registry_after,
        a_worker_dead,
        a_tunnel_dead,
    ) = phase_a;
    let (
        b_reserved,
        b_origin_bound,
        b_worker_pid,
        b_tunnel_pid,
        b_exit_status,
        b_output,
        b_registry_after,
        b_worker_dead,
        b_tunnel_dead,
    ) = phase_b;
    assert!(
        a_reserved,
        "the static vanish phase must reserve and record its worker pid"
    );
    assert!(
        a_worker_pid > 0,
        "the static vanish phase must capture a worker pid"
    );
    assert!(
        a_exit_status.is_some_and(|status| !status.success()),
        "the static parent must exit nonzero when its entry vanishes: {a_exit_status:?}"
    );
    assert!(
        a_output.contains("worker for 'vanish-static' exited before the tunnel came up"),
        "the static parent must name the vanished entry failure: {a_output}"
    );
    assert!(
        a_worker_dead,
        "the static worker pid {a_worker_pid} must be dead"
    );
    assert!(
        a_tunnel_pid > 0,
        "the static vanish phase must capture a tunnel pid"
    );
    assert!(
        a_tunnel_dead,
        "the static tunnel pid {a_tunnel_pid} must be dead"
    );
    assert!(
        !a_registry_after.contains("vanish-static"),
        "the static registry must stay empty of the vanished name: {a_registry_after}"
    );
    assert!(
        b_reserved,
        "the run vanish phase must reserve and record its worker pid"
    );
    assert!(
        b_origin_bound,
        "the run vanish phase origin must bind after reserve"
    );
    assert!(
        b_worker_pid > 0,
        "the run vanish phase must capture a worker pid"
    );
    assert!(
        b_exit_status.is_some_and(|status| !status.success()),
        "the run parent must exit nonzero when its entry vanishes: {b_exit_status:?}"
    );
    assert!(
        b_output.contains("worker for 'vanish-run' exited before the tunnel came up"),
        "the run parent must name the vanished entry failure: {b_output}"
    );
    assert!(
        b_worker_dead,
        "the run worker pid {b_worker_pid} must be dead"
    );
    assert!(
        b_tunnel_pid > 0,
        "the run vanish phase must capture a tunnel pid"
    );
    assert!(
        b_tunnel_dead,
        "the run tunnel pid {b_tunnel_pid} must be dead"
    );
    assert!(
        !b_registry_after.contains("vanish-run"),
        "the run registry must stay empty of the vanished name: {b_registry_after}"
    );
}

struct RecordedCfRequest {
    method: String,
    path: String,
    authorization: String,
    body: String,
}

struct MockCloudflare {
    port: u16,
    requests: Arc<Mutex<Vec<RecordedCfRequest>>>,
    fail_tunnel_delete: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockCloudflare {
    fn requests(&self) -> Vec<RecordedCfRequest> {
        let locked = self.requests.lock().unwrap();
        locked
            .iter()
            .map(|request| RecordedCfRequest {
                method: request.method.clone(),
                path: request.path.clone(),
                authorization: request.authorization.clone(),
                body: request.body.clone(),
            })
            .collect()
    }

    fn set_fail_tunnel_delete(&self, value: bool) {
        self.fail_tunnel_delete.store(value, Ordering::SeqCst);
    }
}

impl Drop for MockCloudflare {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn cf_ok_body(result: &str) -> String {
    format!("{{\"success\":true,\"errors\":[],\"result\":{result}}}")
}

fn cf_err_body(message: &str) -> String {
    format!(
        "{{\"success\":false,\"errors\":[{{\"code\":1000,\"message\":\"{message}\"}}],\"result\":null}}"
    )
}

fn cfboot_tunnel_suffix(path: &str, tail: &str) -> Option<u32> {
    let rest = path.strip_prefix("/client/v4/accounts/acc1/cfd_tunnel/")?;
    let id = rest.strip_suffix(tail)?;
    id.strip_prefix("tid-")?.parse().ok()
}

fn cfboot_dns_suffix(path: &str) -> Option<u32> {
    path.strip_prefix("/client/v4/zones/zone1/dns_records/dns-")?
        .parse()
        .ok()
}

fn cf_mock_response(
    method: &str,
    path: &str,
    fail_tunnel_delete: bool,
    cfboot_create_count: &std::sync::atomic::AtomicU32,
    cfboot_last_suffix: &std::sync::atomic::AtomicU32,
) -> (u16, &'static str, String) {
    if method == "POST" && path == "/client/v4/accounts/acc1/cfd_tunnel" {
        let suffix = 123 + cfboot_create_count.fetch_add(1, Ordering::SeqCst);
        cfboot_last_suffix.store(suffix, Ordering::SeqCst);
        (
            200,
            "OK",
            cf_ok_body(&format!(
                "{{\"id\":\"tid-{suffix}\",\"token\":\"tunnel-token-xyz\"}}"
            )),
        )
    } else if method == "PUT" && cfboot_tunnel_suffix(path, "/configurations").is_some() {
        (200, "OK", cf_ok_body("{}"))
    } else if method == "POST" && path == "/client/v4/zones/zone1/dns_records" {
        let suffix = cfboot_last_suffix.load(Ordering::SeqCst);
        (
            200,
            "OK",
            cf_ok_body(&format!("{{\"id\":\"dns-{suffix}\"}}")),
        )
    } else if method == "DELETE" && cfboot_dns_suffix(path).is_some() {
        (200, "OK", cf_ok_body("{}"))
    } else if method == "DELETE" && cfboot_tunnel_suffix(path, "").is_some() {
        if fail_tunnel_delete {
            (
                500,
                "Internal Server Error",
                cf_err_body("tunnel delete failed"),
            )
        } else {
            (200, "OK", cf_ok_body("{}"))
        }
    } else {
        (404, "Not Found", cf_err_body("not found"))
    }
}

fn handle_cf_connection(
    stream: TcpStream,
    requests: Arc<Mutex<Vec<RecordedCfRequest>>>,
    fail_tunnel_delete: Arc<AtomicBool>,
    cfboot_create_count: Arc<std::sync::atomic::AtomicU32>,
    cfboot_last_suffix: Arc<std::sync::atomic::AtomicU32>,
) {
    // BSD accept(2) inherits the listener's O_NONBLOCK (Linux does not), so a macOS
    // WouldBlock here would drop the request before its bytes arrive.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    let mut content_length = 0usize;
    let mut authorization = String::new();
    loop {
        let mut line = String::new();
        let count = reader.read_line(&mut line).unwrap_or(0);
        if count == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("authorization:") {
            authorization = line
                .split_once(':')
                .map(|x| x.1)
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body_bytes);
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    requests.lock().unwrap().push(RecordedCfRequest {
        method: method.clone(),
        path: path.clone(),
        authorization,
        body,
    });
    let (status, reason, response_body) = cf_mock_response(
        &method,
        &path,
        fail_tunnel_delete.load(Ordering::SeqCst),
        &cfboot_create_count,
        &cfboot_last_suffix,
    );
    let _ = write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    let _ = writer.flush();
}

fn start_mock_cloudflare() -> MockCloudflare {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock cloudflare");
    listener
        .set_nonblocking(true)
        .expect("mock listener nonblocking");
    let port = listener.local_addr().expect("mock local addr").port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let fail_tunnel_delete = Arc::new(AtomicBool::new(false));
    let cfboot_create_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let cfboot_last_suffix = Arc::new(std::sync::atomic::AtomicU32::new(123));
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_requests = requests.clone();
    let thread_fail = fail_tunnel_delete.clone();
    let thread_cfboot_create_count = cfboot_create_count.clone();
    let thread_cfboot_last_suffix = cfboot_last_suffix.clone();
    let thread_shutdown = shutdown.clone();
    let handle = std::thread::spawn(move || {
        loop {
            if thread_shutdown.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => handle_cf_connection(
                    stream,
                    thread_requests.clone(),
                    thread_fail.clone(),
                    thread_cfboot_create_count.clone(),
                    thread_cfboot_last_suffix.clone(),
                ),
                Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
    });
    MockCloudflare {
        port,
        requests,
        fail_tunnel_delete,
        shutdown,
        handle: Some(handle),
    }
}

const NAMED_PUBLISHING_CLOUDFLARED: &str = r#"#!/bin/sh
seen_run=0
pidfile=""
tokenfile=""
prev=""
for a in "$@"; do
  if [ "$a" = "run" ]; then seen_run=1; fi
  case "$prev" in
  --token-file)
    tokenfile="$a"
    if [ "$seen_run" != "1" ]; then echo "token-file before run" >&2; exit 1; fi
    ;;
  --pidfile)
    pidfile="$a"
    if [ "$seen_run" = "1" ]; then echo "Incorrect Usage: flag provided but not defined: -pidfile" >&2; exit 1; fi
    ;;
  esac
  prev="$a"
done
if [ -z "$tokenfile" ] || [ ! -f "$tokenfile" ]; then echo "missing token file" >&2; exit 1; fi
if [ -z "$pidfile" ]; then echo "missing pidfile" >&2; exit 1; fi
printf "%s\n" "$@" > "$(dirname "$tokenfile")/cloudflared-argv.txt"
printf "%s\n" "$$" > "$pidfile"
echo "INF Registered tunnel connection connIndex=0"
exec sleep 300
"#;

struct NamedTestEnv {
    dir: TempDir,
    mock: MockCloudflare,
    site_dir: PathBuf,
    path_env: String,
    config_arg: String,
}

impl NamedTestEnv {
    fn service_dir(&self, name: &str) -> PathBuf {
        self.dir
            .path()
            .join("freeoxide")
            .join("tunnel")
            .join("services")
            .join(name)
    }
}

fn named_test_env() -> NamedTestEnv {
    let dir = TempDir::new().unwrap();
    let mock = start_mock_cloudflare();
    let site_dir = dir.path().join("site");
    fs::create_dir_all(&site_dir).unwrap();
    fs::write(site_dir.join("index.html"), "<h1>hi</h1>").unwrap();
    let bin_dir = dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, NAMED_PUBLISHING_CLOUDFLARED);
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            "[profiles.work]\nkind = \"cloudflare-named\"\naccount_id = \"acc1\"\nzone_id = \"zone1\"\nhostname = \"app.example.com\"\napi_token_env = \"FT_CLOUDFLARE_TOKEN\"\napi_base_url = \"http://127.0.0.1:{}/client/v4\"\n",
            mock.port
        ),
    )
    .unwrap();
    NamedTestEnv {
        path_env: path_env_prepending(&bin_dir),
        config_arg: config_path.to_string_lossy().into_owned(),
        site_dir,
        mock,
        dir,
    }
}

fn start_named_test_service(env: &NamedTestEnv, name: &str) -> (bool, String) {
    let site_arg = env.site_dir.to_string_lossy().into_owned();
    run_ft_with_env(
        env.dir.path(),
        &[
            &site_arg,
            "--name",
            name,
            "--backend",
            "cloudflare-named",
            "--profile",
            "work",
        ],
        &[
            ("PATH", &env.path_env),
            ("FT_CONFIG", &env.config_arg),
            ("FT_CLOUDFLARE_TOKEN", "test-api-token-123"),
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost"),
        ],
    )
}

#[test]
fn named_background_start_bootstraps_and_kill_keeps_the_remote_tunnel() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "named-svc");
    assert!(
        ok_start,
        "named background start must succeed, got: {out_start}"
    );
    assert!(
        out_start.contains("Public:  https://app.example.com"),
        "expected the named public URL, got: {out_start}"
    );
    assert!(
        !out_start.contains("test-api-token-123"),
        "start output must not leak the api token: {out_start}"
    );
    let recorded = env.mock.requests();
    assert!(
        recorded.iter().any(|request| request.method == "POST"
            && request.path == "/client/v4/accounts/acc1/cfd_tunnel"),
        "expected tunnel creation, got: {:?}",
        recorded
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
    assert!(
        recorded.iter().any(|request| request.method == "PUT"
            && request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-123/configurations"),
        "expected tunnel configuration, got: {:?}",
        recorded
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
    assert!(
        recorded.iter().any(|request| request.method == "POST"
            && request.path == "/client/v4/zones/zone1/dns_records"),
        "expected dns creation, got: {:?}",
        recorded
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
    assert!(
        recorded
            .iter()
            .all(|request| request.authorization == "Bearer test-api-token-123"),
        "every api call must carry the bearer token"
    );
    let token_path = env.service_dir("named-svc").join("cloudflare-token");
    let token_mode = fs::metadata(&token_path)
        .expect("cloudflare token file must exist")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(token_mode, 0o600, "cloudflare token file must be 0600");
    assert_eq!(
        fs::read_to_string(&token_path)
            .expect("read cloudflare token")
            .trim(),
        "tunnel-token-xyz"
    );
    let argv_text = fs::read_to_string(env.service_dir("named-svc").join("cloudflared-argv.txt"))
        .expect("fake cloudflared must capture its argv");
    let argv_lines: Vec<&str> = argv_text.lines().collect();
    let pidfile_pos = argv_lines
        .iter()
        .position(|a| *a == "--pidfile")
        .expect("argv must carry --pidfile");
    let run_pos = argv_lines
        .iter()
        .position(|a| *a == "run")
        .expect("argv must carry run");
    let token_file_pos = argv_lines
        .iter()
        .position(|a| *a == "--token-file")
        .expect("argv must carry --token-file");
    assert!(
        pidfile_pos < run_pos && token_file_pos > run_pos,
        "--pidfile must precede run and --token-file must follow it: {argv_lines:?}"
    );
    let registry_at_start = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_at_start.contains("\"backend\":\"cloudflare-named\"")
            && registry_at_start.contains("\"profile\":\"work\"")
            && registry_at_start.contains("\"hostname\":\"app.example.com\"")
            && registry_at_start.contains("\"cf_tunnel_id\":\"tid-123\"")
            && registry_at_start.contains("\"cf_dns_record_id\":\"dns-123\"")
            && registry_at_start.contains("\"public_url\":\"https://app.example.com\""),
        "expected the named registry fields, got: {registry_at_start}"
    );
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let (ok_detail, out_detail) = run_ft_with_env(
        env.dir.path(),
        &["detail", "named-svc"],
        &[("FT_CONFIG", &env.config_arg)],
    );
    assert!(ok_detail, "`ft detail` failed: {out_detail}");
    assert!(
        out_detail.contains("Backend:")
            && out_detail.contains("cloudflare-named")
            && out_detail.contains("Profile:")
            && out_detail.contains("work")
            && out_detail.contains("Tunnel ID:")
            && out_detail.contains("tid-123"),
        "detail must show backend, profile and tunnel id: {out_detail}"
    );
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "named-svc"]);
    assert!(ok_kill, "`ft kill` failed: {out_kill}");
    assert!(
        out_kill.contains(
            "Note: remote Cloudflare tunnel tid-123 kept; run 'ft tunnel delete tid-123' to remove it."
        ),
        "kill must print the remote-kept note: {out_kill}"
    );
    let recorded_after_kill = env.mock.requests();
    assert!(
        recorded_after_kill
            .iter()
            .all(|request| request.method != "DELETE"),
        "kill must not call remote deletes: {:?}",
        recorded_after_kill
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
    let registry_after_kill = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_after_kill.contains("\"services\":[]"),
        "kill must remove the registry entry: {registry_after_kill}"
    );
    assert!(
        wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX)),
        "worker pid {worker_pid} must be dead after kill"
    );
    assert!(
        token_path.exists(),
        "kill must keep the cloudflare token file for a later tunnel delete"
    );
}

#[test]
fn named_worker_death_failed_rollback_keeps_ledger_then_delete_by_id_removes_it() {
    let env = named_test_env();
    let bin_dir = env.dir.path().join("bin");
    install_fake_cloudflared(
        &bin_dir,
        "#!/bin/sh\necho fake named cloudflared failed\nexit 1\n",
    );
    env.mock.set_fail_tunnel_delete(true);
    let (ok_start, out_start) = start_named_test_service(&env, "rollback-keep-svc");
    assert!(
        !ok_start,
        "a dying named tunnel must fail the start: {out_start}"
    );
    assert!(
        out_start.contains("tid-123") && out_start.contains("ft tunnel delete tid-123"),
        "a failed rollback must print the delete-by-id note: {out_start}"
    );
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();
    assert!(
        registry_after.contains("\"tunnels\"")
            && registry_after.contains("\"cf_tunnel_id\":\"tid-123\""),
        "a failed rollback must keep the ledger row: {registry_after}"
    );
    assert!(
        !env.service_dir("rollback-keep-svc")
            .join("cloudflare-token")
            .exists(),
        "failed-rollback cleanup must remove the token file"
    );
    env.mock.set_fail_tunnel_delete(false);
    let (ok_delete, out_delete) = run_tunnel_delete(&env, "tid-123");
    assert!(
        ok_delete,
        "delete by tunnel id after a failed rollback must succeed: {out_delete}"
    );
    let recorded = env.mock.requests();
    let dns_pos = recorded.iter().rposition(|request| {
        request.method == "DELETE" && request.path == "/client/v4/zones/zone1/dns_records/dns-123"
    });
    let tunnel_pos = recorded.iter().rposition(|request| {
        request.method == "DELETE" && request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-123"
    });
    assert!(
        dns_pos.is_some_and(|dns| tunnel_pos.is_some_and(|tunnel| dns < tunnel)),
        "delete by id must remove DNS before the tunnel: {:?}",
        recorded
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect::<Vec<_>>()
    );
    let registry_after_delete =
        fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();
    assert!(
        !registry_after_delete.contains("tid-123"),
        "delete by id must drop the ledger row: {registry_after_delete}"
    );
}

#[test]
fn named_same_name_second_tunnel_keeps_both_rows_and_name_delete_refuses() {
    let env = named_test_env();
    fs::write(
        PathBuf::from(&env.config_arg),
        format!(
            "[profiles.work]\nkind = \"cloudflare-named\"\naccount_id = \"acc1\"\nzone_id = \"zone1\"\nhostname = \"a.example.com\"\napi_token_env = \"FT_CLOUDFLARE_TOKEN\"\napi_base_url = \"http://127.0.0.1:{}/client/v4\"\n",
            env.mock.port
        ),
    )
    .unwrap();
    let (ok_first, out_first) = start_named_test_service(&env, "app");
    assert!(ok_first, "first app start must succeed: {out_first}");
    assert!(
        out_first.contains("Public:  https://a.example.com"),
        "first start must announce a.example.com: {out_first}"
    );
    let token_path = env.service_dir("app").join("cloudflare-token");
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "app"]);
    assert!(ok_kill, "kill app must succeed: {out_kill}");
    assert!(
        out_kill.contains("ft tunnel delete tid-123"),
        "kill must print the delete command by tunnel id: {out_kill}"
    );
    assert!(token_path.exists(), "kill must keep the token file");
    fs::write(
        PathBuf::from(&env.config_arg),
        format!(
            "[profiles.work]\nkind = \"cloudflare-named\"\naccount_id = \"acc1\"\nzone_id = \"zone1\"\nhostname = \"b.example.com\"\napi_token_env = \"FT_CLOUDFLARE_TOKEN\"\napi_base_url = \"http://127.0.0.1:{}/client/v4\"\n",
            env.mock.port
        ),
    )
    .unwrap();
    let (ok_second, out_second) = start_named_test_service(&env, "app");
    assert!(
        ok_second,
        "second app start on b.example.com must succeed: {out_second}"
    );
    assert!(
        out_second.contains("Public:  https://b.example.com"),
        "second start must announce b.example.com: {out_second}"
    );
    let registry_at_second = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_at_second.contains("\"cf_tunnel_id\":\"tid-123\"")
            && registry_at_second.contains("\"cf_tunnel_id\":\"tid-124\"")
            && registry_at_second.contains("\"hostname\":\"a.example.com\"")
            && registry_at_second.contains("\"hostname\":\"b.example.com\""),
        "both same-name ledger rows must survive the second start: {registry_at_second}"
    );
    assert!(token_path.exists(), "second app must own the token file");
    let requests_before = env.mock.requests().len();
    let (ok_refuse, out_refuse) = run_tunnel_delete(&env, "app");
    assert!(
        !ok_refuse,
        "delete by an ambiguous name must be refused: {out_refuse}"
    );
    assert!(
        out_refuse.contains("tid-123  a.example.com")
            && out_refuse.contains("tid-124  b.example.com")
            && out_refuse.contains("by tunnel id"),
        "refusal must list both candidates by tunnel id: {out_refuse}"
    );
    assert_eq!(
        env.mock.requests().len(),
        requests_before,
        "a refused name delete must not call the remote API"
    );
    let registry_after_refusal = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_after_refusal.contains("\"cf_tunnel_id\":\"tid-123\"")
            && registry_after_refusal.contains("\"cf_tunnel_id\":\"tid-124\""),
        "refusal must keep both rows: {registry_after_refusal}"
    );
    let (ok_delete_first, out_delete_first) = run_tunnel_delete(&env, "tid-123");
    assert!(
        ok_delete_first,
        "delete of tid-123 by id must succeed: {out_delete_first}"
    );
    let recorded = env.mock.requests();
    let dns_pos = recorded.iter().rposition(|request| {
        request.method == "DELETE" && request.path == "/client/v4/zones/zone1/dns_records/dns-123"
    });
    let tunnel_pos = recorded.iter().rposition(|request| {
        request.method == "DELETE" && request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-123"
    });
    assert!(
        dns_pos.is_some_and(|dns| tunnel_pos.is_some_and(|tunnel| dns < tunnel)),
        "tid-123 delete must remove DNS before the tunnel: {:?}",
        recorded
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect::<Vec<_>>()
    );
    assert!(
        recorded.iter().all(|request| {
            !(request.method == "DELETE"
                && (request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-124"
                    || request.path == "/client/v4/zones/zone1/dns_records/dns-124"))
        }),
        "deleting tid-123 must not touch tid-124 remotely: {:?}",
        recorded
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect::<Vec<_>>()
    );
    let registry_after_delete = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        !registry_after_delete.contains("tid-123")
            && registry_after_delete.contains("\"cf_tunnel_id\":\"tid-124\"")
            && registry_after_delete.contains("\"name\":\"app\""),
        "tid-124 row and live app service must remain: {registry_after_delete}"
    );
    assert!(
        token_path.exists(),
        "deleting tid-123 must leave the live app token file intact"
    );
    let (ok_detail, out_detail) = run_ft_with_env(
        env.dir.path(),
        &["detail", "app"],
        &[("FT_CONFIG", &env.config_arg)],
    );
    assert!(ok_detail, "detail app must succeed: {out_detail}");
    assert!(
        out_detail.contains("tid-124"),
        "live app must still be bound to tid-124: {out_detail}"
    );
    let (ok_kill_second, out_kill_second) = run_ft(env.dir.path(), &["kill", "app"]);
    assert!(
        ok_kill_second,
        "cleanup kill app must succeed: {out_kill_second}"
    );
    let (ok_delete_second, out_delete_second) = run_tunnel_delete(&env, "tid-124");
    assert!(
        ok_delete_second,
        "cleanup delete of tid-124 must succeed: {out_delete_second}"
    );
}

#[test]
fn open_rejects_a_tampered_named_public_url_without_a_browser() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        "[profiles.work]\nkind = \"cloudflare-named\"\naccount_id = \"acc1\"\nzone_id = \"zone1\"\nhostname = \"app.example.com\"\napi_token_env = \"FT_CLOUDFLARE_TOKEN\"\n",
    )
    .unwrap();
    let config_arg = config_path.to_string_lossy().into_owned();
    seed_registry(
        dir.path(),
        r#"{
  "next_id": 2,
  "services": [
    {
      "id": 1,
      "name": "seed-named",
      "kind": "static",
      "dir": "/tmp/seed-dir",
      "port": 8080,
      "local_url": "http://127.0.0.1:8080",
      "public_url": "https://evil.example.com",
      "worker_pid": 4000000,
      "tunnel_pid": null,
      "created_at": "2026-07-21T00:00:00Z",
      "state_dir": "/tmp/seed-state",
      "foreground": false,
      "backend": "cloudflare-named",
      "profile": "work",
      "hostname": "app.example.com",
      "cf_tunnel_id": "tid-123",
      "cf_zone_id": "zone1",
      "cf_dns_record_id": "dns-123"
    }
  ]
}"#,
    );
    let (ok, out) = run_ft_with_env(
        dir.path(),
        &["open", "seed-named"],
        &[("FT_CONFIG", &config_arg)],
    );
    assert!(!ok, "tampered named url must be rejected: {out}");
    assert!(
        out.contains("expected https://app.example.com"),
        "expected the anchored url in the refusal: {out}"
    );
    assert!(
        !out.contains("(opened in your default browser)"),
        "a refused url must never reach the browser: {out}"
    );
}

#[test]
fn tunnel_delete_stops_locally_then_removes_the_remote_tunnel() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "del-svc");
    assert!(ok_start, "named start must succeed: {out_start}");
    let registry_at_start = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let token_path = env.service_dir("del-svc").join("cloudflare-token");
    let pidfile_path = env.service_dir("del-svc").join("cloudflared.pid");
    assert!(token_path.exists(), "token file must exist before delete");
    assert!(pidfile_path.exists(), "pidfile must exist before delete");
    let (ok_delete, out_delete) = run_ft_with_env(
        env.dir.path(),
        &["tunnel", "delete", "del-svc"],
        &[
            ("PATH", &env.path_env),
            ("FT_CONFIG", &env.config_arg),
            ("FT_CLOUDFLARE_TOKEN", "test-api-token-123"),
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost"),
        ],
    );
    assert!(ok_delete, "`ft tunnel delete` failed: {out_delete}");
    assert!(
        out_delete.contains("Deleted tunnel for del-svc"),
        "expected the confirmation: {out_delete}"
    );
    let recorded = env.mock.requests();
    let dns_delete_pos = recorded.iter().position(|request| {
        request.method == "DELETE" && request.path == "/client/v4/zones/zone1/dns_records/dns-123"
    });
    let tunnel_delete_pos = recorded.iter().position(|request| {
        request.method == "DELETE" && request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-123"
    });
    assert!(
        dns_delete_pos.is_some()
            && tunnel_delete_pos.is_some_and(|tunnel_pos| {
                dns_delete_pos.is_some_and(|dns_pos| dns_pos < tunnel_pos)
            }),
        "expected dns delete before tunnel delete: {:?}",
        recorded
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_after.contains("\"services\":[]"),
        "tunnel delete must remove the registry entry: {registry_after}"
    );
    assert!(
        !token_path.exists(),
        "tunnel delete must remove the token file"
    );
    assert!(
        !pidfile_path.exists(),
        "tunnel delete must remove the pidfile"
    );
    assert!(
        wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX)),
        "worker pid {worker_pid} must be dead after tunnel delete"
    );
}

#[test]
fn tunnel_delete_failure_preserves_the_registry_entry() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "keep-svc");
    assert!(ok_start, "named start must succeed: {out_start}");
    env.mock.set_fail_tunnel_delete(true);
    let (ok_delete, out_delete) = run_ft_with_env(
        env.dir.path(),
        &["tunnel", "delete", "keep-svc"],
        &[
            ("PATH", &env.path_env),
            ("FT_CONFIG", &env.config_arg),
            ("FT_CLOUDFLARE_TOKEN", "test-api-token-123"),
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost"),
        ],
    );
    assert!(
        !ok_delete,
        "a failing remote delete must fail the command: {out_delete}"
    );
    assert!(
        out_delete.contains("registry entry was kept")
            && out_delete.contains("retry")
            && out_delete.contains("ft tunnel delete keep-svc"),
        "expected a retry hint keeping the entry: {out_delete}"
    );
    assert!(
        !out_delete.contains("test-api-token-123"),
        "the failure must not leak the api token: {out_delete}"
    );
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_after.contains("\"name\":\"keep-svc\"")
            && registry_after.contains("\"cf_tunnel_id\":\"tid-123\""),
        "a failed remote delete must preserve the entry: {registry_after}"
    );
    let token_path = env.service_dir("keep-svc").join("cloudflare-token");
    assert!(
        token_path.exists(),
        "a failed delete must keep the token file"
    );
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "keep-svc"]);
    assert!(ok_kill, "cleanup kill failed: {out_kill}");
}

#[test]
fn sish_background_publishes_the_constructed_url_and_kill_cleans_up() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "sish e2e marker\n").unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        "[profiles.sish-test]\nkind = \"sish\"\nhost = \"sish.example.com\"\ndomain = \"tunnels.example.com\"\n",
    )
    .unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let args_capture = dir.path().join("ssh-args.txt");
    let script = r#"#!/bin/sh
printf '%s\n' "$@" > __ARGS__
spec=""
for a in "$@"; do
  case "$a" in
    -R*) spec=${a#-R} ;;
  esac
done
case "$spec" in
  *:80:127.0.0.1:*) ;;
  *) echo "bad -R spec: $spec" >&2; exit 9 ;;
esac
sub=${spec%%:*}
echo "https://$sub.tunnels.example.com"
exec sleep 300
"#
    .replace("__ARGS__", &args_capture.to_string_lossy());
    let fake_ssh = bin_dir.join("ssh");
    fs::write(&fake_ssh, script).unwrap();
    fs::set_permissions(&fake_ssh, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path_env = path_env_prepending(&bin_dir);
    let config_arg = config_path.to_string_lossy().into_owned();
    let site_arg = site.to_string_lossy().into_owned();
    let port = dead_loopback_port();
    let port_arg = port.to_string();
    let argv: Vec<&str> = vec![
        "--backend",
        "sish",
        "--profile",
        "sish-test",
        "--name",
        "sish-site",
        "--port",
        &port_arg,
        &site_arg,
    ];
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &argv,
        &[("PATH", &path_env), ("FT_CONFIG", &config_arg)],
    );
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = service_pid_field(&registry_at_start, "sish-site", "worker_pid");
    let tunnel_pid = service_pid_field(&registry_at_start, "sish-site", "tunnel_pid");
    let worker_live_at_start = worker_pid > 1 && process_alive_zombie_aware(worker_pid);
    let ssh_args = fs::read_to_string(&args_capture).unwrap_or_default();
    let origin_accepts = wait_for_port_accept(port);
    let tamper = registry_at_start.replacen(
        "https://sish-site-1.tunnels.example.com",
        "https://evil.example.com",
        1,
    );
    let tampered_written = tamper != registry_at_start;
    if tampered_written {
        let _ = fs::write(registry_path(dir.path()), &tamper);
    }
    let (ok_open, out_open) = run_ft_with_env(
        dir.path(),
        &["open", "sish-site"],
        &[("FT_CONFIG", &config_arg)],
    );
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "sish-site"]);
    let registry_after_kill = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_dead_after_kill = worker_pid > 0 && wait_for_process_death(worker_pid);
    let tunnel_dead_after_kill = tunnel_pid > 0 && wait_for_process_death(tunnel_pid);
    let port_refused_after_kill = wait_for_port_refusal(port);
    assert!(ok_start, "sish background start must succeed: {out_start}");
    assert!(
        out_start.contains("Started sish-site")
            && out_start.contains("Public:  https://sish-site-1.tunnels.example.com"),
        "sish start must announce the constructed URL: {out_start}"
    );
    assert_eq!(
        service_str_field(&registry_at_start, "sish-site", "backend").as_deref(),
        Some("sish")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "sish-site", "profile").as_deref(),
        Some("sish-test")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "sish-site", "subdomain").as_deref(),
        Some("sish-site-1")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "sish-site", "hostname").as_deref(),
        Some("sish-site-1.tunnels.example.com")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "sish-site", "public_url").as_deref(),
        Some("https://sish-site-1.tunnels.example.com")
    );
    assert!(
        ssh_args.contains(&format!("-Rsish-site-1:80:127.0.0.1:{port}")),
        "the fake ssh must receive the -R forward spec: {ssh_args}"
    );
    assert!(
        ssh_args.contains("BatchMode=yes")
            && ssh_args.contains("ExitOnForwardFailure=yes")
            && ssh_args.contains("sish.example.com"),
        "the fake ssh argv must carry the ssh options and target: {ssh_args}"
    );
    assert!(
        worker_pid > 1 && tunnel_pid > 0,
        "pids must be recorded: {registry_at_start}"
    );
    assert!(
        worker_live_at_start,
        "the sish worker must be live at start"
    );
    assert!(origin_accepts, "the sish origin must accept connections");
    assert!(
        tampered_written,
        "the registry tamper must land: {registry_at_start}"
    );
    assert!(
        !ok_open,
        "`ft open` must refuse a tampered registry URL: {out_open}"
    );
    assert!(
        out_open.contains("malformed public URL"),
        "the tamper refusal must name the malformed URL: {out_open}"
    );
    assert!(
        ok_kill,
        "`ft kill` must clean up the sish service: {out_kill}"
    );
    assert!(
        !registry_after_kill.contains("sish-site"),
        "kill must remove the sish entry: {registry_after_kill}"
    );
    assert!(
        worker_dead_after_kill,
        "the sish worker must be dead after kill"
    );
    assert!(
        tunnel_dead_after_kill,
        "the sish tunnel must be dead after kill"
    );
    assert!(
        port_refused_after_kill,
        "the sish origin must refuse after kill"
    );
}

#[test]
fn frp_subdomain_mismatched_hostname_fails_before_registry_write() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "frp subdomain mismatch marker\n").unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        "[profiles.frd]\nkind = \"frp\"\nserver_addr = \"frp.example.com\"\nserver_port = 7000\nmode = \"subdomain\"\nsubdomain_host = \"apps.example.com\"\n",
    )
    .unwrap();
    let config_arg = config_path.to_string_lossy().into_owned();
    let site_arg = site.to_string_lossy().into_owned();
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &[
            &site_arg,
            "--name",
            "bad-sub",
            "--backend",
            "frp",
            "--profile",
            "frd",
            "--hostname",
            "other.example.com",
        ],
        &[("FT_CONFIG", &config_arg)],
    );
    assert!(
        !ok_start,
        "a mismatched subdomain hostname must fail: {out_start}"
    );
    assert!(
        out_start.contains("--subdomain"),
        "failure must name --subdomain: {out_start}"
    );
    assert!(
        out_start.contains("other.example.com"),
        "failure must name the requested hostname: {out_start}"
    );
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    assert!(
        !registry_after.contains("bad-sub"),
        "no registry entry may be written: {registry_after}"
    );
    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` must stay usable: {out_ls}");
    assert!(
        out_ls.contains("(no services)"),
        "empty registry must list cleanly: {out_ls}"
    );
}

#[test]
fn frp_background_publishes_on_proxy_start_and_kill_removes_the_config() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "frp e2e marker\n").unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        "[profiles.frp-test]\nkind = \"frp\"\nserver_addr = \"frp.example.com\"\nserver_port = 7000\nmode = \"custom-domains\"\nhostname = \"app.example.com\"\ntoken_env = \"FT_FRP_TOKEN\"\ntls_enable = true\n",
    )
    .unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let captured_config = dir.path().join("frpc-captured.toml");
    let captured_mode = dir.path().join("frpc-mode.txt");
    let script = r#"#!/bin/sh
if [ "$1" != "-c" ] || [ ! -f "$2" ]; then
  echo "bad frpc argv: $@" >&2
  exit 9
fi
perm=$(stat -c '%a' "$2" 2>/dev/null || stat -f '%Lp' "$2")
printf '%s' "$perm" > __MODE__
cp "$2" __CAPTURE__
grep -q 'customDomains' "$2" || { echo "customDomains missing" >&2; exit 9; }
grep -q 'token = "frp-e2e-secret"' "$2" || { echo "auth token missing" >&2; exit 9; }
echo "[ft-1-frp-site] start proxy success"
exec sleep 300
"#
    .replace("__MODE__", &captured_mode.to_string_lossy())
    .replace("__CAPTURE__", &captured_config.to_string_lossy());
    let fake_frpc = bin_dir.join("frpc");
    fs::write(&fake_frpc, script).unwrap();
    fs::set_permissions(&fake_frpc, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path_env = path_env_prepending(&bin_dir);
    let config_arg = config_path.to_string_lossy().into_owned();
    let site_arg = site.to_string_lossy().into_owned();
    let port = dead_loopback_port();
    let port_arg = port.to_string();
    let argv: Vec<&str> = vec![
        "--backend",
        "frp",
        "--profile",
        "frp-test",
        "--name",
        "frp-site",
        "--port",
        &port_arg,
        &site_arg,
    ];
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &argv,
        &[
            ("PATH", &path_env),
            ("FT_CONFIG", &config_arg),
            ("FT_FRP_TOKEN", "frp-e2e-secret"),
        ],
    );
    let registry_at_start = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_pid = service_pid_field(&registry_at_start, "frp-site", "worker_pid");
    let tunnel_pid = service_pid_field(&registry_at_start, "frp-site", "tunnel_pid");
    let worker_live_at_start = worker_pid > 1 && process_alive_zombie_aware(worker_pid);
    let origin_accepts = wait_for_port_accept(port);
    let frpc_config_path = dir
        .path()
        .join("freeoxide/tunnel/services/frp-site/frpc.toml");
    let frpc_config_at_start = fs::read_to_string(&frpc_config_path).unwrap_or_default();
    let frpc_config_mode = fs::read_to_string(&captured_mode).unwrap_or_default();
    let captured_at_start = fs::read_to_string(&captured_config).unwrap_or_default();
    let (ok_kill, out_kill) = run_ft(dir.path(), &["kill", "frp-site"]);
    let registry_after_kill = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    let worker_dead_after_kill = worker_pid > 0 && wait_for_process_death(worker_pid);
    let tunnel_dead_after_kill = tunnel_pid > 0 && wait_for_process_death(tunnel_pid);
    let port_refused_after_kill = wait_for_port_refusal(port);
    let config_removed_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while frpc_config_path.exists() && std::time::Instant::now() < config_removed_deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let frpc_config_removed = !frpc_config_path.exists();
    assert!(ok_start, "frp background start must succeed: {out_start}");
    assert!(
        out_start.contains("Started frp-site")
            && out_start.contains("Public:  https://app.example.com"),
        "frp start must announce the custom-domain URL: {out_start}"
    );
    assert_eq!(
        service_str_field(&registry_at_start, "frp-site", "backend").as_deref(),
        Some("frp")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "frp-site", "profile").as_deref(),
        Some("frp-test")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "frp-site", "hostname").as_deref(),
        Some("app.example.com")
    );
    assert_eq!(
        service_str_field(&registry_at_start, "frp-site", "public_url").as_deref(),
        Some("https://app.example.com")
    );
    assert!(
        !registry_at_start.contains("frp-e2e-secret"),
        "the frp token must never reach the registry: {registry_at_start}"
    );
    assert!(
        frpc_config_at_start.contains("customDomains")
            && frpc_config_at_start.contains("token = \"frp-e2e-secret\""),
        "the generated frpc.toml must carry the domain and token: {frpc_config_at_start}"
    );
    assert!(
        captured_at_start.contains("customDomains"),
        "the fake frpc must have read the generated config: {captured_at_start}"
    );
    assert_eq!(
        frpc_config_mode.trim(),
        "600",
        "the generated frpc.toml must be owner-only"
    );
    assert!(
        worker_pid > 1 && tunnel_pid > 0,
        "pids must be recorded: {registry_at_start}"
    );
    assert!(worker_live_at_start, "the frp worker must be live at start");
    assert!(origin_accepts, "the frp origin must accept connections");
    assert!(
        ok_kill,
        "`ft kill` must clean up the frp service: {out_kill}"
    );
    assert!(
        !registry_after_kill.contains("frp-site"),
        "kill must remove the frp entry: {registry_after_kill}"
    );
    assert!(
        worker_dead_after_kill,
        "the frp worker must be dead after kill"
    );
    assert!(
        tunnel_dead_after_kill,
        "the frp tunnel must be dead after kill"
    );
    assert!(
        port_refused_after_kill,
        "the frp origin must refuse after kill"
    );
    assert!(
        frpc_config_removed,
        "session shutdown must remove the generated frpc.toml"
    );
}

fn run_tunnel_delete(env: &NamedTestEnv, target: &str) -> (bool, String) {
    run_ft_with_env(
        env.dir.path(),
        &["tunnel", "delete", target],
        &[
            ("PATH", &env.path_env),
            ("FT_CONFIG", &env.config_arg),
            ("FT_CLOUDFLARE_TOKEN", "test-api-token-123"),
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost"),
        ],
    )
}

fn assert_dns_then_tunnel_deleted(env: &NamedTestEnv) {
    let recorded = env.mock.requests();
    let dns_pos = recorded.iter().position(|request| {
        request.method == "DELETE" && request.path == "/client/v4/zones/zone1/dns_records/dns-123"
    });
    let tunnel_pos = recorded.iter().position(|request| {
        request.method == "DELETE" && request.path == "/client/v4/accounts/acc1/cfd_tunnel/tid-123"
    });
    assert!(
        dns_pos.is_some()
            && tunnel_pos.is_some_and(|tunnel| dns_pos.is_some_and(|dns| dns < tunnel)),
        "expected DNS delete before tunnel delete: {:?}",
        recorded
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect::<Vec<_>>()
    );
}

#[test]
fn named_start_kill_then_tunnel_delete_removes_the_remote_tunnel() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "kill-del-svc");
    assert!(ok_start, "named start must succeed: {out_start}");
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "kill-del-svc"]);
    assert!(ok_kill, "`ft kill` failed: {out_kill}");
    assert!(
        out_kill.contains(
            "Note: remote Cloudflare tunnel tid-123 kept; run 'ft tunnel delete tid-123' to remove it."
        ),
        "kill note must name the tunnel id: {out_kill}"
    );
    let token_path = env.service_dir("kill-del-svc").join("cloudflare-token");
    let registry_after_kill = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        registry_after_kill.contains("\"services\":[]")
            && registry_after_kill.contains("\"cf_tunnel_id\":\"tid-123\""),
        "kill must keep the remote-tunnel ledger: {registry_after_kill}"
    );
    assert!(
        token_path.exists(),
        "kill must keep the token for tunnel delete"
    );
    assert!(
        env.mock
            .requests()
            .iter()
            .all(|request| request.method != "DELETE"),
        "kill must not delete remotely"
    );

    let (ok_delete, out_delete) = run_tunnel_delete(&env, "kill-del-svc");
    assert!(
        ok_delete,
        "`ft tunnel delete` after kill failed: {out_delete}"
    );
    assert!(
        out_delete.contains("Deleted tunnel for kill-del-svc"),
        "{out_delete}"
    );
    assert_dns_then_tunnel_deleted(&env);
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    assert!(
        !registry_after.contains("tid-123") && !registry_after.contains("\"tunnels\""),
        "tunnel delete must drop the ledger entry: {registry_after}"
    );
    assert!(
        !token_path.exists(),
        "tunnel delete must remove the token file"
    );
    assert!(
        !env.service_dir("kill-del-svc")
            .join("cloudflared.pid")
            .exists(),
        "tunnel delete must remove the pidfile"
    );
}

#[test]
fn named_start_prune_then_tunnel_delete_removes_the_remote_tunnel() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "prune-svc");
    assert!(ok_start, "named start must succeed: {out_start}");
    let registry_at_start = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    assert!(
        worker_pid > 1,
        "worker pid must be recorded: {registry_at_start}"
    );
    let _ = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "kill -9 -{worker_pid} 2>/dev/null; kill -9 {worker_pid} 2>/dev/null"
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let worker_dead = wait_for_process_death(u32::try_from(worker_pid).unwrap_or(u32::MAX));
    let (ok_prune, out_prune) = run_ft(env.dir.path(), &["prune"]);
    let registry_after_prune = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    let token_path = env.service_dir("prune-svc").join("cloudflare-token");
    let token_after_prune = token_path.exists();
    let delete_before = env
        .mock
        .requests()
        .iter()
        .any(|request| request.method == "DELETE");
    let (ok_delete, out_delete) = run_tunnel_delete(&env, "prune-svc");
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap();

    assert!(worker_dead, "worker {worker_pid} must die before prune");
    assert!(ok_prune, "`ft prune` failed: {out_prune}");
    assert!(
        out_prune.contains("prune-svc"),
        "prune must report the stale service: {out_prune}"
    );
    assert!(
        registry_after_prune.contains("\"services\":[]")
            && registry_after_prune.contains("\"cf_tunnel_id\":\"tid-123\""),
        "prune must keep the remote-tunnel ledger: {registry_after_prune}"
    );
    assert!(token_after_prune, "prune must keep the token file");
    assert!(!delete_before, "prune must not delete remotely");
    assert!(
        ok_delete,
        "`ft tunnel delete` after prune failed: {out_delete}"
    );
    assert_dns_then_tunnel_deleted(&env);
    assert!(
        !registry_after.contains("tid-123") && !registry_after.contains("\"tunnels\""),
        "tunnel delete must drop the ledger entry: {registry_after}"
    );
    assert!(
        !token_path.exists(),
        "tunnel delete must remove the token file"
    );
}

#[test]
fn named_foreground_sigterm_then_tunnel_delete_removes_the_remote_tunnel() {
    let env = named_test_env();
    let site_arg = env.site_dir.to_string_lossy().into_owned();
    let mut child = Command::new(ft_bin())
        .args([
            site_arg.as_str(),
            "--foreground",
            "--name",
            "fg-named",
            "--backend",
            "cloudflare-named",
            "--profile",
            "work",
        ])
        .env("XDG_STATE_HOME", env.dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &env.path_env)
        .env("FT_CONFIG", &env.config_arg)
        .env("FT_CLOUDFLARE_TOKEN", "test-api-token-123")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn foreground named ft");
    let announced = wait_for_file_contains(
        &registry_path(env.dir.path()),
        "\"public_url\":\"https://app.example.com\"",
        10,
    );
    let child_pid = child.id();
    let signaled = signal_single_pid(child_pid, "TERM");
    let exit_ok = child.wait().is_ok_and(|status| status.success());
    let registry_after_exit = fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();
    let token_path = env.service_dir("fg-named").join("cloudflare-token");
    let token_after_exit = token_path.exists();
    let (ok_delete, out_delete) = run_tunnel_delete(&env, "fg-named");
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();

    assert!(announced, "foreground must publish the named URL");
    assert!(signaled, "SIGTERM must reach the foreground ft");
    assert!(exit_ok, "foreground SIGTERM exit must succeed");
    assert!(
        registry_after_exit.contains("\"services\":[]")
            && registry_after_exit.contains("\"cf_tunnel_id\":\"tid-123\""),
        "foreground exit must keep the remote-tunnel ledger: {registry_after_exit}"
    );
    assert!(token_after_exit, "foreground exit must keep the token file");
    assert!(
        ok_delete,
        "`ft tunnel delete` after SIGTERM failed: {out_delete}"
    );
    assert_dns_then_tunnel_deleted(&env);
    assert!(
        !registry_after.contains("tid-123") && !registry_after.contains("\"tunnels\""),
        "tunnel delete must drop the ledger entry: {registry_after}"
    );
    assert!(
        !token_path.exists(),
        "tunnel delete must remove the token file"
    );
}

const READY_PIDFILE_THEN_DIE_CLOUDFLARED: &str = r#"#!/bin/sh
pidfile=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--pidfile" ]; then pidfile="$a"; fi
  prev="$a"
done
printf "%s\n" "$$" > "$pidfile"
sleep 1
exit 1
"#;

const READY_DELAYED_REGISTERING_CLOUDFLARED: &str = r#"#!/bin/sh
pidfile=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--pidfile" ]; then pidfile="$a"; fi
  prev="$a"
done
printf "%s\n" "$$" > "$pidfile"
sleep 2
echo "INF Registered tunnel connection connIndex=0"
exec sleep 300
"#;

#[test]
fn named_pidfile_without_registration_fails_start_and_rolls_back_remote_tunnel() {
    let env = named_test_env();
    let bin_dir = env.dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, READY_PIDFILE_THEN_DIE_CLOUDFLARED);
    let (ok_start, out_start) = start_named_test_service(&env, "ready-pidfile-die");
    assert!(
        !ok_start,
        "a named tunnel that never registers must fail the start: {out_start}"
    );
    assert!(
        !out_start.contains("Started"),
        "a pidfile alone must not announce a started service: {out_start}"
    );
    assert!(
        env.mock
            .requests()
            .iter()
            .any(|request| request.method == "POST"
                && request.path == "/client/v4/accounts/acc1/cfd_tunnel"),
        "expected tunnel creation before rollback, start output: {out_start}"
    );
    assert_dns_then_tunnel_deleted(&env);
    match fs::read_to_string(registry_path(env.dir.path())) {
        Ok(body) => {
            assert!(
                !body.contains("ready-pidfile-die"),
                "no service entry may be left behind: {body}"
            );
            assert!(
                !body.contains("tid-123") && !body.contains("\"tunnels\""),
                "rollback must leave no ledger entry: {body}"
            );
        }
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::NotFound,
            "the registry must be absent or readable, not corrupt: {e}"
        ),
    }
    assert!(
        !env.service_dir("ready-pidfile-die")
            .join("cloudflare-token")
            .exists(),
        "rollback must remove the token file"
    );
}

#[test]
fn named_registry_records_tunnel_pid_before_public_url_and_kill_reaps_it() {
    let env = named_test_env();
    let bin_dir = env.dir.path().join("bin");
    install_fake_cloudflared(&bin_dir, READY_DELAYED_REGISTERING_CLOUDFLARED);
    let site_arg = env.site_dir.to_string_lossy().into_owned();
    let child = Command::new(ft_bin())
        .args([
            site_arg.as_str(),
            "--name",
            "ready-pid-svc",
            "--backend",
            "cloudflare-named",
            "--profile",
            "work",
        ])
        .env("XDG_STATE_HOME", env.dir.path())
        .env("RUST_LOG", "")
        .env("PATH", &env.path_env)
        .env("FT_CONFIG", &env.config_arg)
        .env("FT_CLOUDFLARE_TOKEN", "test-api-token-123")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn named ft start");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut early_tunnel_pid = 0u32;
    let mut early_body = String::new();
    while std::time::Instant::now() < deadline {
        if let Ok(body) = fs::read_to_string(registry_path(env.dir.path())) {
            let pid = service_pid_field(&body, "ready-pid-svc", "tunnel_pid");
            if pid > 0 && !body.contains("\"public_url\":\"https://app.example.com\"") {
                early_tunnel_pid = pid;
                early_body = body;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let early_alive = early_tunnel_pid > 0 && process_alive_zombie_aware(early_tunnel_pid);
    let output = child.wait_with_output().expect("wait for named start");
    let ok_start = output.status.success();
    let mut out_start = String::from_utf8_lossy(&output.stdout).into_owned();
    out_start.push_str(&String::from_utf8_lossy(&output.stderr));
    let pidfile_pid = fs::read_to_string(env.service_dir("ready-pid-svc").join("cloudflared.pid"))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "ready-pid-svc"]);
    let tunnel_dead_after_kill = early_tunnel_pid > 0 && wait_for_process_death(early_tunnel_pid);

    assert!(
        early_tunnel_pid > 0,
        "registry must carry tunnel_pid before public_url appears, last body: {early_body}"
    );
    assert_eq!(
        early_tunnel_pid, pidfile_pid,
        "recorded tunnel_pid must be the live fake cloudflared pid from its pidfile"
    );
    assert!(
        early_alive,
        "the recorded tunnel pid {early_tunnel_pid} must be live before the URL lands"
    );
    assert!(ok_start, "delayed named start must succeed: {out_start}");
    assert!(
        out_start.contains("Public:  https://app.example.com"),
        "expected the named public URL once registration lands: {out_start}"
    );
    assert!(ok_kill, "`ft kill` failed: {out_kill}");
    assert!(
        tunnel_dead_after_kill,
        "ft kill must leave no tunnel process {early_tunnel_pid}"
    );
}

#[test]
fn named_worker_death_rolls_back_dns_and_tunnel_and_leaves_no_ledger_or_token() {
    let env = named_test_env();
    let bin_dir = env.dir.path().join("bin");
    install_fake_cloudflared(
        &bin_dir,
        "#!/bin/sh\necho fake named cloudflared failed\nexit 1\n",
    );
    let (ok_start, out_start) = start_named_test_service(&env, "rollback-svc");
    assert!(
        !ok_start,
        "a dying named tunnel must fail the start: {out_start}"
    );
    assert_dns_then_tunnel_deleted(&env);
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();
    assert!(
        !registry_after.contains("tid-123") && !registry_after.contains("\"tunnels\""),
        "rollback must leave no ledger entry: {registry_after}"
    );
    assert!(
        !env.service_dir("rollback-svc")
            .join("cloudflare-token")
            .exists(),
        "rollback must remove the token file"
    );
}

#[test]
fn named_token_write_failure_rolls_back_dns_and_tunnel_and_leaves_no_ledger() {
    let env = named_test_env();
    let service_dir = env.service_dir("token-fail-svc");
    fs::create_dir_all(service_dir.join("cloudflare-token"))
        .expect("seed token path as a directory");
    let (ok_start, out_start) = start_named_test_service(&env, "token-fail-svc");
    assert!(
        !ok_start,
        "a token-write failure must fail the start: {out_start}"
    );
    assert_dns_then_tunnel_deleted(&env);
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap_or_default();
    assert!(
        !registry_after.contains("tid-123") && !registry_after.contains("\"tunnels\""),
        "rollback must leave no ledger entry: {registry_after}"
    );
    assert!(
        !service_dir.join("cloudflare-token").is_file(),
        "rollback must leave no token file"
    );
}

#[test]
fn frp_profile_without_hostname_fails_before_registry_write_and_ls_still_works() {
    let dir = TempDir::new().unwrap();
    let site = dir.path().join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("index.html"), "bad frp marker\n").unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        "[profiles.bad]\nkind = \"frp\"\nserver_addr = \"frp.example.com\"\nmode = \"custom-domains\"\n",
    )
    .unwrap();
    let config_arg = config_path.to_string_lossy().into_owned();
    let site_arg = site.to_string_lossy().into_owned();
    let (ok_start, out_start) = run_ft_with_env(
        dir.path(),
        &[
            &site_arg,
            "--name",
            "bad-frp",
            "--backend",
            "frp",
            "--profile",
            "bad",
        ],
        &[("FT_CONFIG", &config_arg)],
    );
    assert!(!ok_start, "frp without a hostname must fail: {out_start}");
    assert!(
        out_start.contains("cannot derive a public hostname"),
        "failure must name the missing hostname: {out_start}"
    );
    let registry_after = fs::read_to_string(registry_path(dir.path())).unwrap_or_default();
    assert!(
        !registry_after.contains("bad-frp"),
        "no registry entry may be written: {registry_after}"
    );
    let (ok_ls, out_ls) = run_ft(dir.path(), &["ls"]);
    assert!(ok_ls, "`ft ls` must stay usable: {out_ls}");
    assert!(
        out_ls.contains("(no services)"),
        "empty registry must list cleanly: {out_ls}"
    );
}

#[test]
fn tunnel_delete_refuses_a_fresh_start_reservation() {
    let env = named_test_env();
    let (ok_start, out_start) = start_named_test_service(&env, "guard-svc");
    assert!(ok_start, "named start must succeed: {out_start}");
    let registry_at_start = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    let worker_pid = json_u64_field(&registry_at_start, "worker_pid").unwrap_or(0);
    let rewritten = registry_at_start.replacen(
        &format!("\"worker_pid\":{worker_pid}"),
        "\"worker_pid\":0",
        1,
    );
    assert_ne!(
        rewritten, registry_at_start,
        "reservation rewrite must land"
    );
    fs::write(registry_path(env.dir.path()), &rewritten).unwrap();
    let requests_before = env.mock.requests().len();

    let (ok_delete, out_delete) = run_tunnel_delete(&env, "guard-svc");
    let registry_after = fs::read_to_string(registry_path(env.dir.path())).unwrap();
    let token_path = env.service_dir("guard-svc").join("cloudflare-token");
    let token_kept = token_path.exists();

    assert!(
        !ok_delete,
        "tunnel delete must refuse a fresh reservation: {out_delete}"
    );
    assert!(
        out_delete.contains("still starting"),
        "refusal must name the start guard: {out_delete}"
    );
    assert_eq!(
        env.mock.requests().len(),
        requests_before,
        "a refused delete must not call the remote API"
    );
    assert!(
        registry_after.contains("guard-svc"),
        "a refused delete must keep the entry: {registry_after}"
    );
    assert!(token_kept, "a refused delete must keep the token file");

    fs::write(registry_path(env.dir.path()), &registry_at_start).unwrap();
    let (ok_kill, out_kill) = run_ft(env.dir.path(), &["kill", "guard-svc"]);
    assert!(ok_kill, "cleanup kill failed: {out_kill}");
}

#[test]
fn misplaced_argv_token_before_a_subcommand_is_rejected_by_the_binary() {
    let dir = TempDir::new().unwrap();
    let (ok_bad, out_bad) = run_ft_with_env(
        dir.path(),
        &["--token", "sekrit", "proxy", "3000"],
        &[("FT_TOKEN", "")],
    );
    assert!(
        !ok_bad,
        "`ft --token sekrit proxy 3000` must be rejected: {out_bad}"
    );
    assert!(
        out_bad.contains("--token") && out_bad.contains("misplaced"),
        "refusal must name --token: {out_bad}"
    );
    let (ok_ls, out_ls) = run_ft_with_env(dir.path(), &["ls"], &[("FT_TOKEN", "sekrit")]);
    assert!(ok_ls, "`FT_TOKEN=sekrit ft ls` must pass: {out_ls}");
}
