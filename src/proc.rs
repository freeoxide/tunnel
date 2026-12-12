#[cfg(unix)]
use nix::sys::signal::{Signal, kill};
#[cfg(unix)]
use nix::unistd::Pid;
use tokio::process::{Child, Command};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessIdentity {
    Image(&'static str),
    /// On Windows, `windows_image: Some` is image-only; `None` fails closed.
    CmdlineContains {
        unix_needle: String,
        windows_image: Option<&'static str>,
    },
}

#[cfg(any(windows, test))]
fn image_name_matches(image_path: &str, want: &str) -> bool {
    if want.is_empty() {
        return false;
    }
    let start = image_path.rfind(['\\', '/']).map(|i| i + 1).unwrap_or(0);
    let file_name = &image_path[start..];
    !file_name.is_empty() && file_name.eq_ignore_ascii_case(want)
}

/// Spawn the command child with `PORT=port`; on Unix it leads its own group
/// ([`own_process_group`]) so [`shutdown_child_command`] takes the subtree down.
/// Linux PDEATHSIG kills only this child on hard kill; grandchildren survive.
pub(crate) fn spawn_command_child(
    command: &[std::ffi::OsString],
    port: u16,
) -> crate::error::Result<Child> {
    use anyhow::Context;

    let Some((bin, args)) = command.split_first() else {
        anyhow::bail!("cannot spawn an empty command");
    };
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("PORT", port.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    #[cfg(unix)]
    unsafe {
        // SAFETY: own_process_group only calls setpgid, allocates no heap, and
        // returns Err on failure so exec is refused rather than spawned without it.
        cmd.pre_exec(own_process_group);
    }

    #[cfg(target_os = "linux")]
    unsafe {
        // SAFETY: parent_death_signal only issues prctl/getppid syscalls, allocates
        // no heap, and returns Err on failure so exec is refused rather than spawned without it.
        cmd.pre_exec(parent_death_signal);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn command {bin:?}"))?;
    Ok(child)
}

#[cfg(unix)]
fn own_process_group() -> Result<(), std::io::Error> {
    nix::unistd::setpgid(nix::unistd::Pid::from_raw(0), nix::unistd::Pid::from_raw(0))
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

/// Request SIGKILL on parent death; refuse to exec if the parent is already
/// gone (getppid()==1). `pub(crate)`: both pre-exec sites share this handler.
#[cfg(target_os = "linux")]
pub(crate) fn parent_death_signal() -> Result<(), std::io::Error> {
    // SAFETY: prctl/getppid are async-signal-safe syscalls with no heap
    // allocation; a failed prctl is surfaced so exec is refused instead.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::getppid() == 1 {
            return Err(std::io::Error::from_raw_os_error(libc::EPIPE));
        }
    }
    Ok(())
}

/// Await (reap) the child in a background task: the `select!` needs an exit
/// arm while teardown signals by pid — a `wait()` would borrow the `Child`.
pub(crate) fn spawn_wait_monitor(mut child: Child) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _ = child.wait().await;
    })
}

#[cfg(unix)]
const CHILD_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Never-completing monitor stand-in for flows that spawn no command child;
/// the pid-less [`shutdown_child_command`] treats it as a bounded no-op.
pub(crate) fn command_monitor_placeholder() -> tokio::task::JoinHandle<()> {
    tokio::spawn(std::future::pending())
}

/// Tear down the spawned command child (counterpart of [`spawn_wait_monitor`]).
/// `pid == None`: bounded no-op. A finished monitor means the child was already
/// reaped. Unix: SIGTERM→grace→SIGKILL the whole group; Windows: TerminateProcess.
pub(crate) async fn shutdown_child_command(
    pid: Option<u32>,
    monitor: &mut tokio::task::JoinHandle<()>,
) {
    let Some(pid) = pid else {
        monitor.abort();
        let _ = monitor.await;
        return;
    };
    if monitor.is_finished() {
        // Finished monitor: no SIGKILL escalation follows, so a grandchild
        // that ignores SIGTERM and outlives a self-exited leader can survive.
        return;
    }
    #[cfg(unix)]
    {
        let group = Pid::from_raw(-(pid as i32));
        // Accepted TOCTOU: the monitor may finish before this kill, freeing
        // pid; reuse needs pid wrap plus a new leader with that pgid in-window.
        let _ = kill(group, Signal::SIGTERM);
        if tokio::time::timeout(CHILD_SHUTDOWN_GRACE, &mut *monitor)
            .await
            .is_err()
        {
            // SIGKILL is un-ignoreable; the timeout's elapse guarantees the
            // monitor is still pending, so this await is bounded.
            let _ = kill(group, Signal::SIGKILL);
            let _ = (&mut *monitor).await;
        }
    }
    #[cfg(windows)]
    {
        windows_proc::terminate_child(pid);
        monitor.abort();
        let _ = monitor.await;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        monitor.abort();
        let _ = monitor.await;
    }
}

/// Pid exists AND its cmdline contains `needle` — defeats PID reuse. Per-OS
/// readers below (Linux /proc, macOS sysctl, Windows image name); other Unix:
/// liveness only.
#[cfg(unix)]
pub fn pid_matches(pid: u32, needle: &str) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        cmdline_contains(pid, needle)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = needle;
        kill(Pid::from_raw(pid as i32), None).is_ok()
    }
}

#[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
fn cmdline_identity_matches(pid: u32, needle: &str) -> bool {
    !needle.is_empty()
        && cmdline_argv(pid)
            .iter()
            .any(|arg| arg.as_slice() == needle.as_bytes())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn cmdline_identity_matches(_pid: u32, _needle: &str) -> bool {
    false
}

#[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
fn argv0_image_matches(pid: u32, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let argv = cmdline_argv(pid);
    let Some(first) = argv.first() else {
        return false;
    };
    let start = first
        .iter()
        .rposition(|b| *b == b'/')
        .map(|i| i + 1)
        .unwrap_or(0);
    let file_name = &first[start..];
    !file_name.is_empty() && file_name == name.as_bytes()
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn argv0_image_matches(_pid: u32, _name: &str) -> bool {
    false
}

#[cfg(unix)]
pub fn pid_matches_identity(pid: u32, identity: &ProcessIdentity) -> bool {
    match identity {
        ProcessIdentity::Image(name) => argv0_image_matches(pid, name),
        ProcessIdentity::CmdlineContains { unix_needle, .. } => {
            cmdline_identity_matches(pid, unix_needle)
        }
    }
}

#[cfg(windows)]
pub fn pid_matches_identity(pid: u32, identity: &ProcessIdentity) -> bool {
    windows_proc::pid_matches_identity(pid, identity)
}

#[cfg(not(any(unix, windows)))]
pub fn pid_matches_identity(_pid: u32, _identity: &ProcessIdentity) -> bool {
    false
}

/// True if one of *our* workers is alive at `pid` (cmdline/image contains
/// `run-worker` / `ft.exe`).
#[cfg(unix)]
pub fn pid_alive(pid: u32) -> bool {
    pid_matches(pid, "run-worker")
}

/// Plain liveness (no identity) — for foreground services, whose `ft` cmdline
/// lacks the `run-worker` token; callers gate identity themselves.
#[cfg(unix)]
pub fn process_exists(pid: u32) -> bool {
    kill(Pid::from_raw(pid as i32), None).is_ok()
}

#[cfg(windows)]
#[allow(clippy::question_mark)]
mod windows_proc {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    const ACCESS: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;

    fn open(pid: u32) -> Option<HANDLE> {
        // SAFETY: `OpenProcess` only queries kernel state. Every call site
        // closes the returned handle before returning.
        unsafe {
            let h = OpenProcess(ACCESS, 0, pid);
            if (h as usize) == 0 { None } else { Some(h) }
        }
    }

    pub fn process_exists(pid: u32) -> bool {
        unsafe {
            let Some(h) = open(pid) else {
                return false;
            };
            // Liveness is WaitForSingleObject only, never the exit code: a
            // real exit with 259 (STILL_ACTIVE) would read alive forever.
            let r = WaitForSingleObject(h, 0);
            let _ = CloseHandle(h);
            r == WAIT_TIMEOUT
        }
    }

    fn image_path(pid: u32) -> Option<String> {
        unsafe {
            let Some(h) = open(pid) else {
                return None;
            };
            if WaitForSingleObject(h, 0) != WAIT_TIMEOUT {
                let _ = CloseHandle(h);
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            let _ = CloseHandle(h);
            if ok == 0 {
                return None;
            }
            String::from_utf16(&buf[..len as usize]).ok()
        }
    }

    pub fn pid_matches(pid: u32, needle: &str) -> bool {
        let want = match needle {
            "run-worker" | "--foreground" => "ft.exe",
            "cloudflared" => "cloudflared.exe",
            _ => return false,
        };
        image_path(pid)
            .map(|p| super::image_name_matches(&p, want))
            .unwrap_or(false)
    }

    pub fn pid_alive(pid: u32) -> bool {
        pid_matches(pid, "run-worker")
    }

    pub fn pid_matches_identity(pid: u32, identity: &super::ProcessIdentity) -> bool {
        use super::ProcessIdentity;
        match identity {
            ProcessIdentity::Image(name) => {
                if name.is_empty() {
                    return false;
                }
                let want = if name.to_ascii_lowercase().ends_with(".exe") {
                    (*name).to_string()
                } else {
                    format!("{name}.exe")
                };
                image_path(pid)
                    .map(|p| super::image_name_matches(&p, &want))
                    .unwrap_or(false)
            }
            ProcessIdentity::CmdlineContains {
                unix_needle,
                windows_image: Some(img),
            } => {
                !unix_needle.is_empty()
                    && !img.is_empty()
                    && image_path(pid)
                        .map(|p| super::image_name_matches(&p, img))
                        .unwrap_or(false)
            }
            ProcessIdentity::CmdlineContains {
                windows_image: None,
                ..
            } => false,
        }
    }

    pub fn terminate_orphan_with(pid: u32, identity: &super::ProcessIdentity) {
        if pid_matches_identity(pid, identity) {
            let _ = terminate(pid);
        }
    }

    fn terminate(pid: u32) -> bool {
        unsafe {
            let Some(h) = open(pid) else {
                return false;
            };
            let ok = TerminateProcess(h, 1);
            let _ = CloseHandle(h);
            ok != 0
        }
    }

    /// Stop a detached worker: terminate the worker pid; its Job Object kills
    /// the whole tree. `pgid == 0` means "no worker recorded" — a no-op.
    pub async fn shutdown_process_group(pgid: u32) {
        if pgid == 0 {
            return;
        }
        if pid_matches(pgid, "run-worker") {
            let _ = terminate(pgid);
        }
    }

    /// Terminate an orphaned cloudflared by pid (gated on identity).
    #[allow(dead_code)]
    pub fn terminate_orphan(pid: u32) {
        terminate_orphan_with(pid, &super::ProcessIdentity::Image("cloudflared"));
    }

    /// Terminate a spawned command child by pid, no identity needle: sound
    /// only while the monitor's open `Child` handle pins the pid against reuse.
    pub fn terminate_child(pid: u32) {
        let _ = terminate(pid);
    }

    /// Terminate a foreground `ft` pid (identity-gated; never the group —
    /// it shares the operator's shell's).
    pub fn terminate_foreground(pid: u32) {
        if pid_matches(pid, "--foreground") {
            let _ = terminate(pid);
        }
    }

    /// Owned Job Object handle. Dropping closes the handle, which (for a job
    /// created with KILL_ON_JOB_CLOSE) kills every process still in the job.
    pub struct JobGuard(HANDLE);
    impl Drop for JobGuard {
        fn drop(&mut self) {
            // SAFETY: we own this handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Create a KILL_ON_JOB_CLOSE job, assign this process, and return a guard
    /// whose drop kills the whole tree (the Windows `PR_SET_PDEATHSIG`). `None`
    /// (after logging) if setup fails — a hard-killed worker then won't auto-reap.
    pub fn create_kill_on_close_job() -> Option<JobGuard> {
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: kernel object creation/queries. On failure the handle is
        // closed here; on success ownership moves into the returned guard.
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if (h as usize) == 0 {
                tracing::warn!("CreateJobObjectW failed; worker will not auto-reap on hard kill");
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                tracing::warn!(
                    "SetInformationJobObject failed; worker will not auto-reap on hard kill"
                );
                let _ = CloseHandle(h);
                return None;
            }
            if AssignProcessToJobObject(h, GetCurrentProcess()) == 0 {
                tracing::warn!(
                    "AssignProcessToJobObject failed; worker will not auto-reap on hard kill"
                );
                let _ = CloseHandle(h);
                return None;
            }
            Some(JobGuard(h))
        }
    }
}

// `terminate_child` stays private: its only caller is in this module, and an
// unreferenced `pub use` warns on Windows (invisible to Linux gates).
#[cfg(windows)]
#[allow(unused_imports)]
pub use windows_proc::{
    create_kill_on_close_job, pid_alive, pid_matches, process_exists, shutdown_process_group,
    terminate_foreground, terminate_orphan,
};

/// `SIGTERM`, poll the grace, `SIGKILL` — whole group (negative pid),
/// best-effort; the grace waits in `tokio::time::sleep`, never blocking.
#[cfg(unix)]
pub async fn shutdown_process_group(pgid: u32) {
    // pgid == 0 means "no group recorded": kill(-0) is kill(0), which
    // signals the CALLER's own group (self-kill). No-op instead.
    if pgid == 0 {
        return;
    }
    if !pid_matches(pgid, "run-worker") {
        tracing::debug!(
            "shutdown_process_group: pgid {} no longer matches run-worker; refusing to signal (recycled-pid guard)",
            pgid
        );
        return;
    }
    let raw = -(pgid as i32);
    let _ = kill(Pid::from_raw(raw), Signal::SIGTERM);
    // signal-0 kill returns ESRCH once the group is empty.
    let deadline = std::time::Duration::from_millis(1500);
    let step = std::time::Duration::from_millis(50);
    let mut waited = std::time::Duration::ZERO;
    while waited < deadline {
        if kill(Pid::from_raw(raw), None).is_err() {
            return;
        }
        tokio::time::sleep(step).await;
        waited += step;
    }
    let _ = kill(Pid::from_raw(raw), Signal::SIGKILL);
}

#[cfg(unix)]
pub async fn terminate_orphan_with(pid: u32, identity: &ProcessIdentity) {
    if !pid_matches_identity(pid, identity) {
        return;
    }
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
    let deadline = std::time::Duration::from_millis(1500);
    let step = std::time::Duration::from_millis(50);
    let mut waited = std::time::Duration::ZERO;
    while waited < deadline {
        tokio::time::sleep(step).await;
        waited += step;
        if !pid_matches_identity(pid, identity) {
            return;
        }
    }
    if pid_matches_identity(pid, identity) {
        let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
    }
}

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
pub async fn terminate_orphan_with(pid: u32, identity: &ProcessIdentity) {
    #[cfg(windows)]
    windows_proc::terminate_orphan_with(pid, identity);
    #[cfg(not(windows))]
    {
        let _ = (pid, identity);
    }
}

/// Identity-gated SIGTERM of an orphaned cloudflared (PDEATHSIG cannot survive
/// a host reboot). The gate lives HERE: a locked registry save can sit between
/// a caller's decision and the signal, so a recycled pid must be re-verified.
#[cfg(unix)]
#[allow(dead_code)]
pub fn terminate_orphan(pid: u32) {
    if !pid_matches_identity(pid, &ProcessIdentity::Image("cloudflared")) {
        return;
    }
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
}

/// SIGTERM one foreground `ft` pid — never the group (the operator's shell
/// is in it); identity-gated for [`terminate_orphan`]'s reuse window.
#[cfg(unix)]
pub fn terminate_foreground(pid: u32) {
    if !pid_matches(pid, "--foreground") {
        return;
    }
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
}

#[cfg(target_os = "linux")]
fn cmdline_contains(pid: u32, needle: &str) -> bool {
    let path = std::path::Path::new("/proc")
        .join(pid.to_string())
        .join("cmdline");
    let Ok(bytes) = std::fs::read(&path) else {
        return false;
    };
    bytes.split(|b| *b == 0).any(|arg| {
        std::str::from_utf8(arg)
            .map(|s| s.contains(needle))
            .unwrap_or(false)
    })
}

#[cfg(target_os = "linux")]
fn cmdline_argv(pid: u32) -> Vec<Vec<u8>> {
    let path = std::path::Path::new("/proc")
        .join(pid.to_string())
        .join("cmdline");
    let Ok(bytes) = std::fs::read(&path) else {
        return Vec::new();
    };
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut argv: Vec<Vec<u8>> = bytes.split(|b| *b == 0).map(|arg| arg.to_vec()).collect();
    if bytes.last() == Some(&0) {
        argv.pop();
    }
    argv
}

#[cfg(target_os = "macos")]
const MAX_PROCARGS_BYTES: usize = 1024 * 1024;

// KERN_PROCARGS2 blob layout: [argc:u32][execpath\0][pad][argv...][envv...] —
// search ONLY the argv region, never envv, so a foreign env var cannot match.
// Works for same-uid processes without root.
#[cfg(target_os = "macos")]
fn read_procargs2(pid: u32) -> Option<Vec<u8>> {
    let mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut size: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr() as *mut libc::c_int,
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 {
        return None;
    }
    if size > MAX_PROCARGS_BYTES {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr() as *mut libc::c_int,
            3,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(buf[..size].to_vec())
}

#[cfg(target_os = "macos")]
fn cmdline_contains(pid: u32, needle: &str) -> bool {
    match read_procargs2(pid) {
        Some(blob) => argv_contains(&blob, needle),
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn cmdline_argv(pid: u32) -> Vec<Vec<u8>> {
    match read_procargs2(pid) {
        Some(blob) => argv_entries(&blob)
            .iter()
            .map(|entry| entry.to_vec())
            .collect(),
        None => Vec::new(),
    }
}

#[cfg(target_os = "macos")]
fn argv_entries(blob: &[u8]) -> Vec<&[u8]> {
    if blob.len() < 4 {
        return Vec::new();
    }
    let argc = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if argc == 0 {
        return Vec::new();
    }
    let mut pos = 4;

    let Some(exec_end) = blob[pos..].iter().position(|&b| b == 0) else {
        return Vec::new();
    };
    pos += exec_end + 1;

    // Skip alignment padding: real argv entries are non-empty (at least the
    // exec path), so any NUL here is padding.
    while pos < blob.len() && blob[pos] == 0 {
        pos += 1;
    }

    let mut entries = Vec::new();
    for _ in 0..argc {
        if pos >= blob.len() {
            break;
        }
        let entry_end = blob[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|e| pos + e)
            .unwrap_or(blob.len());
        entries.push(&blob[pos..entry_end]);
        if entry_end >= blob.len() {
            break;
        }
        pos = entry_end + 1;
    }
    entries
}

#[cfg(target_os = "macos")]
fn argv_contains(blob: &[u8], needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    argv_entries(blob)
        .iter()
        .any(|entry| memmem(entry, needle_bytes))
}

#[cfg(target_os = "macos")]
fn memmem(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(all(test, unix))]
mod command_child_tests {
    use super::*;
    use std::ffi::OsString;

    #[tokio::test]
    async fn command_child_receives_port_in_its_environment() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();

        let child = spawn_command_child(
            &[
                OsString::from("sh"),
                OsString::from("-c"),
                OsString::from("echo $PORT"),
            ],
            port,
        )
        .expect("spawn echo child");
        let output = child.wait_with_output().await.expect("wait for child");
        let printed = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            printed.trim(),
            port.to_string(),
            "the child must see PORT={port} in its environment"
        );
    }

    #[tokio::test]
    async fn shutdown_child_command_stops_a_real_child_and_completes() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();

        let child = spawn_command_child(&[OsString::from("sleep"), OsString::from("30")], port)
            .expect("spawn sleep child");
        let pid = child.id();
        let mut monitor = spawn_wait_monitor(child);

        let started = std::time::Instant::now();
        shutdown_child_command(pid, &mut monitor).await;
        assert!(
            started.elapsed() < CHILD_SHUTDOWN_GRACE,
            "SIGTERM must end the child without waiting out the SIGKILL grace, \
             took {started:?}"
        );
        assert!(
            monitor.is_finished(),
            "the monitor must have observed (and reaped) the child"
        );
    }

    fn probe_alive(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            if kill(Pid::from_raw(pid as i32), None).is_err() {
                return false;
            }
            // /proc/<pid>/stat is "pid (comm) state ..." and comm may contain
            // spaces and parens, so parse from after the LAST ')'.
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some(close) = stat.rfind(')')
                && let Some(state) = stat[close + 1..].trim().chars().next()
            {
                return state != 'Z';
            }
            true
        }
        #[cfg(not(target_os = "linux"))]
        {
            kill(Pid::from_raw(pid as i32), None).is_ok()
        }
    }

    #[tokio::test]
    async fn shutdown_child_command_kills_the_whole_group_including_a_grandchild() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();

        let mut child = spawn_command_child(
            &[
                OsString::from("sh"),
                OsString::from("-c"),
                OsString::from("sleep 30 & echo $!; wait"),
            ],
            port,
        )
        .expect("spawn shell child");
        let pid = child.id();
        let stdout = child.stdout.take().expect("stdout is piped");
        let mut monitor = spawn_wait_monitor(child);

        use tokio::io::AsyncBufReadExt;
        let grandchild_pid: u32 = {
            let mut lines = tokio::io::BufReader::new(stdout).lines();
            let line = tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line())
                .await
                .expect("the grandchild pid line must arrive within 5s")
                .expect("the child's stdout must not close before the pid line")
                .expect("the pid line must be present");
            line.trim()
                .parse()
                .expect("the grandchild pid must be numeric")
        };
        assert!(
            probe_alive(grandchild_pid),
            "the grandchild (pid {grandchild_pid}) must be running before teardown"
        );

        shutdown_child_command(pid, &mut monitor).await;

        // A process group survives its leader while members remain, so the
        // group signal still reaches the grandchild after the leader dies.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while probe_alive(grandchild_pid) && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            !probe_alive(grandchild_pid),
            "the group teardown must kill the grandchild (pid {grandchild_pid}), \
             not just the direct child"
        );
    }
}

#[cfg(test)]
mod command_shutdown_tests {
    use super::*;

    #[tokio::test]
    async fn pidless_placeholder_shutdown_completes_immediately() {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(5);
        let mut monitor = command_monitor_placeholder();
        assert!(!monitor.is_finished(), "the placeholder starts pending");

        let started = std::time::Instant::now();
        tokio::time::timeout(BOUND, shutdown_child_command(None, &mut monitor))
            .await
            .expect("pid-less shutdown must complete, not hang on the placeholder");
        assert!(
            started.elapsed() < BOUND,
            "the pid-less path is a bounded no-op, took {started:?}"
        );
        assert!(
            monitor.is_finished(),
            "the placeholder task must be gone after shutdown"
        );
    }

    #[tokio::test]
    async fn finished_monitor_shutdown_completes_immediately() {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(5);
        let mut monitor = tokio::spawn(async {});
        for _ in 0..100 {
            if monitor.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        let started = std::time::Instant::now();
        tokio::time::timeout(BOUND, shutdown_child_command(Some(4_000_000), &mut monitor))
            .await
            .expect("finished-monitor shutdown must complete");
        assert!(started.elapsed() < BOUND);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn process_exists_for_self() {
        assert!(process_exists(std::process::id()));
    }

    #[cfg(unix)]
    #[test]
    fn process_exists_false_for_dead_pid() {
        assert!(!process_exists(4_000_000));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cmdline_contains_finds_self_process() {
        let exe = std::env::current_exe().expect("current_exe");
        let needle = exe
            .file_name()
            .and_then(|n| n.to_str())
            .expect("exe file name");
        assert!(cmdline_contains(std::process::id(), needle));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn terminate_helpers_refuse_a_foreign_pid() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();

        terminate_orphan(pid);
        terminate_foreground(pid);

        // An ungated signal would kill `sleep` within milliseconds; the
        // settle window keeps a delayed delivery from reading as "gate held".
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "a foreign pid was signalled through the identity gate — \
             terminate_orphan/terminate_foreground must refuse non-matching pids"
        );

        child.kill().expect("kill sleep child");
        child.wait().expect("reap sleep child");
    }

    #[test]
    fn pid_matches_identity_image_and_cmdline_contains() {
        let decoy = spawn_group_decoy("while :; do sleep 30; done", Some("ft-identity-needle"));
        assert!(pid_matches_identity(
            decoy.pid(),
            &ProcessIdentity::CmdlineContains {
                unix_needle: "ft-identity-needle".to_string(),
                windows_image: None
            }
        ));
        assert!(!pid_matches_identity(
            decoy.pid(),
            &ProcessIdentity::CmdlineContains {
                unix_needle: String::new(),
                windows_image: None
            }
        ));
        assert!(!pid_matches_identity(
            decoy.pid(),
            &ProcessIdentity::Image("cloudflared")
        ));
        assert!(!pid_matches_identity(
            decoy.pid(),
            &ProcessIdentity::Image("")
        ));
    }

    #[test]
    fn pid_matches_identity_cmdline_excludes_environment() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .env("FT_IDENTITY_ENV_NEEDLE", "ft-env-only-needle")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        assert!(!pid_matches_identity(
            pid,
            &ProcessIdentity::CmdlineContains {
                unix_needle: "ft-env-only-needle".to_string(),
                windows_image: None
            }
        ));
        child.kill().expect("kill sleep child");
        child.wait().expect("reap sleep child");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_argv_contains_ignores_environment() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&2u32.to_le_bytes());
        blob.extend_from_slice(b"/usr/local/bin/cloudflared\0");
        blob.push(0);
        blob.extend_from_slice(b"/usr/local/bin/cloudflared\0");
        blob.extend_from_slice(b"tunnel\0");
        blob.extend_from_slice(b"FOO=run-worker\0");
        blob.extend_from_slice(b"BAR=baz\0");

        assert!(argv_contains(&blob, "tunnel"));
        assert!(!argv_contains(&blob, "run-worker"));
        assert!(!argv_contains(&blob, "FOO"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_argv_contains_substring_in_argv() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(b"/ft\0");
        blob.extend_from_slice(b"ft run-worker --foreground\0");
        assert!(argv_contains(&blob, "run-worker"));
    }

    fn probe_alive(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            if kill(Pid::from_raw(pid as i32), None).is_err() {
                return false;
            }
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some(close) = stat.rfind(')')
                && let Some(state) = stat[close + 1..].trim().chars().next()
            {
                return state != 'Z';
            }
            true
        }
        #[cfg(not(target_os = "linux"))]
        {
            kill(Pid::from_raw(pid as i32), None).is_ok()
        }
    }

    struct GroupDecoy {
        child: std::process::Child,
    }

    impl GroupDecoy {
        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for GroupDecoy {
        fn drop(&mut self) {
            let group = Pid::from_raw(-(self.child.id() as i32));
            let _ = kill(group, Signal::SIGKILL);
            let _ = self.child.wait();
        }
    }

    fn spawn_group_decoy(script: &str, argv_needle: Option<&str>) -> GroupDecoy {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg(script)
            .stdout(std::process::Stdio::piped());
        if let Some(needle) = argv_needle {
            command.arg(needle);
        }
        let child = command.process_group(0).spawn().expect("spawn decoy sh");
        let decoy = GroupDecoy { child };
        let ready = |pid: u32| match argv_needle {
            Some(needle) => pid_matches(pid, needle),
            None => process_exists(pid),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready(decoy.pid()) {
            assert!(
                std::time::Instant::now() < deadline,
                "decoy never became probe-ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        decoy
    }

    fn spawn_arg0_decoy(arg0: &str) -> GroupDecoy {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("sh")
            .arg0(arg0)
            .arg("-c")
            .arg("while :; do sleep 30; done")
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn arg0 decoy sh");
        let decoy = GroupDecoy { child };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !pid_matches(decoy.pid(), "while :; do sleep 30; done") {
            assert!(
                std::time::Instant::now() < deadline,
                "arg0 decoy never became probe-ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        decoy
    }

    async fn wait_for_decoy_exit(child: &mut std::process::Child, what: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while child.try_wait().expect("try_wait the decoy").is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} did not die within the bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    async fn wait_for_pid_death(pid: u32, what: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while probe_alive(pid) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} (pid {pid}) did not die within the bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn shutdown_process_group_kills_only_a_matching_group_and_survives_a_term_ignoring_leader()
     {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(5);

        let mut matching = spawn_group_decoy("sleep 30 & echo $!; wait", Some("run-worker"));
        let member_pid: u32 = {
            use std::io::BufRead;
            let stdout = matching
                .child
                .stdout
                .take()
                .expect("the decoy stdout must be piped");
            let line = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    let mut reader = std::io::BufReader::new(stdout);
                    let mut line = String::new();
                    reader
                        .read_line(&mut line)
                        .expect("the decoy must print its member pid");
                    line
                }),
            )
            .await
            .expect("the decoy must print its member pid within five seconds")
            .expect("the blocking member-pid read must complete");
            line.trim().parse().expect("the member pid must be numeric")
        };
        assert!(
            probe_alive(member_pid),
            "the group member (pid {member_pid}) must be running before teardown"
        );

        tokio::time::timeout(BOUND, shutdown_process_group(matching.pid()))
            .await
            .expect("the matching group teardown must complete within the bound");
        wait_for_decoy_exit(&mut matching.child, "the matching group leader").await;
        wait_for_pid_death(member_pid, "the group member").await;

        let mut foreign = spawn_group_decoy("sleep 30 & echo $!; wait", None);
        tokio::time::timeout(BOUND, shutdown_process_group(foreign.pid()))
            .await
            .expect("a refused teardown must still complete");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            foreign
                .child
                .try_wait()
                .expect("try_wait the foreign leader")
                .is_none(),
            "shutdown_process_group signalled a group whose leader lacks the run-worker identity"
        );

        let mut stubborn = spawn_group_decoy(
            "trap '' TERM; echo ready; while :; do sleep 30; done",
            Some("run-worker"),
        );
        {
            use std::io::BufRead;
            let stdout = stubborn
                .child
                .stdout
                .take()
                .expect("the stubborn decoy stdout must be piped");
            let line = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    let mut reader = std::io::BufReader::new(stdout);
                    let mut line = String::new();
                    reader
                        .read_line(&mut line)
                        .expect("the stubborn decoy must announce its trap");
                    line
                }),
            )
            .await
            .expect("the stubborn decoy must announce its trap within five seconds")
            .expect("the blocking readiness read must complete");
            assert_eq!(line.trim(), "ready");
        }
        let escalated = std::time::Instant::now();
        tokio::time::timeout(BOUND, shutdown_process_group(stubborn.pid()))
            .await
            .expect("the TERM-ignoring leader teardown must escalate within the bound");
        assert!(
            escalated.elapsed() >= std::time::Duration::from_millis(1400),
            "a leader ignoring SIGTERM must die to the post-grace escalation, not an instant \
             TERM kill, took {:?}",
            escalated.elapsed()
        );
        wait_for_decoy_exit(&mut stubborn.child, "the TERM-ignoring leader").await;
    }

    #[tokio::test]
    async fn terminate_orphan_and_foreground_stop_identity_matched_decoys() {
        let mut orphan = spawn_arg0_decoy("cloudflared");
        terminate_orphan(orphan.pid());
        wait_for_decoy_exit(&mut orphan.child, "the cloudflared-matched decoy").await;

        let mut foreground = spawn_group_decoy("while :; do sleep 30; done", Some("--foreground"));
        terminate_foreground(foreground.pid());
        wait_for_decoy_exit(&mut foreground.child, "the --foreground-matched decoy").await;
    }

    #[test]
    fn image_identity_requires_argv0_file_name() {
        let by_other_element = spawn_group_decoy("while :; do sleep 30; done", Some("cloudflared"));
        assert!(
            !pid_matches_identity(
                by_other_element.pid(),
                &ProcessIdentity::Image("cloudflared")
            ),
            "cloudflared in a non-argv0 element must not satisfy an Image identity"
        );
        let by_directory = spawn_arg0_decoy("/opt/cloudflared/bin/sh");
        assert!(
            !pid_matches_identity(by_directory.pid(), &ProcessIdentity::Image("cloudflared")),
            "cloudflared in argv0's directory path must not satisfy an Image identity"
        );
        let by_arg0 = spawn_arg0_decoy("cloudflared");
        assert!(
            pid_matches_identity(by_arg0.pid(), &ProcessIdentity::Image("cloudflared")),
            "argv0 cloudflared must satisfy an Image identity"
        );
        let by_path = spawn_arg0_decoy("/usr/local/bin/cloudflared");
        assert!(
            pid_matches_identity(by_path.pid(), &ProcessIdentity::Image("cloudflared")),
            "argv0 whose file name is cloudflared must satisfy an Image identity"
        );
    }

    #[test]
    fn cmdline_identity_requires_an_exact_argv_element() {
        let decoy = spawn_group_decoy("while :; do sleep 30; done", Some("ft-exact-needle-extra"));
        assert!(
            !pid_matches_identity(
                decoy.pid(),
                &ProcessIdentity::CmdlineContains {
                    unix_needle: "ft-exact-needle".to_string(),
                    windows_image: None
                }
            ),
            "a needle that is only a substring of an argv element must not match"
        );
        assert!(
            pid_matches_identity(
                decoy.pid(),
                &ProcessIdentity::CmdlineContains {
                    unix_needle: "ft-exact-needle-extra".to_string(),
                    windows_image: None
                }
            ),
            "a needle equal to a whole argv element must match"
        );
    }

    #[tokio::test]
    async fn terminate_orphan_with_escalates_to_sigkill_after_the_grace_for_a_term_ignoring_decoy()
    {
        let mut stubborn = spawn_group_decoy(
            "trap '' TERM; echo ready; while :; do sleep 30; done",
            Some("ft-term-ignoring-needle"),
        );
        {
            use std::io::BufRead;
            let stdout = stubborn
                .child
                .stdout
                .take()
                .expect("the stubborn decoy stdout must be piped");
            let line = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    let mut reader = std::io::BufReader::new(stdout);
                    let mut line = String::new();
                    reader
                        .read_line(&mut line)
                        .expect("the stubborn decoy must announce its trap");
                    line
                }),
            )
            .await
            .expect("the stubborn decoy must announce its trap within five seconds")
            .expect("the blocking readiness read must complete");
            assert_eq!(line.trim(), "ready");
        }
        let identity = ProcessIdentity::CmdlineContains {
            unix_needle: "ft-term-ignoring-needle".to_string(),
            windows_image: None,
        };
        assert!(pid_matches_identity(stubborn.pid(), &identity));
        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            terminate_orphan_with(stubborn.pid(), &identity),
        )
        .await
        .expect("the TERM-ignoring decoy teardown must complete within the bound");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(1400),
            "a decoy ignoring SIGTERM must receive the full grace before SIGKILL, took {:?}",
            started.elapsed()
        );
        wait_for_decoy_exit(&mut stubborn.child, "the TERM-ignoring decoy").await;
    }

    #[tokio::test]
    async fn terminate_orphan_with_does_not_sigkill_a_decoy_that_exits_on_term() {
        use std::os::unix::process::ExitStatusExt;
        let mut decoy = spawn_group_decoy(
            "while :; do sleep 30; done",
            Some("ft-term-responsive-needle"),
        );
        let identity = ProcessIdentity::CmdlineContains {
            unix_needle: "ft-term-responsive-needle".to_string(),
            windows_image: None,
        };
        assert!(pid_matches_identity(decoy.pid(), &identity));
        let started = std::time::Instant::now();
        terminate_orphan_with(decoy.pid(), &identity).await;
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1400),
            "a decoy exiting on SIGTERM must not be held for the SIGKILL grace, took {:?}",
            started.elapsed()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            if let Some(status) = decoy.child.try_wait().expect("try_wait the decoy") {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the TERM-responsive decoy did not die within the bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "a decoy exiting on SIGTERM must die by SIGTERM, not SIGKILL: {status:?}"
        );
    }

    #[tokio::test]
    async fn terminate_orphan_with_refuses_a_foreign_pid() {
        let mut decoy = spawn_group_decoy("while :; do sleep 30; done", Some("ft-foreign-needle"));
        let identity = ProcessIdentity::CmdlineContains {
            unix_needle: "ft-term-responsive-needle".to_string(),
            windows_image: None,
        };
        assert!(!pid_matches_identity(decoy.pid(), &identity));
        terminate_orphan_with(decoy.pid(), &identity).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            decoy
                .child
                .try_wait()
                .expect("try_wait the decoy")
                .is_none(),
            "a foreign pid must never be signalled through terminate_orphan_with"
        );
    }
}

#[cfg(test)]
mod image_name_tests {
    use super::*;

    #[test]
    fn image_name_matches_compares_the_exact_file_name_case_insensitively() {
        assert!(image_name_matches(r"c:\x\ft.exe", "ft.exe"));
        assert!(image_name_matches(r"C:\X\FT.EXE", "ft.exe"));
        assert!(image_name_matches("ft.exe", "ft.exe"));
        assert!(image_name_matches("c:/x/ft.exe", "ft.exe"));
        assert!(!image_name_matches(r"c:\x\swift.exe", "ft.exe"));
        assert!(!image_name_matches(r"c:\x\myfrpc.exe", "frpc.exe"));
        assert!(!image_name_matches(r"c:\x\ft.exe", ""));
        assert!(!image_name_matches("", "ft.exe"));
        assert!(!image_name_matches(r"c:\x\", "ft.exe"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn process_exists_for_self() {
        assert!(process_exists(std::process::id()));
    }

    #[test]
    fn process_exists_false_for_dead_pid() {
        assert!(!process_exists(4_000_000));
    }

    #[test]
    fn pid_matches_unknown_needle_refuses() {
        assert!(!pid_matches(std::process::id(), "totally-bogus-needle"));
    }

    #[test]
    fn create_kill_on_close_job_succeeds_and_drops() {
        let guard = create_kill_on_close_job();
        assert!(guard.is_some(), "kill-on-close job creation failed");
        drop(guard);
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod sish_identity_tests {
    use super::*;

    struct SishDecoy {
        child: std::process::Child,
    }

    impl SishDecoy {
        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for SishDecoy {
        fn drop(&mut self) {
            let group = Pid::from_raw(-(self.child.id() as i32));
            let _ = kill(group, Signal::SIGKILL);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn sish_service(subdomain: &str, port: u16) -> crate::model::Service {
        crate::model::Service {
            id: 1,
            name: "alpha".to_string(),
            kind: crate::model::ServiceKind::Proxy,
            dir: None,
            port,
            local_url: format!("http://127.0.0.1:{port}"),
            public_url: None,
            worker_pid: 123_456,
            tunnel_pid: None,
            static_flags: Default::default(),
            command_pid: None,
            created_at: crate::model::now_utc(),
            state_dir: std::path::PathBuf::from("/tmp/state"),
            foreground: false,
            backend: crate::model::TunnelBackendKind::Sish,
            profile: None,
            hostname: None,
            subdomain: Some(subdomain.to_string()),
            cf_tunnel_id: None,
            cf_zone_id: None,
            cf_dns_record_id: None,
        }
    }

    fn spawn_sish_decoy(extra_args: &[&str], ready_needle: &str) -> SishDecoy {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("sh")
            .arg("-c")
            .arg("while :; do sleep 30; done")
            .args(extra_args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn sish decoy");
        let decoy = SishDecoy { child };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !pid_matches(decoy.pid(), ready_needle) {
            assert!(
                std::time::Instant::now() < deadline,
                "sish decoy never became probe-ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        decoy
    }

    #[tokio::test]
    async fn sish_identity_matches_only_the_decoy_carrying_our_forward_spec() {
        let spec = crate::model::sish_forward_spec(Some("mysub-42"), 8080);
        assert_eq!(spec, "mysub-42:80:127.0.0.1:8080");
        assert!(spec.contains(":80:127.0.0.1:"));
        assert_ne!(spec, "ssh");
        let needle = format!("-R{spec}");
        let identity = ProcessIdentity::CmdlineContains {
            unix_needle: needle.clone(),
            windows_image: None,
        };
        let forward_arg = needle.clone();
        let mut matching = spawn_sish_decoy(&["ssh", &forward_arg, "sish.example.com"], &needle);
        assert!(pid_matches_identity(matching.pid(), &identity));
        terminate_orphan_with(matching.pid(), &identity).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while matching
            .child
            .try_wait()
            .expect("try_wait matching decoy")
            .is_none()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the matching decoy did not die within the bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut foreign =
            spawn_sish_decoy(&["ssh", "user@other.example.com"], "user@other.example.com");
        assert!(!pid_matches_identity(foreign.pid(), &identity));
        terminate_orphan_with(foreign.pid(), &identity).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            foreign
                .child
                .try_wait()
                .expect("try_wait foreign decoy")
                .is_none(),
            "the unrelated ssh session must survive the identity-gated signal"
        );
        assert!(process_exists(foreign.pid()));
    }

    #[tokio::test]
    async fn sish_identity_rejects_a_forward_spec_that_only_contains_ours_as_a_substring() {
        let svc = sish_service("a", 80);
        let identity = svc.process_identity_for_dir(std::path::Path::new("/tmp/state"));
        match &identity {
            ProcessIdentity::CmdlineContains { unix_needle, .. } => {
                assert_eq!(unix_needle, "-Ra:80:127.0.0.1:80");
            }
            other => panic!("expected cmdline identity, got {other:?}"),
        }
        let mut matching = spawn_sish_decoy(
            &["ssh", "-Ra:80:127.0.0.1:80", "sish.example.com"],
            "-Ra:80:127.0.0.1:80",
        );
        assert!(pid_matches_identity(matching.pid(), &identity));
        terminate_orphan_with(matching.pid(), &identity).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while matching
            .child
            .try_wait()
            .expect("try_wait matching decoy")
            .is_none()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the matching decoy did not die within the bound"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut beta = spawn_sish_decoy(
            &["ssh", "-Rbeta:80:127.0.0.1:8080", "sish.example.com"],
            "-Rbeta:80:127.0.0.1:8080",
        );
        assert!(
            !pid_matches_identity(beta.pid(), &identity),
            "a forward spec containing ours as a substring must not match our sish identity"
        );
        terminate_orphan_with(beta.pid(), &identity).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            beta.child
                .try_wait()
                .expect("try_wait beta decoy")
                .is_none(),
            "the beta forward session must survive our identity-gated signal"
        );
        assert!(process_exists(beta.pid()));
    }
}
