use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Response};
use percent_encoding::percent_decode;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::server::static_server::{
    bearer_token, confine, escape_html, html_page, push_encoded_href, push_escaped_html,
    query_param, tokens_match,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Default per-upload cap (`--max-size` when omitted).
pub(crate) const DEFAULT_MAX_SIZE: u64 = 64 * 1024 * 1024;

/// Fixed total-store cap (507 at the limit) — one knob, so the worst-case
/// disk footprint is a documented constant.
pub(crate) const MAX_TOTAL_STORE: u64 = 1024 * 1024 * 1024;

/// Fixed cap on stored FILE count under the byte cap: 0-byte uploads never
/// fill the byte cap, and the public `GET /` listing is O(entries).
pub(crate) const MAX_FILE_COUNT: u64 = 10_000;

const TEMP_NAME_OVERHEAD: usize = 1 + ".part-".len() + 8;

const MAX_NAME_BYTES: usize = 255 - TEMP_NAME_OVERHEAD;

const TOKEN_FILENAME: &str = "drop-token";

const TOKEN_READ_BOUND: u64 = 4096;

/// 32 OS-CSPRNG bytes as 64 hex chars; no weak fallback — the token is the
/// only guard against public writes, so missing entropy must fail the start.
pub(crate) fn generate_token() -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    fill_random(&mut bytes)?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(token, "{b:02x}");
    }
    Ok(token)
}

fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(buf)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        // BCRYPTGENRANDOM_FLAGS is a plain u32 alias in windows-sys 0.59;
        // the algorithm handle is unused with the system-preferred flag.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "BCryptGenRandom failed: NTSTATUS {status:#010x}"
            )))
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buf;
        Err(std::io::Error::other(
            "no OS random source on this platform",
        ))
    }
}

/// The token's durable home (0600, in the service's state dir). The trailing
/// newline keeps `cat` output paste-safe; readers trim.
pub(crate) fn store_token(dir: &Path, token: &str) -> std::io::Result<PathBuf> {
    let path = dir.join(TOKEN_FILENAME);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    crate::fsutil::apply_private_mode(&mut opts);
    let mut file = opts.open(&path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(path)
}

/// `Ok(None)` = no token file; `Err` = a real read error or an over-bound
/// file — callers must not swallow an Err as "no token".
pub(crate) fn read_token(dir: &Path) -> std::io::Result<Option<String>> {
    use std::io::Read as _;
    let file = match std::fs::File::open(dir.join(TOKEN_FILENAME)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(TOKEN_READ_BOUND + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > TOKEN_READ_BOUND {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the drop token file is implausibly large",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the drop token file is not valid UTF-8",
        )
    })?;
    Ok(Some(text.trim().to_string()))
}

fn sanitize_filename(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("the name is empty".to_string());
    }
    if raw.len() > MAX_NAME_BYTES {
        return Err(format!("longer than {MAX_NAME_BYTES} bytes"));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err("path separators are not allowed (one flat file per upload)".to_string());
    }
    if raw.starts_with('.') {
        return Err("dotfiles (and any name starting with '.') are not allowed".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Err("control characters are not allowed".to_string());
    }
    if raw.contains(':') {
        return Err("colons are not allowed (Windows filenames cannot contain them)".to_string());
    }
    if raw.ends_with('.') || raw.ends_with(' ') {
        return Err("trailing dots/spaces are not allowed (Windows strips them)".to_string());
    }
    let stem = raw.split('.').next().unwrap_or("").to_ascii_uppercase();
    const DEVICES: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if DEVICES.contains(&stem.as_str()) {
        return Err(format!("'{stem}' is a reserved Windows device name"));
    }
    Ok(raw.to_string())
}

#[derive(Default)]
struct Usage {
    bytes: u64,
    files: u64,
}

pub(crate) struct DropStore {
    root: PathBuf,
    token: String,
    max_upload: usize,
    total_cap: u64,
    file_cap: u64,
    used: Mutex<Usage>,
    temp_counter: AtomicU64,
}

static STORE_TEMP_SEED: AtomicU64 = AtomicU64::new(0);

impl DropStore {
    /// Open (not create) the canonicalised root (the confinement base must
    /// be REAL) and measure it against the caps; startup-only sync I/O.
    pub(crate) fn open(
        root: &Path,
        token: String,
        max_upload: u64,
        total_cap: u64,
    ) -> std::io::Result<Arc<Self>> {
        Self::open_all(root, token, max_upload, total_cap, MAX_FILE_COUNT)
    }

    #[cfg(test)]
    fn open_with_file_cap(
        root: &Path,
        token: String,
        max_upload: u64,
        total_cap: u64,
        file_cap: u64,
    ) -> std::io::Result<Arc<Self>> {
        Self::open_all(root, token, max_upload, total_cap, file_cap)
    }

    fn open_all(
        root: &Path,
        token: String,
        max_upload: u64,
        total_cap: u64,
        file_cap: u64,
    ) -> std::io::Result<Arc<Self>> {
        let root = std::fs::canonicalize(root)?;
        let used = measure_dir(&root);
        let max_upload = usize::try_from(max_upload).unwrap_or(usize::MAX);
        let temp_seed = STORE_TEMP_SEED.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Self {
            root,
            token,
            max_upload,
            total_cap,
            file_cap,
            used: Mutex::new(used),
            temp_counter: AtomicU64::new(temp_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
        }))
    }

    fn temp_path(&self, name: &str) -> PathBuf {
        let n = self.temp_counter.fetch_add(1, Ordering::Relaxed);
        self.temp_path_for(name, n)
    }

    #[cfg(test)]
    fn peek_temp_path(&self, name: &str) -> PathBuf {
        self.temp_path_for(name, self.temp_counter.load(Ordering::Relaxed))
    }

    fn temp_path_for(&self, name: &str, n: u64) -> PathBuf {
        let mixed = n ^ u64::from(std::process::id()).wrapping_mul(0x2545_F491_4F6C_DD1D);
        self.root.join(format!(".{name}.part-{:08x}", mixed as u32))
    }
}

fn measure_dir(root: &Path) -> Usage {
    let mut used = Usage::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                used.bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
                used.files += 1;
            }
        }
    }
    used
}

enum StoreError {
    Full,
    FullCount,
    Exists,
    Io(std::io::Error),
}

pub(crate) fn router(store: Arc<DropStore>) -> Router {
    Router::new()
        .fallback_service(ServeDir::new(store.root.clone()))
        .layer(from_fn_with_state(store.root.clone(), confine))
        .layer(from_fn_with_state(store.clone(), upload_or_list))
        .layer(from_fn_with_state(store.clone(), require_token))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(RequestBodyLimitLayer::new(store.max_upload))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
}

async fn require_token(
    State(store): State<Arc<DropStore>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method();
    if method == Method::GET || method == Method::HEAD {
        return next.run(request).await;
    }
    let header_token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token);
    let ok = match header_token {
        Some(t) => tokens_match(t, &store.token),
        None => request
            .uri()
            .query()
            .and_then(|q| query_param(q, "token"))
            .is_some_and(|t| tokens_match(t.as_ref(), &store.token)),
    };
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "uploads require the access token (Authorization: Bearer or ?token=)\n",
        )
            .into_response();
    }
    next.run(request).await
}

async fn upload_or_list(
    State(store): State<Arc<DropStore>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    if method == Method::POST || method == Method::PUT {
        return upload(store, request).await;
    }
    if (method == Method::GET || method == Method::HEAD) && is_root_path(request.uri().path()) {
        return listing(store, method == Method::HEAD).await;
    }
    next.run(request).await
}

fn is_root_path(path: &str) -> bool {
    path == "/" || path.is_empty()
}

fn upload_name(request: &Request) -> Result<String, (StatusCode, String)> {
    let bad = |msg: &'static str| (StatusCode::BAD_REQUEST, format!("{msg}\n"));
    let path = request.uri().path();
    let in_query = request
        .uri()
        .query()
        .and_then(|q| query_param(q, "filename"));
    if is_root_path(path) {
        let name = in_query
            .ok_or_else(|| bad("no filename given: POST /<name> or POST /?filename=<name>"))?;
        return Ok(name.into_owned());
    }
    if in_query.is_some() {
        return Err(bad(
            "give the filename in the path or in ?filename=, not both",
        ));
    }
    let decoded = percent_decode(path.trim_start_matches('/').as_bytes())
        .decode_utf8()
        .map_err(|_| bad("the request path is not valid UTF-8"))?;
    Ok(decoded.into_owned())
}

async fn upload(store: Arc<DropStore>, request: Request) -> Response {
    let name = match upload_name(&request) {
        Ok(n) => n,
        Err((status, body)) => return (status, body).into_response(),
    };
    let name = match sanitize_filename(&name) {
        Ok(n) => n,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("rejected filename {name:?}: {reason}\n"),
            )
                .into_response();
        }
    };
    let bytes = match axum::body::to_bytes(request.into_body(), store.max_upload).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(%e, "upload body unreadable (over the cap or aborted)");
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "upload over the size cap, not stored\n",
            )
                .into_response();
        }
    };
    let stored_name = name.clone();
    let written = tokio::task::spawn_blocking(move || store_write(&store, &name, &bytes)).await;
    match written {
        Ok(Ok(())) => (StatusCode::CREATED, format!("stored {stored_name}\n")).into_response(),
        Ok(Err(StoreError::Full)) => (
            StatusCode::INSUFFICIENT_STORAGE,
            "the drop bucket is full (total-store cap reached); nothing was stored\n",
        )
            .into_response(),
        Ok(Err(StoreError::FullCount)) => (
            StatusCode::CONFLICT,
            "the drop bucket is full (file-count cap reached); nothing was stored\n",
        )
            .into_response(),
        Ok(Err(StoreError::Exists)) => (
            StatusCode::CONFLICT,
            "a file with that name already exists; uploads never overwrite\n",
        )
            .into_response(),
        Ok(Err(StoreError::Io(e))) => {
            tracing::error!(%e, "failed to store the upload");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to store the upload\n",
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(%e, "upload store task panicked");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to store the upload\n",
            )
                .into_response()
        }
    }
}

fn store_write(store: &DropStore, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
    let mut used = store
        .used
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if used.bytes + bytes.len() as u64 > store.total_cap {
        return Err(StoreError::Full);
    }
    if used.files >= store.file_cap {
        return Err(StoreError::FullCount);
    }
    let tmp = store.temp_path(name);
    // Unlink any stale temp BEFORE the truncate-open: a crash between the
    // hard_link below and its unlink leaves `tmp` hard-linked to the PUBLISHED
    // file, and truncating through that link would silently overwrite it.
    if let Err(e) = std::fs::remove_file(&tmp)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(StoreError::Io(e));
    }
    let write = || -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        crate::fsutil::apply_private_mode(&mut opts);
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        // Durable bytes BEFORE the publish: a crash must never leave an
        // announced file whose contents never reached disk.
        file.sync_all()
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        return Err(StoreError::Io(e));
    }
    // link(2)/CreateHardLinkW create `target` only if absent — no-clobber
    // across processes, no check-then-act race; a pre-existing name (even a
    // symlink — the link lands on the NAME) is a 409. Hard-link-less (FAT/exFAT) 500.
    let target = store.root.join(name);
    let linked = std::fs::hard_link(&tmp, &target);
    if let Err(e) = linked {
        let _ = std::fs::remove_file(&tmp);
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            StoreError::Exists
        } else {
            StoreError::Io(e)
        });
    }
    let res = match std::fs::remove_file(&tmp) {
        Ok(()) => {
            used.bytes += bytes.len() as u64;
            used.files += 1;
            Ok(())
        }
        // The upload IS stored; count it and log the stray temp
        // (dot-prefixed, invisible, over-counted next startup).
        Err(e) => {
            used.bytes += bytes.len() as u64;
            used.files += 1;
            tracing::warn!(%e, tmp = %tmp.display(), "stored the upload but could not remove the temp file");
            Ok(())
        }
    };
    // Best-effort durability of the publish's directory entry (Unix only),
    // before the 201 announces the file.
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(&store.root) {
            let _ = dir.sync_all();
        }
    }
    res
}

async fn listing(store: Arc<DropStore>, is_head: bool) -> Response {
    let rendered = tokio::task::spawn_blocking(move || render_listing(&store)).await;
    let html = match rendered {
        Ok(html) => html,
        Err(e) => {
            tracing::error!(%e, "listing task panicked");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to render the listing\n",
            )
                .into_response();
        }
    };
    let len = html.len();
    let mut response = Html(html).into_response();
    if is_head {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        response = response.map(|_| axum::body::Body::empty());
    }
    response
}

/// Blocking half of [`listing`]; hides what the GET side would refuse.
pub(crate) fn render_listing(store: &DropStore) -> String {
    listing_html(&visible_entries(&store.root))
}

fn visible_entries(root: &Path) -> Vec<(String, bool, u64)> {
    let mut entries: Vec<(String, bool, u64)> = Vec::new();
    if let Ok(read) = std::fs::read_dir(root) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => match std::fs::symlink_metadata(entry.path()) {
                    Ok(m) => m.file_type(),
                    Err(_) => continue,
                },
            };
            let is_dir = if file_type.is_symlink() {
                match std::fs::canonicalize(entry.path()) {
                    Ok(target) if target.starts_with(root) => target.is_dir(),
                    _ => continue,
                }
            } else {
                file_type.is_dir()
            };
            let size = if is_dir {
                0
            } else {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            };
            entries.push((name, is_dir, size));
        }
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    entries
}

fn listing_html(entries: &[(String, bool, u64)]) -> String {
    let mut body = String::from(
        "<p>Upload (token required for POST/PUT; GET is public): \
         <code>curl -H \"Authorization: Bearer &lt;token&gt;\" --data-binary @file.txt \
         /file.txt</code> — the token is printed once at start and shown by \
         <code>ft detail</code>. Raw bodies only; multipart is stored as opaque bytes.</p>\n\
         <ul>\n",
    );
    body.reserve(
        entries
            .iter()
            .map(|(name, _, _)| name.len() * 6 + 112)
            .sum(),
    );
    if entries.is_empty() {
        body.push_str("<li>(nothing uploaded yet)</li>\n");
    }
    for (name, is_dir, size) in entries {
        body.push_str("<li><a class=\"");
        body.push_str(if *is_dir { "dir" } else { "file" });
        body.push_str("\" href=\"/");
        push_encoded_href(&mut body, name);
        if *is_dir {
            body.push('/');
        }
        body.push_str("\">");
        push_escaped_html(&mut body, name);
        if *is_dir {
            body.push('/');
        }
        body.push_str("</a>");
        if !is_dir {
            let _ = write!(body, " <small>{size} B</small>");
        }
        body.push_str("</li>\n");
    }
    body.push_str("</ul>\n<hr>\n");
    html_page(&escape_html("Drop bucket — uploaded files"), &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn req(method: &str, uri: &str, headers: &[(&str, &str)], body: &[u8]) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder
            .body(Body::from(body.to_vec()))
            .expect("build request")
    }

    async fn body_of(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body")
            .to_vec()
    }

    fn test_store(total_cap: u64) -> (tempfile::TempDir, Arc<DropStore>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = DropStore::open(tmp.path(), "tok-abc123".to_string(), 1024, total_cap)
            .expect("open store");
        (tmp, store)
    }

    fn leaves_no_temp_parts(root: &std::path::Path) -> bool {
        std::fs::read_dir(root).expect("read dir").all(|entry| {
            !entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .contains(".part-")
        })
    }

    #[test]
    fn generate_token_is_hex_unique_and_64_chars() {
        let a = generate_token().expect("generate");
        let b = generate_token().expect("generate");
        assert_eq!(a.len(), 64);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a, b, "two tokens must differ");
    }

    #[test]
    fn sanitize_filename_accepts_ordinary_names() {
        for ok in ["a.txt", "data-2026.tar.gz", "my file (v2).csv", "a+b"] {
            assert_eq!(
                sanitize_filename(ok).expect(ok),
                ok,
                "{ok} must be accepted unchanged"
            );
        }
    }

    #[test]
    fn sanitize_filename_rejects_traversal_and_separators() {
        for bad in ["..", "../x", "a/..", "a/b", "a\\b", "/etc/passwd"] {
            assert!(sanitize_filename(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn sanitize_filename_rejects_dotfiles() {
        // The write side must not create dotfiles either (keeps the `.part`
        // temp namespace collision-free).
        for bad in [".env", ".", "..", "..hidden", ".part"] {
            assert!(sanitize_filename(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn sanitize_filename_rejects_windows_hostile_names() {
        for bad in ["con", "NUL", "Com1.txt", "lpt9", "aux", "name.", "name "] {
            assert!(sanitize_filename(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn sanitize_filename_rejects_colons() {
        for bad in ["a:b", "2026-09-19T10:30:00.log", ":"] {
            assert!(sanitize_filename(bad).is_err(), "{bad} must be rejected");
        }
        let err = sanitize_filename("a:b").expect_err("colons must be rejected");
        assert!(err.contains("colons"), "the 400 must name the rule: {err}");
    }

    #[test]
    fn sanitize_filename_rejects_control_chars_and_oversize() {
        assert!(sanitize_filename("a\nb").is_err(), "control chars rejected");
        let long = "a".repeat(MAX_NAME_BYTES + 1);
        assert!(
            sanitize_filename(&long).is_err(),
            "over-long names rejected"
        );
        assert_eq!(
            sanitize_filename(&"a".repeat(MAX_NAME_BYTES)).expect("at the limit is ok"),
            "a".repeat(MAX_NAME_BYTES)
        );
    }

    #[tokio::test]
    async fn upload_with_a_slash_containing_token_succeeds_without_leaking_into_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let token = "ab/cd+ef=123456";
        let store = DropStore::open(tmp.path(), token.to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store");
        let temp = store.peek_temp_path("payload.txt");
        let temp_name = temp
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        assert!(
            temp_name.starts_with('.'),
            "temp must be a dotfile: {temp_name}"
        );
        let suffix = temp_name.rsplit('-').next().expect("part suffix");
        assert_eq!(suffix.len(), 8, "suffix stays eight chars: {temp_name}");
        assert!(
            suffix.chars().all(|c| c.is_ascii_hexdigit()),
            "suffix must carry no token bytes: {temp_name}"
        );

        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/payload.txt",
                &[("authorization", &format!("Bearer {token}"))],
                b"payload",
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            std::fs::read(store.root.join("payload.txt")).expect("read back"),
            b"payload".to_vec()
        );
        assert!(
            !temp.exists(),
            "the upload's temp must be consumed: {}",
            temp.display()
        );

        let names: Vec<String> = std::fs::read_dir(&store.root)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["payload.txt"]);
    }

    #[tokio::test]
    async fn concurrent_uploads_to_the_same_name_use_distinct_temps_and_one_wins() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let first = store.temp_path("shared.txt");
        let second = store.temp_path("shared.txt");
        assert_ne!(first, second, "each in-flight upload needs its own temp");

        let app = router(store.clone());
        let (a, b) = tokio::join!(
            app.clone()
                .oneshot(req("POST", "/shared.txt?token=tok-abc123", &[], b"from-a",)),
            app.clone()
                .oneshot(req("POST", "/shared.txt?token=tok-abc123", &[], b"from-b",)),
        );
        let a = a.expect("oneshot a");
        let b = b.expect("oneshot b");
        let mut codes = [a.status().as_u16(), b.status().as_u16()];
        codes.sort_unstable();
        assert_eq!(
            codes,
            [StatusCode::CREATED.as_u16(), StatusCode::CONFLICT.as_u16()],
            "one upload wins, the other conflicts — neither may 500 or clobber"
        );

        let stored = std::fs::read(store.root.join("shared.txt")).expect("read back");
        assert!(
            stored == b"from-a" || stored == b"from-b",
            "exactly one intact winner: {stored:?}"
        );
        for entry in std::fs::read_dir(&store.root).expect("read dir") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(!name.contains(".part-"), "no temp may survive: {name}");
        }
    }

    #[tokio::test]
    async fn a_short_token_never_appears_in_any_generated_filename() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = DropStore::open(tmp.path(), "tok".to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store");
        let temp = store.peek_temp_path("data.bin");
        let temp_name = temp
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        assert!(
            temp_name.contains(".part-"),
            "temp must keep the part marker: {temp_name}"
        );
        assert!(
            !temp_name.contains("tok"),
            "short token leaked into {temp_name}"
        );

        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/data.bin",
                &[("authorization", "Bearer tok")],
                b"x",
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(!temp.exists(), "publish must consume the temp file");

        for entry in std::fs::read_dir(&store.root).expect("read dir") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(!name.contains("tok"), "short token leaked into {name}");
        }
    }

    #[test]
    fn temp_names_for_maximal_names_stay_within_name_max() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = DropStore::open(tmp.path(), "tok-abc123".to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store");
        let max_ascii = "a".repeat(MAX_NAME_BYTES);
        let max_multibyte = "é".repeat(MAX_NAME_BYTES / 2);
        assert_eq!(max_multibyte.len(), MAX_NAME_BYTES, "byte budget met");
        for name in [max_ascii, max_multibyte] {
            assert!(
                sanitize_filename(&name).is_ok(),
                "a name at the budget must be accepted"
            );
            let file_name = store
                .temp_path(&name)
                .file_name()
                .expect("file name")
                .to_string_lossy()
                .into_owned();
            assert!(
                file_name.len() <= 255,
                "temp name must fit NAME_MAX: {} bytes for a {}-byte name",
                file_name.len(),
                name.len()
            );
        }
    }

    #[test]
    fn tokens_match_is_exact_never_length_leaky_and_empty_matches_nothing() {
        assert!(tokens_match("aaaa", "aaaa"));
        assert!(!tokens_match("aaab", "aaaa"));
        assert!(!tokens_match("aaa", "aaaa"));
        assert!(!tokens_match("", "aaaa"));
        assert!(!tokens_match("aaaa", ""));
        assert!(!tokens_match("", ""), "empty vs empty must match nothing");
    }

    #[test]
    fn token_file_round_trips_and_is_private() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = store_token(tmp.path(), "deadbeef").expect("store");
        assert_eq!(path, tmp.path().join(TOKEN_FILENAME));
        let read = read_token(tmp.path()).expect("read").expect("present");
        assert_eq!(read, "deadbeef");
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "token file must be owner-only");
        }
    }

    #[test]
    fn read_token_reports_missing_not_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            read_token(tmp.path()).expect("read"),
            None,
            "no token file is None, not Err"
        );
    }

    #[test]
    fn read_token_is_bounded_against_a_stray_huge_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let huge = "x".repeat(TOKEN_READ_BOUND as usize + 1);
        std::fs::write(tmp.path().join(TOKEN_FILENAME), &huge).expect("plant huge token");
        assert!(
            read_token(tmp.path()).is_err(),
            "an over-bound token file must Err, not read"
        );
    }

    #[tokio::test]
    async fn upload_with_bearer_token_stores_and_get_serves_back() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        let resp = app
            .oneshot(req(
                "POST",
                "/hello.txt",
                &[("authorization", "Bearer tok-abc123")],
                b"hello world",
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = router(store.clone())
            .oneshot(req("GET", "/hello.txt", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_of(resp).await, b"hello world".to_vec());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.root.join("hello.txt"))
                .expect("stored file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "stored uploads must be owner-only");
        }
    }

    #[tokio::test]
    async fn bearer_scheme_matches_case_insensitively_per_rfc_7235() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/lower.txt",
                &[("authorization", "bearer tok-abc123")],
                b"lo",
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            std::fs::read(store.root.join("lower.txt")).expect("read back"),
            b"lo".to_vec()
        );
        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/nope.txt",
                &[("authorization", "BEARER TOK-ABC123")],
                b"lo",
            ))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "the credentials stay case-sensitive"
        );
    }

    #[tokio::test]
    async fn token_via_query_param_works_and_filename_query_names_the_file() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let resp = router(store.clone())
            .oneshot(req(
                "PUT",
                "/?token=tok-abc123&filename=via-query.txt",
                &[],
                b"q",
            ))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::CREATED,
            "?token= must authenticate: {resp:?}"
        );
        assert!(
            std::fs::read(store.root.join("via-query.txt"))
                .map(|b| b == b"q")
                .unwrap_or(false)
        );
    }

    #[tokio::test]
    async fn mutating_without_token_is_401_but_get_stays_public() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            let resp = app
                .clone()
                .oneshot(req(method, "/x.txt", &[], b"nope"))
                .await
                .expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{method} without token"
            );
            assert_eq!(
                resp.headers()
                    .get(header::WWW_AUTHENTICATE)
                    .map(|v| v.to_str().expect("ascii")),
                Some("Bearer"),
                "{method} must advertise the auth scheme"
            );
        }
        let big = vec![b'x'; 2000];
        let resp = app
            .oneshot(req("POST", "/flood", &[], &big))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            std::fs::read_dir(store.root.as_path())
                .expect("read dir")
                .count(),
            0,
            "nothing stored"
        );
    }

    #[tokio::test]
    async fn wrong_token_is_401_and_nothing_is_stored() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        for uri in ["/x.txt?token=wrong", "/x.txt"] {
            let resp = app
                .clone()
                .oneshot(req(
                    "POST",
                    uri,
                    &[("authorization", "Bearer tok-wrong")],
                    b"nope",
                ))
                .await
                .expect("oneshot");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
        }
        assert_eq!(
            std::fs::read_dir(store.root.as_path())
                .expect("read dir")
                .count(),
            0,
            "no file may appear for a refused upload"
        );
    }

    #[tokio::test]
    async fn non_upload_methods_with_token_fall_through_to_405() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        app.oneshot(req("POST", "/f.txt?token=tok-abc123", &[], b"x"))
            .await
            .expect("seed upload");
        let resp = router(store.clone())
            .oneshot(req("DELETE", "/f.txt?token=tok-abc123", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(store.root.join("f.txt").exists(), "the file must survive");
    }

    #[tokio::test]
    async fn oversized_chunked_body_is_413_and_stores_nothing() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let big = vec![b'z'; 1025];
        let resp = router(store.clone())
            .oneshot(req("POST", "/flood.bin?token=tok-abc123", &[], &big))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            std::fs::read_dir(store.root.as_path())
                .expect("read dir")
                .count(),
            0,
            "an over-cap upload must not be stored"
        );
    }

    #[tokio::test]
    async fn names_over_the_temp_budget_get_a_precise_400_and_at_the_budget_store() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        let over = "a".repeat(MAX_NAME_BYTES + 1);
        let resp = app
            .clone()
            .oneshot(req("POST", &format!("/{over}?token=tok-abc123"), &[], b"x"))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "an over-budget name must be a precise 400, never a 500"
        );
        let body = String::from_utf8(body_of(resp).await).expect("utf-8 body");
        assert!(
            body.contains("longer than") && body.contains("bytes"),
            "the 400 must name the length rule: {body}"
        );
        assert!(
            !store.root.join(&over).exists() && leaves_no_temp_parts(&store.root),
            "a rejected name must leave no file and no temp"
        );

        let at = "b".repeat(MAX_NAME_BYTES);
        let resp = router(store.clone())
            .oneshot(req("POST", &format!("/{at}?token=tok-abc123"), &[], b"x"))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED, "at-budget name");
        assert!(store.root.join(&at).exists(), "the at-budget name stored");
    }

    #[tokio::test]
    async fn stale_temp_linked_to_the_stored_file_cannot_corrupt_it() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        app.clone()
            .oneshot(req("POST", "/x.txt?token=tok-abc123", &[], b"first"))
            .await
            .expect("first upload");
        let stale = store.peek_temp_path("x.txt");
        std::fs::hard_link(store.root.join("x.txt"), &stale).expect("forge stale temp link");

        let resp = app
            .clone()
            .oneshot(req("POST", "/x.txt?token=tok-abc123", &[], b"second"))
            .await
            .expect("second upload");
        assert_eq!(resp.status(), StatusCode::CONFLICT, "the name still exists");
        assert_eq!(
            std::fs::read(store.root.join("x.txt")).expect("read back"),
            b"first".to_vec(),
            "the 409 must not have written through the stale temp link"
        );
        assert!(
            !stale.exists(),
            "the stale temp must be gone after the publish attempt"
        );

        let resp = app
            .oneshot(req("POST", "/y.txt?token=tok-abc123", &[], b"next"))
            .await
            .expect("follow-up upload");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            std::fs::read(store.root.join("y.txt")).expect("read back"),
            b"next".to_vec(),
        );
    }

    #[tokio::test]
    async fn duplicate_name_is_409_and_the_original_is_untouched() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        app.clone()
            .oneshot(req("POST", "/dup.txt?token=tok-abc123", &[], b"first"))
            .await
            .expect("first upload");
        let resp = app
            .clone()
            .oneshot(req("PUT", "/dup.txt?token=tok-abc123", &[], b"second"))
            .await
            .expect("second upload");
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read(store.root.join("dup.txt")).expect("read back"),
            b"first".to_vec(),
            "the original file must be untouched"
        );
    }

    #[tokio::test]
    async fn second_origin_on_the_same_dir_cannot_overwrite_the_first_ones_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = DropStore::open(tmp.path(), "token-aaaa".to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store a");
        let b = DropStore::open(tmp.path(), "token-bbbb".to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store b");
        let resp = router(a.clone())
            .oneshot(req("POST", "/shared.txt?token=token-aaaa", &[], b"from-a"))
            .await
            .expect("a uploads");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let b_temp = b.peek_temp_path("shared.txt");
        let resp = router(b.clone())
            .oneshot(req("POST", "/shared.txt?token=token-bbbb", &[], b"from-b"))
            .await
            .expect("b uploads same name");
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read(tmp.path().join("shared.txt")).expect("read back"),
            b"from-a".to_vec(),
            "origin A's file must survive origin B's conflicting upload"
        );
        assert!(
            !b_temp.exists(),
            "a conflicted upload must not leave a temp file"
        );
        let resp = router(b)
            .oneshot(req("POST", "/from-b.txt?token=token-bbbb", &[], b"bb"))
            .await
            .expect("b uploads distinct name");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            std::fs::read(tmp.path().join("from-b.txt")).expect("read back"),
            b"bb".to_vec(),
            "origin B stores its own names without interference"
        );
    }

    #[test]
    fn temp_names_are_unique_per_call_and_per_store() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = DropStore::open(
            tmp.path(),
            "shared-token".to_string(),
            1024,
            MAX_TOTAL_STORE,
        )
        .expect("open a");
        let b = DropStore::open(
            tmp.path(),
            "shared-token".to_string(),
            1024,
            MAX_TOTAL_STORE,
        )
        .expect("open b");
        let a_tmp = a.temp_path("x.txt");
        let b_tmp = b.temp_path("x.txt");
        assert_ne!(a_tmp, b_tmp, "two stores must not share a temp path");
        assert_ne!(
            a.temp_path("x.txt"),
            a_tmp,
            "every call must mint a fresh temp"
        );
        let name = a_tmp
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with('.'), "temp must be a dotfile: {name}");
        assert!(
            name.contains(".part-"),
            "temp must keep the part marker: {name}"
        );
    }

    #[tokio::test]
    async fn multibyte_operator_token_uploads_and_temp_names_stay_sane() {
        // The token rides ?token= percent-encoded ON PURPOSE: a Bearer header
        // cannot carry UTF-8 (HeaderValue::to_str rejects it).
        let tmp = tempfile::tempdir().expect("tempdir");
        let token = "鍵🔑日本語";
        let store = DropStore::open(tmp.path(), token.to_string(), 1024, MAX_TOTAL_STORE)
            .expect("open store");
        let temp = store.peek_temp_path("upload.bin");
        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/upload.bin?token=%E9%8D%B5%F0%9F%94%91%E6%97%A5%E6%9C%AC%E8%AA%9E",
                &[],
                b"multibyte",
            ))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::CREATED,
            "a multibyte --token must not break uploads"
        );
        assert_eq!(
            std::fs::read(store.root.join("upload.bin")).expect("read back"),
            b"multibyte".to_vec()
        );
        let file_name = temp
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        assert!(
            file_name.starts_with('.'),
            "temp must stay a dotfile: {file_name}"
        );
        assert!(
            file_name.contains(".part-"),
            "temp must keep the part marker: {file_name}"
        );
        assert!(!temp.exists(), "publish must consume the temp file");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upload_onto_a_preexisting_symlink_is_refused_without_touching_the_target() {
        use std::os::unix::fs::symlink;
        let (tmp, store) = test_store(MAX_TOTAL_STORE);
        let outside = tempfile::tempdir().expect("outside tempdir");
        std::fs::write(outside.path().join("victim"), "ORIGINAL").expect("seed victim");
        symlink(outside.path().join("victim"), store.root.join("link")).expect("symlink");

        let resp = router(store.clone())
            .oneshot(req("POST", "/link?token=tok-abc123", &[], b"EVIL"))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read(outside.path().join("victim")).expect("victim intact"),
            b"ORIGINAL".to_vec(),
            "the symlink target must be untouched"
        );
        drop(tmp);
    }

    #[tokio::test]
    async fn traversal_and_dotfile_names_are_rejected_with_400() {
        // The valid token is ON PURPOSE: auth runs before filename
        // validation, letting these adversarial names reach the sanitizer.
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        let cases = [
            "/%2e%2e%2fescaped.txt",
            "/sub%2Fescaped.txt",
            "/.env",
            "/..%2Fescaped.txt",
            "/x?filename=../escaped.txt",
            "/x?filename=.env",
            "/a/b",
        ];
        for uri in cases {
            let uri = if uri.contains('?') {
                format!("{uri}&token=tok-abc123")
            } else {
                format!("{uri}?token=tok-abc123")
            };
            let resp = app
                .clone()
                .oneshot(req("POST", &uri, &[], b"nope"))
                .await
                .expect("oneshot");
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
        assert_eq!(
            std::fs::read_dir(store.root.as_path())
                .expect("read dir")
                .count(),
            0,
            "no rejected name may leave a file behind"
        );
    }

    #[tokio::test]
    async fn path_and_filename_query_together_is_400() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let resp = router(store)
            .oneshot(req(
                "POST",
                "/path.txt?filename=query.txt&token=tok-abc123",
                &[],
                b"x",
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn total_cap_returns_507_and_counts_preexisting_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("pre-existing.bin"), vec![b'p'; 700]).expect("seed");
        let store =
            DropStore::open(tmp.path(), "tok-abc123".to_string(), 1024, 1000).expect("open store");
        let app = router(store.clone());
        let resp = app
            .clone()
            .oneshot(req(
                "POST",
                "/fits.bin?token=tok-abc123",
                &[],
                &vec![b'f'; 300],
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp = app
            .clone()
            .oneshot(req("POST", "/over.bin?token=tok-abc123", &[], b"x"))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert!(
            !store.root.join("over.bin").exists() && leaves_no_temp_parts(&store.root),
            "a 507 must leave no file and no temp"
        );
    }

    #[tokio::test]
    async fn file_count_cap_returns_a_precise_409_and_stores_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("pre1"), b"a").expect("seed 1");
        std::fs::write(tmp.path().join("pre2"), b"b").expect("seed 2");
        let store = DropStore::open_with_file_cap(
            tmp.path(),
            "tok-abc123".to_string(),
            1024,
            MAX_TOTAL_STORE,
            2,
        )
        .expect("open store");
        let resp = router(store.clone())
            .oneshot(req("POST", "/next.txt?token=tok-abc123", &[], b"x"))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = String::from_utf8(body_of(resp).await).expect("utf-8 body");
        assert!(
            body.contains("file-count") && !body.contains("already exists"),
            "the 409 must name the count rule, not a collision: {body}"
        );
        assert!(
            !store.root.join("next.txt").exists() && leaves_no_temp_parts(&store.root),
            "a refused upload must leave no file and no temp"
        );
    }

    #[tokio::test]
    async fn listing_renders_uploads_escapes_markup_and_hides_dotfiles() {
        let (tmp, store) = test_store(MAX_TOTAL_STORE);
        std::fs::write(tmp.path().join(".secret"), "x").expect("plant dotfile");
        let app = router(store.clone());
        // `<`/`>` are illegal in a request target; the decoded name is
        // `a<b>.txt`.
        app.clone()
            .oneshot(req("POST", "/a%3Cb%3E.txt?token=tok-abc123", &[], b"abc"))
            .await
            .expect("upload angled name");
        app.clone()
            .oneshot(req("POST", "/plain.txt?token=tok-abc123", &[], b"xy"))
            .await
            .expect("upload plain");

        let resp = app
            .oneshot(req("GET", "/", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let html = String::from_utf8(body_of(resp).await).expect("utf-8 html");
        assert!(
            html.contains("&lt;b&gt;.txt"),
            "markup must be escaped: {html}"
        );
        assert!(html.contains("plain.txt"), "{html}");
        assert!(!html.contains(".secret"), "dotfiles must be hidden: {html}");
        assert!(
            !html.contains("tok-abc123"),
            "the real token must never appear: {html}"
        );
        assert!(
            html.contains("&lt;token&gt;"),
            "the hint must carry the placeholder: {html}"
        );
        assert!(
            html.contains("system-ui"),
            "must use the shared page scaffold: {html}"
        );
    }

    #[tokio::test]
    async fn head_root_answers_headers_with_no_body() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let app = router(store.clone());
        let page = {
            let resp = app
                .clone()
                .oneshot(req("GET", "/", &[], b""))
                .await
                .expect("GET /");
            body_of(resp).await
        };
        let resp = app
            .oneshot(req("HEAD", "/", &[], b""))
            .await
            .expect("HEAD /");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            page.len().to_string().as_str(),
            "HEAD must report the GET representation's true length"
        );
        assert!(body_of(resp).await.is_empty());
    }

    #[tokio::test]
    async fn multipart_body_is_stored_as_opaque_capped_bytes() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let body = b"--BOUNDARY\r\ncontent-disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nhi\r\n--BOUNDARY--\r\n";
        let resp = router(store.clone())
            .oneshot(req(
                "POST",
                "/form.bin?token=tok-abc123",
                &[("content-type", "multipart/form-data; boundary=BOUNDARY")],
                body,
            ))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            std::fs::read(store.root.join("form.bin")).expect("stored"),
            body.to_vec(),
            "multipart must be stored byte-for-byte, unparsed"
        );
    }

    #[tokio::test]
    async fn empty_upload_creates_an_empty_file() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        let resp = router(store.clone())
            .oneshot(req("PUT", "/empty.bin?token=tok-abc123", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let stored = std::fs::metadata(store.root.join("empty.bin")).expect("stored");
        assert_eq!(stored.len(), 0);
    }

    #[tokio::test]
    async fn get_side_confinement_matches_the_static_server() {
        #[cfg(unix)]
        use std::os::unix::fs::symlink;
        let (tmp, store) = test_store(MAX_TOTAL_STORE);
        std::fs::write(tmp.path().join(".env"), "SECRET=1").expect("plant dotfile");
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().expect("outside");
            std::fs::write(outside.path().join("secret"), "TOPSECRET").expect("seed");
            symlink(outside.path().join("secret"), store.root.join("leak")).expect("symlink");
        }
        let app = router(store);
        let resp = app
            .clone()
            .oneshot(req("GET", "/.env", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "dotfiles must be denied"
        );
        let resp = app
            .clone()
            .oneshot(req("GET", "/missing.txt", &[], b""))
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        #[cfg(unix)]
        {
            let resp = app
                .oneshot(req("GET", "/leak", &[], b""))
                .await
                .expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "symlink escape must be refused"
            );
        }
    }

    #[tokio::test]
    async fn backslash_paths_are_refused_on_the_get_side() {
        let (_tmp, store) = test_store(MAX_TOTAL_STORE);
        std::fs::create_dir_all(store.root.join("sub").join(".git")).expect("mkdir");
        std::fs::write(store.root.join("sub").join(".env"), "SECRET=1").expect("plant dotfile");
        std::fs::write(
            store.root.join("sub").join(".git").join("config"),
            "GITSECRET",
        )
        .expect("plant config");

        let app = router(store);
        for uri in ["/sub%5C.env", "/sub%5C.git%5Cconfig", "/..%5Cetc%5Cpasswd"] {
            let resp = app
                .clone()
                .oneshot(req("GET", uri, &[], b""))
                .await
                .expect("oneshot");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
            let body = String::from_utf8_lossy(&body_of(resp).await).into_owned();
            assert!(
                !body.contains("SECRET") && !body.contains("GITSECRET"),
                "{uri} must not serve dotfile contents: {body}"
            );
        }
    }

    #[tokio::test]
    async fn origin_serves_over_a_real_socket_and_pre_rejects_declared_oversize() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_tmp, store) = test_store(1 << 20);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind ephemeral loopback listener");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            crate::server::static_server::serve_on(router(store), listener, async {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let mut sock = tokio::net::TcpStream::connect(addr).await.expect("connect");
        sock.write_all(
            b"POST /real.txt HTTP/1.1\r\nhost: smoke\r\nauthorization: Bearer tok-abc123\r\ncontent-length: 5\r\n\r\nhello",
        )
        .await
        .expect("write request");
        let mut buf = vec![0u8; 1024];
        let n = sock.read(&mut buf).await.expect("read response");
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(
            head.starts_with("HTTP/1.1 201 Created"),
            "a stored upload must be answered 201, got: {head}"
        );

        let mut sock = tokio::net::TcpStream::connect(addr).await.expect("connect");
        sock.write_all(
            b"POST /flood.bin HTTP/1.1\r\nhost: smoke\r\nauthorization: Bearer tok-abc123\r\ncontent-length: 99999999\r\n\r\n",
        )
        .await
        .expect("write oversized request");
        let n = sock.read(&mut buf).await.expect("read response");
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(
            head.starts_with("HTTP/1.1 413"),
            "a declared-oversize body must be pre-rejected 413, got: {head}"
        );

        let _ = shutdown_tx.send(());
        let res = server.await.expect("join serve task");
        assert!(res.is_ok(), "serve_on drained without error: {res:?}");
    }
}

#[cfg(all(test, unix))]
mod listing_parity_proptests {
    use super::*;
    use crate::server::static_server::parity_fixtures;
    use proptest::prelude::*;

    fn canonicalize_classified(root: &Path) -> Vec<(String, bool, u64)> {
        let mut entries: Vec<(String, bool, u64)> = Vec::new();
        for entry in std::fs::read_dir(root).expect("read_dir").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let resolved = match std::fs::canonicalize(entry.path()) {
                Ok(target) if target.starts_with(root) => target,
                _ => continue,
            };
            let is_dir = resolved.is_dir();
            let size = if is_dir {
                0
            } else {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            };
            entries.push((name, is_dir, size));
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn dtype_drop_listing_matches_canonicalize_listing(
            seeds in parity_fixtures::seeds(),
        ) {
            let planted = parity_fixtures::plant(&seeds);
            let store = DropStore::open(
                &planted.root,
                "tok-parity".to_string(),
                1 << 20,
                1 << 30,
            )
            .expect("open store");
            prop_assert_eq!(
                render_listing(&store),
                listing_html(&canonicalize_classified(&planted.root))
            );
        }
    }
}
