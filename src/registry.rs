use crate::error::Result;
use crate::fsutil;
use crate::model::{Registry, RemoteTunnel, Service, ServiceKind, TunnelBackendKind};
use crate::state::StateDir;
use anyhow::Context;
use fs2::FileExt;
use std::fs::OpenOptions;
use std::io::Write;

struct RegistryLock(#[allow(dead_code)] std::fs::File);

const MAX_REGISTRY_BYTES: u64 = 16 * 1024 * 1024;

fn read_registry_blob(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_REGISTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

fn acquire_lock(state: &StateDir) -> Result<RegistryLock> {
    let path = state.lock_path();
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    fsutil::apply_private_mode(&mut opts);
    let file = opts
        .open(&path)
        .with_context(|| format!("opening registry lock {}", path.display()))?;
    file.lock_exclusive()
        .with_context(|| format!("locking registry {}", path.display()))?;
    // Remove leftover tmp HERE (under the lock), not on unlocked loads: a
    // read-only command must never delete a writer's in-flight temp.
    let _ = std::fs::remove_file(state.registry_path().with_extension("json.tmp"));
    Ok(RegistryLock(file))
}

fn sync_parent_dir(path: &std::path::Path) {
    let Some(dir) = path.parent() else { return };
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

fn seal_private_file(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

impl Registry {
    /// Load, empty if missing; validates, `.bak` fallback — a botched commit
    /// cannot brick the CLI (tmp cleanup happens under the lock).
    pub fn load(state: &StateDir) -> Result<Registry> {
        let path = state.registry_path();

        if let Some(bytes) = read_registry_blob(&path)
            && !bytes.iter().all(u8::is_ascii_whitespace)
        {
            let parsed = if bytes.len() > MAX_REGISTRY_BYTES as usize {
                Err(anyhow::anyhow!(
                    "blob is larger than the {MAX_REGISTRY_BYTES}-byte safety bound"
                ))
            } else {
                Registry::parse(&bytes)
            };
            seal_private_file(&path);
            return match parsed {
                Ok(reg) => Ok(reg),
                Err(e) => match Self::load_backup(state) {
                    Some(reg) => Ok(reg),
                    None => Err(e)
                        .with_context(|| format!("registry file {} is corrupted", path.display())),
                },
            };
        }

        Ok(Self::load_backup(state).unwrap_or_default())
    }

    fn parse(bytes: &[u8]) -> Result<Registry> {
        let mut reg: Registry = serde_json::from_slice(bytes).context("decoding registry")?;
        reg.validate().context("validating registry")?;
        Ok(reg)
    }

    fn load_backup(state: &StateDir) -> Option<Registry> {
        let bak = state.registry_path().with_extension("json.bak");
        let bytes = read_registry_blob(&bak)?;
        if bytes.len() > MAX_REGISTRY_BYTES as usize || bytes.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let parsed = Registry::parse(&bytes).ok()?;
        seal_private_file(&bak);
        Some(parsed)
    }

    /// Atomic durable persist: 0600 temp + fsync → rename; the previous blob
    /// is promoted to `.bak` only if it parses+validates (known-good point).
    pub fn save(&self, state: &StateDir) -> Result<()> {
        let mut validated = self.clone();
        validated.validate()?;
        let path = state.registry_path();
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_vec(self).context("encoding registry")?;
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            fsutil::apply_private_mode(&mut opts);
            let mut file = opts
                .open(&tmp)
                .with_context(|| format!("writing registry temp file {}", tmp.display()))?;
            file.write_all(&data)
                .with_context(|| format!("writing registry temp file {}", tmp.display()))?;
            file.sync_all()
                .with_context(|| format!("fsyncing registry temp file {}", tmp.display()))?;
        }
        if let Some(prev) = read_registry_blob(&path)
            && prev.len() <= MAX_REGISTRY_BYTES as usize
            && !prev.iter().all(u8::is_ascii_whitespace)
            && Registry::parse(&prev).is_ok()
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            fsutil::apply_private_mode(&mut opts);
            if let Ok(mut file) = opts.open(path.with_extension("json.bak")) {
                let _ = file.write_all(&prev);
            }
            seal_private_file(&path.with_extension("json.bak"));
        }
        std::fs::rename(&tmp, &path)
            .with_context(|| format!("committing registry {}", path.display()))?;
        sync_parent_dir(&path);
        Ok(())
    }

    /// Heal `next_id` past the highest id; reject id 0, duplicate ids/names,
    /// empty names, port 0, and kind/dir inconsistency (hand-edit shapes).
    pub fn validate(&mut self) -> Result<()> {
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        for s in &self.services {
            if s.id == 0 {
                anyhow::bail!("service {:?} has reserved id 0", s.name);
            }
            if !ids.insert(s.id) {
                anyhow::bail!("duplicate service id {}", s.id);
            }
            if s.name.is_empty() {
                anyhow::bail!("service id {} has an empty name", s.id);
            }
            if !names.insert(s.name.as_str()) {
                anyhow::bail!("duplicate service name {:?}", s.name);
            }
            if s.port == 0 {
                anyhow::bail!("service {:?} has reserved port 0", s.name);
            }
            match (s.kind, s.dir.as_ref()) {
                (ServiceKind::Static, None) => {
                    anyhow::bail!("{} service {:?} has no directory", s.kind.as_str(), s.name);
                }
                (ServiceKind::Proxy, Some(_)) => {
                    anyhow::bail!(
                        "{} service {:?} must not carry a directory",
                        s.kind.as_str(),
                        s.name
                    );
                }
                _ => {}
            }
            match s.backend {
                TunnelBackendKind::CloudflareQuick => {
                    if s.cf_tunnel_id.is_some()
                        || s.cf_zone_id.is_some()
                        || s.cf_dns_record_id.is_some()
                    {
                        anyhow::bail!(
                            "service {:?} is a cloudflare-quick service and must not carry Cloudflare tunnel ids",
                            s.name
                        );
                    }
                }
                TunnelBackendKind::CloudflareNamed => {
                    let hostname_ok = s
                        .hostname
                        .as_deref()
                        .is_some_and(crate::config::is_valid_hostname);
                    if !hostname_ok {
                        anyhow::bail!(
                            "service {:?} is a cloudflare-named service without a valid hostname",
                            s.name
                        );
                    }
                    if s.cf_tunnel_id.as_deref().is_none_or(str::is_empty) {
                        anyhow::bail!(
                            "service {:?} is a cloudflare-named service without a tunnel id",
                            s.name
                        );
                    }
                }
                TunnelBackendKind::Sish => {
                    if s.profile.as_deref().is_none_or(str::is_empty) {
                        anyhow::bail!("service {:?} is a sish service without a profile", s.name);
                    }
                    if !s
                        .subdomain
                        .as_deref()
                        .is_some_and(crate::config::is_valid_dns_label)
                    {
                        anyhow::bail!(
                            "service {:?} is a sish service without a valid subdomain",
                            s.name
                        );
                    }
                    if !s
                        .hostname
                        .as_deref()
                        .is_some_and(crate::config::is_valid_hostname)
                    {
                        anyhow::bail!(
                            "service {:?} is a sish service without a valid hostname",
                            s.name
                        );
                    }
                }
                TunnelBackendKind::Frp => {
                    if s.profile.as_deref().is_none_or(str::is_empty) {
                        anyhow::bail!("service {:?} is an frp service without a profile", s.name);
                    }
                    if !s
                        .hostname
                        .as_deref()
                        .is_some_and(crate::config::is_valid_hostname)
                    {
                        anyhow::bail!(
                            "service {:?} is an frp service without a valid hostname",
                            s.name
                        );
                    }
                }
            }
        }
        let mut tunnel_ids = std::collections::HashSet::new();
        for tunnel in &self.tunnels {
            if tunnel.name.is_empty()
                || tunnel.profile.is_empty()
                || tunnel.cf_tunnel_id.is_empty()
                || tunnel.cf_zone_id.is_empty()
            {
                anyhow::bail!("remote tunnel {:?} is missing required fields", tunnel.name);
            }
            if !crate::config::is_valid_hostname(&tunnel.hostname) {
                anyhow::bail!(
                    "remote tunnel {:?} has an invalid hostname {:?}",
                    tunnel.name,
                    tunnel.hostname
                );
            }
            if !tunnel_ids.insert(tunnel.cf_tunnel_id.as_str()) {
                anyhow::bail!("duplicate remote tunnel id {:?}", tunnel.cf_tunnel_id);
            }
        }
        let max_id = self.services.iter().map(|s| s.id).max().unwrap_or(0);
        if self.next_id <= max_id {
            self.next_id = max_id.saturating_add(1);
        }
        Ok(())
    }

    /// Run `f` against a fresh registry snapshot under an exclusive lock, then
    /// persist. Use for every mutation so concurrent writers are serialized.
    pub fn update<R, F>(state: &StateDir, f: F) -> Result<R>
    where
        F: FnOnce(&mut Registry) -> R,
    {
        let _lock = acquire_lock(state)?;
        let mut reg = Registry::load(state)?;
        let result = f(&mut reg);
        reg.validate()?;
        reg.save(state)?;
        Ok(result)
    }

    /// Allocate the next service ID and advance the counter (saturating).
    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Find by numeric ID (all-digit target) or by name — an all-digit
    /// target always resolves as an ID, never as a (numeric) name.
    pub fn find(&self, target: &str) -> Option<&Service> {
        match target.parse::<u64>() {
            Ok(id) => self.services.iter().find(|s| s.id == id),
            Err(_) => self.services.iter().find(|s| s.name == target),
        }
    }

    /// Mutable counterpart of [`Registry::find`].
    pub fn find_mut(&mut self, target: &str) -> Option<&mut Service> {
        match target.parse::<u64>() {
            Ok(id) => self.services.iter_mut().find(|s| s.id == id),
            Err(_) => self.services.iter_mut().find(|s| s.name == target),
        }
    }

    /// Remove and return the service with the given ID, if present.
    pub fn remove(&mut self, id: u64) -> Option<Service> {
        self.services
            .iter()
            .position(|s| s.id == id)
            .map(|i| self.services.remove(i))
    }

    pub fn upsert_remote_tunnel(&mut self, tunnel: RemoteTunnel) {
        self.tunnels
            .retain(|existing| existing.cf_tunnel_id != tunnel.cf_tunnel_id);
        self.tunnels.push(tunnel);
    }

    /// True if a service with this name is already registered.
    pub fn name_exists(&self, name: &str) -> bool {
        self.services.iter().any(|s| s.name == name)
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{Registry, RemoteTunnel, Service, ServiceKind, TunnelBackendKind};
    use std::path::PathBuf;

    fn dummy_service(id: u64, name: &str) -> Service {
        Service {
            id,
            name: name.to_string(),
            kind: ServiceKind::Static,
            dir: Some(PathBuf::from("/tmp/dir")),
            port: 1234,
            local_url: "http://127.0.0.1:1234".to_string(),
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

    fn dummy_proxy_service(id: u64, name: &str) -> Service {
        Service {
            kind: ServiceKind::Proxy,
            dir: None,
            ..dummy_service(id, name)
        }
    }

    #[test]
    fn find_by_numeric_id() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "alpha"));
        reg.services.push(dummy_service(2, "beta"));
        let found = reg.find("2").expect("id 2 should resolve");
        assert_eq!(found.id, 2);
        assert_eq!(found.name, "beta");
    }

    #[test]
    fn find_by_name() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "alpha"));
        reg.services.push(dummy_service(2, "beta"));
        let found = reg.find("alpha").expect("name alpha should resolve");
        assert_eq!(found.id, 1);
        assert_eq!(found.name, "alpha");
    }

    #[test]
    fn find_all_digit_target_matches_id_not_name() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "111"));
        reg.services.push(dummy_service(42, "real"));
        let found = reg.find("1").expect("id 1 should resolve");
        assert_eq!(found.id, 1);
        assert_eq!(found.name, "111");
        let found = reg.find("42").expect("id 42 should resolve");
        assert_eq!(found.id, 42);
        assert_eq!(found.name, "real");
        assert!(reg.find("111").is_none());
    }

    #[test]
    fn find_mut_updates_service() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "alpha"));
        {
            let s = reg.find_mut("1").expect("id 1 should resolve mutably");
            s.port = 9999;
        }
        assert_eq!(reg.services[0].port, 9999);
        {
            let s = reg.find_mut("alpha").expect("name should resolve mutably");
            s.worker_pid = 7;
        }
        assert_eq!(reg.services[0].worker_pid, 7);
    }

    #[test]
    fn allocate_id_sequence_from_default() {
        let mut reg = Registry::default();
        assert_eq!(reg.allocate_id(), 1);
        assert_eq!(reg.allocate_id(), 2);
        assert_eq!(reg.allocate_id(), 3);
        assert_eq!(reg.next_id, 4);
    }

    #[test]
    fn allocate_id_respects_non_default_next_id() {
        let mut reg = Registry {
            next_id: 100,
            services: Vec::new(),
            tunnels: Vec::new(),
        };
        assert_eq!(reg.allocate_id(), 100);
        assert_eq!(reg.allocate_id(), 101);
        assert_eq!(reg.next_id, 102);
    }

    #[test]
    fn remove_returns_and_drops_service() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "alpha"));
        reg.services.push(dummy_service(2, "beta"));
        let removed = reg.remove(1).expect("id 1 should be removed");
        assert_eq!(removed.id, 1);
        assert_eq!(removed.name, "alpha");
        assert_eq!(reg.services.len(), 1);
        assert_eq!(reg.services[0].id, 2);
        assert!(reg.remove(1).is_none());
        assert!(reg.remove(99).is_none());
    }

    #[test]
    fn name_exists() {
        let mut reg = Registry::default();
        reg.services.push(dummy_service(1, "alpha"));
        assert!(reg.name_exists("alpha"));
        assert!(!reg.name_exists("beta"));
        assert!(!reg.name_exists("1"));
    }

    #[test]
    fn flock_serializes_concurrent_writers() {
        use crate::state::StateDir;
        use std::sync::Arc;
        use std::thread;

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure state dir");
        Registry::default().save(&state).expect("seed save");

        let n_threads = 8;
        let per_thread = 5;
        let state = Arc::new(state);
        let mut handles = Vec::new();
        for _ in 0..n_threads {
            let state = state.clone();
            handles.push(thread::spawn(move || {
                let mut ids = Vec::new();
                for _ in 0..per_thread {
                    let id = Registry::update(&state, |reg| {
                        let id = reg.allocate_id();
                        reg.services.push(dummy_service(id, &format!("svc-{id}")));
                        id
                    })
                    .expect("update under lock");
                    ids.push(id);
                }
                ids
            }));
        }
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }

        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len(), "duplicate ids allocated: {all:?}");
        assert_eq!(all.len(), n_threads * per_thread);

        let reg = Registry::load(&state).expect("final load");
        assert_eq!(reg.services.len(), n_threads * per_thread);
        assert_eq!(reg.next_id, (n_threads * per_thread + 1) as u64);
    }

    #[test]
    fn load_does_not_remove_orphan_tmp() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");
        Registry::default().save(&state).expect("seed");
        let tmp_path = state.registry_path().with_extension("json.tmp");
        std::fs::write(&tmp_path, b"partial").expect("write tmp");
        let _ = Registry::load(&state).expect("load");
        assert!(
            tmp_path.exists(),
            "unlocked load must not delete an in-flight tmp"
        );
    }

    #[test]
    fn validate_rejects_duplicate_ids_and_heals_next_id() {
        let mut reg = Registry {
            next_id: 1,
            services: vec![dummy_service(5, "a"), dummy_service(5, "dup")],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err(), "duplicate id must be rejected");

        let mut reg = Registry {
            next_id: 1,
            services: vec![dummy_service(7, "a")],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_ok());
        assert_eq!(
            reg.next_id, 8,
            "next_id healed past the highest existing id"
        );
    }

    #[test]
    fn validate_rejects_static_without_dir() {
        let mut s = dummy_service(1, "a");
        s.dir = None;
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(
            reg.validate().is_err(),
            "static without dir must be rejected"
        );
    }

    #[test]
    fn validate_rejects_proxy_with_dir() {
        let mut s = dummy_proxy_service(1, "a");
        s.dir = Some(PathBuf::from("/tmp/dir"));
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err(), "proxy with dir must be rejected");
    }

    #[test]
    fn validate_accepts_proxy_without_dir() {
        let mut reg = Registry {
            next_id: 2,
            services: vec![dummy_proxy_service(1, "a")],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_ok(), "proxy without dir is consistent");
    }

    #[test]
    fn validate_rejects_cloudflare_ids_on_a_quick_service() {
        let mut s = dummy_service(1, "a");
        s.cf_tunnel_id = Some("tid".to_string());
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err());
    }

    #[test]
    fn validate_requires_hostname_and_tunnel_id_for_named() {
        let mut s = dummy_service(1, "a");
        s.backend = TunnelBackendKind::CloudflareNamed;
        let mut reg = Registry {
            next_id: 2,
            services: vec![s.clone()],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err(), "named without hostname must fail");
        s.hostname = Some("app.example.com".to_string());
        let mut reg = Registry {
            next_id: 2,
            services: vec![s.clone()],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err(), "named without tunnel id must fail");
        s.cf_tunnel_id = Some("tid".to_string());
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_ok());
    }

    #[test]
    fn validate_requires_profile_subdomain_and_hostname_for_sish() {
        let mut s = dummy_service(1, "a");
        s.backend = TunnelBackendKind::Sish;
        let mut reg = Registry {
            next_id: 2,
            services: vec![s.clone()],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err());
        s.profile = Some("home".to_string());
        s.subdomain = Some("api".to_string());
        s.hostname = Some("api.t.example.com".to_string());
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_ok());
    }

    #[test]
    fn validate_requires_profile_and_hostname_for_frp() {
        let mut s = dummy_service(1, "a");
        s.backend = TunnelBackendKind::Frp;
        let mut reg = Registry {
            next_id: 2,
            services: vec![s.clone()],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err());
        s.profile = Some("frd".to_string());
        s.hostname = Some("go.example.com".to_string());
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_proxy_on_reserved_port() {
        let mut s = dummy_proxy_service(1, "a");
        s.port = 0;
        let mut reg = Registry {
            next_id: 2,
            services: vec![s],
            tunnels: Vec::new(),
        };
        assert!(reg.validate().is_err(), "proxy on port 0 must be rejected");
    }

    #[test]
    fn parse_accepts_legacy_registry_without_kind() {
        let json = r#"{
                "next_id": 2,
                "services": [
                    {
                        "id": 1,
                        "name": "legacy",
                        "dir": "/tmp/legacy",
                        "port": 8080,
                        "local_url": "http://127.0.0.1:8080",
                        "public_url": null,
                        "worker_pid": 0,
                        "tunnel_pid": null,
                        "created_at": "2026-07-21T00:00:00Z",
                        "state_dir": "/tmp/legacy-state",
                        "foreground": false
                    }
                ]
            }"#;
        let reg = Registry::parse(json.as_bytes()).expect("legacy registry must parse");
        assert_eq!(reg.services.len(), 1);
        assert_eq!(reg.services[0].kind, ServiceKind::Static);
        assert_eq!(reg.services[0].dir, Some(PathBuf::from("/tmp/legacy")));
    }

    #[test]
    fn parse_rejects_proxy_entry_with_dir() {
        let json = r#"{
                "next_id": 2,
                "services": [
                    {
                        "id": 1,
                        "name": "broken",
                        "kind": "proxy",
                        "dir": "/tmp/leftover",
                        "port": 3000,
                        "local_url": "http://127.0.0.1:3000",
                        "public_url": null,
                        "worker_pid": 0,
                        "tunnel_pid": null,
                        "created_at": "2026-07-21T00:00:00Z",
                        "state_dir": "/tmp/state",
                        "foreground": false
                    }
                ]
            }"#;
        assert!(Registry::parse(json.as_bytes()).is_err());
    }

    fn fully_populated_service() -> Service {
        Service {
            id: 42,
            name: "blog".to_string(),
            kind: ServiceKind::Static,
            dir: Some(PathBuf::from("/srv/blog")),
            port: 8080,
            local_url: "http://127.0.0.1:8080".to_string(),
            public_url: Some("https://blog.trycloudflare.com".to_string()),
            worker_pid: 4242,
            tunnel_pid: Some(5353),
            command_pid: None,
            static_flags: Default::default(),
            created_at: std::time::SystemTime::UNIX_EPOCH.into(),
            state_dir: PathBuf::from("/srv/ft-state/services/blog"),
            foreground: true,
            backend: Default::default(),
            profile: None,
            hostname: None,
            subdomain: None,
            cf_tunnel_id: None,
            cf_zone_id: None,
            cf_dns_record_id: None,
        }
    }

    #[test]
    fn save_load_preserves_all_fields() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");

        let original = Registry {
            next_id: 43,
            services: vec![fully_populated_service()],
            tunnels: Vec::new(),
        };
        original.save(&state).expect("save");

        let reloaded = Registry::load(&state).expect("load");
        assert_eq!(
            reloaded, original,
            "registry must round-trip field-for-field"
        );
    }

    #[test]
    fn save_load_preserves_proxy_service() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");

        let original = Registry {
            next_id: 43,
            services: vec![Service {
                id: 42,
                name: "dev".to_string(),
                kind: ServiceKind::Proxy,
                dir: None,
                port: 3000,
                local_url: "http://127.0.0.1:3000".to_string(),
                public_url: Some("https://dev.trycloudflare.com".to_string()),
                worker_pid: 4242,
                tunnel_pid: Some(5353),
                command_pid: None,
                static_flags: Default::default(),
                created_at: std::time::SystemTime::UNIX_EPOCH.into(),
                state_dir: PathBuf::from("/srv/ft-state/services/dev"),
                foreground: false,
                backend: Default::default(),
                profile: None,
                hostname: None,
                subdomain: None,
                cf_tunnel_id: None,
                cf_zone_id: None,
                cf_dns_record_id: None,
            }],
            tunnels: Vec::new(),
        };
        original.save(&state).expect("save");

        let reloaded = Registry::load(&state).expect("load");
        assert_eq!(
            reloaded, original,
            "proxy registry must round-trip field-for-field"
        );
    }

    #[test]
    fn save_promotes_the_previous_blob_to_an_owner_only_bak() {
        #[cfg(unix)]
        {
            use crate::state::StateDir;
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().expect("tempdir");
            let state = StateDir::new_at(tmp.path().join("ft-state"));
            state.ensure().expect("ensure");

            let first = Registry {
                next_id: 43,
                services: vec![fully_populated_service()],
                tunnels: Vec::new(),
            };
            first.save(&state).expect("first save");
            let second = Registry {
                next_id: 44,
                services: Vec::new(),
                tunnels: Vec::new(),
            };
            second
                .save(&state)
                .expect("second save promotes the first blob");

            let bak = state.registry_path().with_extension("json.bak");
            let mode = std::fs::metadata(&bak)
                .expect("a valid previous blob must have been promoted")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the .bak must be owner-only");

            std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o644))
                .expect("widen the .bak to a legacy mode");
            Registry::default()
                .save(&state)
                .expect("third save re-promotes the second blob");
            let mode = std::fs::metadata(&bak)
                .expect("the .bak must still exist")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "a legacy 0644 .bak must be re-sealed");
        }
    }

    #[test]
    fn load_falls_back_to_backup_when_live_corrupt() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");

        // next_id must exceed the top service id or validate() would heal
        // it and the round-trip assert would fail.
        let good = Registry {
            next_id: 43,
            services: vec![fully_populated_service()],
            tunnels: Vec::new(),
        };
        good.save(&state).expect("seed save");
        let live = state.registry_path();
        let bak = live.with_extension("json.bak");
        std::fs::copy(&live, &bak).expect("seed backup");

        std::fs::write(&live, b"{ this is not json").expect("corrupt live");

        let loaded = Registry::load(&state).expect("must recover from backup");
        assert_eq!(loaded, good, "load must serve the backup's contents");
    }

    #[test]
    fn load_returns_err_when_both_live_and_backup_corrupt() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");

        let live = state.registry_path();
        let bak = live.with_extension("json.bak");
        // Both present but unparseable — not empty/whitespace, so load() treats
        // them as "present and corrupt" rather than "missing".
        std::fs::write(&live, b"@@garbage@@").expect("corrupt live");
        std::fs::write(&bak, b"@@garbage@@").expect("corrupt backup");

        let res = Registry::load(&state);
        assert!(
            res.is_err(),
            "both-corrupt must error, not silently default"
        );
    }

    #[test]
    fn load_treats_oversized_registry_as_corruption() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");
        std::fs::write(
            state.registry_path(),
            vec![b'x'; super::MAX_REGISTRY_BYTES as usize + 1],
        )
        .expect("oversized live");
        let res = Registry::load(&state);
        assert!(
            res.is_err(),
            "oversized live file with no backup must error, not default"
        );
    }

    #[test]
    fn registry_bound_refuses_oversized_live_and_backup_at_both_edges() {
        use crate::state::StateDir;
        let bound = super::MAX_REGISTRY_BYTES as usize;
        let mut reg = Registry {
            next_id: 2,
            services: vec![dummy_service(1, "x")],
            tunnels: Vec::new(),
        };
        let base = serde_json::to_vec(&reg).expect("serialize base");
        let name = "p".repeat(1 + (bound - base.len()));
        reg.services[0].name = name.clone();
        let at_bound = serde_json::to_vec(&reg).expect("serialize padded registry");
        assert_eq!(at_bound.len(), bound);
        let mut past_bound = at_bound.clone();
        past_bound.push(b' ');

        let state_with = |live: &[u8], bak: Option<&[u8]>| -> (tempfile::TempDir, StateDir) {
            let tmp = tempfile::tempdir().expect("tempdir");
            let state = StateDir::new_at(tmp.path().join("ft-state"));
            state.ensure().expect("ensure");
            std::fs::write(state.registry_path(), live).expect("write live");
            if let Some(bak) = bak {
                std::fs::write(state.registry_path().with_extension("json.bak"), bak)
                    .expect("write backup");
            }
            (tmp, state)
        };

        let (_keep_a, state) = state_with(&at_bound, None);
        let reg = Registry::load(&state).expect("an exact-bound registry must load");
        assert!(
            reg.name_exists(&name),
            "the padded service must be visible at the bound"
        );

        let (_keep_b, state) = state_with(&past_bound, None);
        let err = Registry::load(&state)
            .expect_err("one byte past the bound must be corruption, not a load");
        assert!(
            format!("{err:#}").contains("corrupted"),
            "the refusal must name corruption: {err:#}"
        );

        let (_keep_c, state) = state_with(b"{ this is not json", Some(&past_bound));
        let err = Registry::load(&state)
            .expect_err("an oversized backup must be refused, never served over corrupt live");
        assert!(
            format!("{err:#}").contains("corrupted"),
            "the refusal must name corruption: {err:#}"
        );

        let (_keep_d, state) = state_with(b"{ this is not json", Some(&at_bound));
        let reg = Registry::load(&state)
            .expect("an exact-bound backup must recover the corrupt live file");
        assert!(
            reg.name_exists(&name),
            "the backup's service must be served at the bound"
        );
    }

    #[test]
    fn load_accepts_a_valid_registry_of_about_two_mebibytes() {
        use crate::state::StateDir;
        let target = 2 * 1024 * 1024;
        let mut reg = Registry {
            next_id: 2,
            services: vec![dummy_service(1, "x")],
            tunnels: Vec::new(),
        };
        let base = serde_json::to_vec(&reg).expect("serialize base");
        let name = "p".repeat(1 + (target - base.len()));
        reg.services[0].name = name.clone();
        let blob = serde_json::to_vec(&reg).expect("serialize padded registry");
        assert!(blob.len() > 1024 * 1024 && blob.len() < 16 * 1024 * 1024);
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");
        std::fs::write(state.registry_path(), &blob).expect("write live registry");
        let loaded = Registry::load(&state).expect("a valid two-mebibyte registry must load");
        assert!(loaded.name_exists(&name));
        assert_eq!(loaded.services.len(), 1);
        assert_eq!(loaded.services[0].name, name);
    }

    fn remote_tunnel(tunnel_id: &str) -> RemoteTunnel {
        RemoteTunnel {
            name: "named-svc".to_string(),
            profile: "work".to_string(),
            hostname: "app.example.com".to_string(),
            cf_tunnel_id: tunnel_id.to_string(),
            cf_zone_id: "zone1".to_string(),
            cf_dns_record_id: Some("dns-1".to_string()),
        }
    }

    #[test]
    fn validate_rejects_invalid_remote_tunnel_ledger_entries() {
        let mut reg = Registry::default();
        reg.tunnels.push(remote_tunnel("tid-1"));
        assert!(reg.validate().is_ok());

        let mut duplicate = reg.clone();
        let mut second = remote_tunnel("tid-1");
        second.name = "other".to_string();
        duplicate.tunnels.push(second);
        assert!(
            duplicate.validate().is_err(),
            "duplicate tunnel id must fail"
        );

        let mut bad_host = Registry::default();
        let mut tunnel = remote_tunnel("tid-2");
        tunnel.hostname = "not a host".to_string();
        bad_host.tunnels.push(tunnel);
        assert!(bad_host.validate().is_err(), "invalid hostname must fail");

        let mut missing = Registry::default();
        let mut tunnel = remote_tunnel("tid-3");
        tunnel.profile = String::new();
        missing.tunnels.push(tunnel);
        assert!(missing.validate().is_err(), "empty profile must fail");
    }

    #[test]
    fn update_refuses_an_invalid_mutation_without_writing_to_disk() {
        use crate::state::StateDir;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new_at(tmp.path().join("ft-state"));
        state.ensure().expect("ensure");
        Registry::default().save(&state).expect("seed");
        let before = std::fs::read(state.registry_path()).expect("read seed");

        let result = Registry::update(&state, |reg| {
            let mut svc = dummy_service(9, "bad-frp");
            svc.backend = TunnelBackendKind::Frp;
            svc.profile = Some("frd".to_string());
            svc.hostname = None;
            reg.services.push(svc);
        });
        assert!(result.is_err(), "invalid mutation must be refused");

        let after = std::fs::read(state.registry_path()).expect("read after");
        assert_eq!(after, before, "refused mutation must not reach disk");
        assert!(Registry::load(&state).expect("load").services.is_empty());
    }

    #[test]
    fn upsert_remote_tunnel_keeps_two_same_name_rows_with_different_ids() {
        let mut reg = Registry::default();
        reg.upsert_remote_tunnel(remote_tunnel("tid-1"));
        let mut second = remote_tunnel("tid-2");
        second.hostname = "b.example.com".to_string();
        second.cf_dns_record_id = Some("dns-2".to_string());
        reg.upsert_remote_tunnel(second);
        let ids: Vec<&str> = reg
            .tunnels
            .iter()
            .map(|tunnel| tunnel.cf_tunnel_id.as_str())
            .collect();
        assert_eq!(ids, ["tid-1", "tid-2"]);
        assert!(reg.tunnels.iter().all(|tunnel| tunnel.name == "named-svc"));
        assert_eq!(reg.tunnels[0].hostname, "app.example.com");
        assert_eq!(reg.tunnels[1].hostname, "b.example.com");
        assert!(reg.validate().is_ok(), "same-name rows must validate");
    }

    #[test]
    fn upsert_remote_tunnel_replaces_only_the_row_with_the_same_id() {
        let mut reg = Registry::default();
        reg.upsert_remote_tunnel(remote_tunnel("tid-1"));
        let mut second = remote_tunnel("tid-2");
        second.hostname = "b.example.com".to_string();
        second.cf_dns_record_id = Some("dns-2".to_string());
        reg.upsert_remote_tunnel(second);
        let mut other = remote_tunnel("tid-3");
        other.name = "other-svc".to_string();
        other.hostname = "c.example.com".to_string();
        reg.upsert_remote_tunnel(other);
        let mut replacement = remote_tunnel("tid-1");
        replacement.hostname = "a2.example.com".to_string();
        replacement.cf_dns_record_id = Some("dns-9".to_string());
        reg.upsert_remote_tunnel(replacement);
        assert_eq!(reg.tunnels.len(), 3);
        let tid1 = reg
            .tunnels
            .iter()
            .find(|tunnel| tunnel.cf_tunnel_id == "tid-1")
            .expect("tid-1 row");
        assert_eq!(tid1.hostname, "a2.example.com");
        assert_eq!(tid1.cf_dns_record_id.as_deref(), Some("dns-9"));
        let tid2 = reg
            .tunnels
            .iter()
            .find(|tunnel| tunnel.cf_tunnel_id == "tid-2")
            .expect("tid-2 row must be preserved");
        assert_eq!(tid2.hostname, "b.example.com");
        assert_eq!(tid2.cf_dns_record_id.as_deref(), Some("dns-2"));
        let tid3 = reg
            .tunnels
            .iter()
            .find(|tunnel| tunnel.cf_tunnel_id == "tid-3")
            .expect("tid-3 row must be preserved");
        assert_eq!(tid3.name, "other-svc");
    }
}
