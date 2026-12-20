//! trust bundle 消费：验签、按 service 白名单过滤、构建分发信任根（`reqwest::Client`）。
//!
//! 来源优先级：显式 `distribution.ca_file` > bundle 匹配锚 > 系统根。
//! 验签公钥：`[trust].trust_bundle_public_key_file` → 默认
//! `identity/trust/trust-bundle-signing.pub` → 旧 `cred.toml [verify].issuer_public_key_file`。

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Context;
use serde::Serialize;
use wist_auth::signing::{self, VerifierKey};
use wist_auth::trust_bundle::{
    BundleAnchor, IssuerKeySet, IssuerRootState, KeyPurpose, KeyStatus, TrustBundle,
    issuer_root_state_path, keyset_root_keys, timestamp_expired, verify_bundle_with_keysets,
};

use crate::config::{Config, TrustConfig};

#[derive(Debug, Clone, Serialize)]
pub struct TrustStatus {
    pub bundle_file: Option<String>,
    /// `disabled` | `not_found` | `loaded` | `invalid`
    pub state: String,
    pub revision: Option<u64>,
    pub generated_at: Option<String>,
    pub anchors_total: usize,
    pub anchors_matched: usize,
    pub anchors_expired: usize,
    pub skipped_service: usize,
    pub services: Vec<String>,
    pub key_source: Option<String>,
    pub root_pin: bool,
    pub last_error: Option<String>,
}

impl TrustStatus {
    fn empty(config: &TrustConfig) -> Self {
        Self {
            bundle_file: config
                .bundle_file
                .as_ref()
                .map(|path| path.display().to_string()),
            state: "disabled".to_string(),
            revision: None,
            generated_at: None,
            anchors_total: 0,
            anchors_matched: 0,
            anchors_expired: 0,
            skipped_service: 0,
            services: config.services.clone(),
            key_source: None,
            root_pin: false,
            last_error: None,
        }
    }
}

pub struct ResolvedKeys {
    pub keys: Vec<VerifierKey>,
    pub source: String,
}

/// 解析 trust bundle 验签公钥。`[trust].bundle_file` 配了但找不到任何公钥 → 启动期报错。
pub fn resolve_verifier_keys(config: &Config) -> Result<Option<ResolvedKeys>, String> {
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    if let Some(path) = &config.trust.trust_bundle_public_key_file {
        candidates.push((path.clone(), "config".to_string()));
    } else {
        candidates.push((
            config.trust.default_public_key_file.clone(),
            "default".to_string(),
        ));
        if let Some(legacy) = legacy_key_path(config) {
            candidates.push((legacy, "legacy".to_string()));
        }
    }
    let mut looked: Vec<String> = Vec::new();
    for (path, source) in candidates {
        let label = format!("{source}:{}", path.display());
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                if source == "legacy" {
                    log::info!("trust: legacy path used: {label}");
                }
                let keys = signing::parse_verifier_keys(&text).map_err(|err| {
                    format!("read trust bundle public key {}: {err}", path.display())
                })?;
                if keys.is_empty() {
                    if source == "config" {
                        return Err(format!("{} contains no public key", path.display()));
                    }
                    looked.push(label);
                    continue;
                }
                return Ok(Some(ResolvedKeys {
                    keys,
                    source: label,
                }));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // 显式路径也按“尚未下发”容忍：首次部署时公钥要到自注册后才写入。
                // 若 bundle 文件已经存在但没有公钥，下面仍会启动期报错。
                looked.push(label);
            }
            Err(err) => {
                return Err(format!(
                    "read trust bundle public key {}: {err}",
                    path.display()
                ));
            }
        }
    }
    if let Some(bundle_file) = &config.trust.bundle_file {
        if bundle_file.exists() {
            return Err(format!(
                "[trust].bundle_file {} exists but no trust bundle verification key was found \
                 (looked for: {}); set [trust].trust_bundle_public_key_file or install \
                 identity/trust/trust-bundle-signing.pub",
                bundle_file.display(),
                looked.join(", ")
            ));
        }
        log::warn!(
            "trust: no trust bundle verification key yet (looked for: {}); \
             trust bundle consumption stays disabled until the key is installed and the service restarts",
            looked.join(", ")
        );
        return Ok(None);
    }
    Ok(None)
}

/// 解析 issuer root 公钥（keyset 验签用）：优先 sibling `issuer-root.pub`。
/// 没安装 root 公钥时返回 `None`（keyset 更新会被 peer 拒，但旧公钥文件仍可用）。
pub fn resolve_root_keys(config: &Config) -> Result<Option<Vec<VerifierKey>>, String> {
    let mut candidates = Vec::new();
    if let Some(path) = &config.trust.trust_bundle_public_key_file {
        candidates.push(path.with_file_name("issuer-root.pub"));
    }
    candidates.push(
        config
            .trust
            .default_public_key_file
            .with_file_name("issuer-root.pub"),
    );
    for path in candidates {
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let keys = signing::parse_verifier_keys(&text).map_err(|err| {
                    format!("read issuer root public key {}: {err}", path.display())
                })?;
                if keys.is_empty() {
                    continue;
                }
                return Ok(Some(keys));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "read issuer root public key {}: {err}",
                    path.display()
                ));
            }
        }
    }
    Ok(None)
}

fn legacy_key_path(config: &Config) -> Option<PathBuf> {
    let cred_file = config.credentials.as_ref()?.file.clone();
    let text = std::fs::read_to_string(&cred_file).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let raw = value
        .get("verify")?
        .get("issuer_public_key_file")?
        .as_str()?
        .trim();
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    Some(if path.is_absolute() {
        path
    } else {
        cred_file
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    })
}

struct Inner {
    status: TrustStatus,
    anchors: Vec<BundleAnchor>,
    roots: Vec<(String, String)>,
}

pub struct TrustRuntime {
    config: TrustConfig,
    keys: RwLock<KeyState>,
    root_state_path: Option<PathBuf>,
    key_source: Option<String>,
    inner: RwLock<Inner>,
}

struct KeyState {
    verifier_keys: Vec<VerifierKey>,
    keyset_generation: u64,
    root_keys: Vec<VerifierKey>,
    root_generation: u64,
}

impl TrustRuntime {
    pub fn load(config: &Config, resolved: Option<ResolvedKeys>) -> Arc<Self> {
        Self::load_with_roots(&config.trust, resolved, Vec::new())
    }

    pub fn load_with(trust: &TrustConfig, resolved: Option<ResolvedKeys>) -> Arc<Self> {
        Self::load_with_roots(trust, resolved, Vec::new())
    }

    /// 带 pinned issuer root 公钥加载：bundle 携带 root 签名的 `issuer_keys` 时先验 root。
    pub fn load_with_roots(
        trust: &TrustConfig,
        resolved: Option<ResolvedKeys>,
        pinned_roots: Vec<VerifierKey>,
    ) -> Arc<Self> {
        let (mut keys, key_source) = match resolved {
            Some(resolved) => (resolved.keys, Some(resolved.source)),
            None => (Vec::new(), None),
        };
        let root_state_path = trust
            .bundle_file
            .as_ref()
            .map(|path| issuer_root_state_path(path));
        let mut root_keys = pinned_roots;
        let mut root_generation = 0u64;
        if let Some(path) = &root_state_path
            && let Some((generation, persisted)) = load_root_state(path)
        {
            root_keys = persisted;
            root_generation = generation;
        }
        let mut keyset_generation = 0u64;
        let mut status = TrustStatus::empty(trust);
        status.key_source = key_source.clone();
        status.root_pin = !root_keys.is_empty();
        let mut anchors = Vec::new();
        let mut roots = Vec::new();
        if let Some(path) = &trust.bundle_file {
            match std::fs::read_to_string(path) {
                Ok(text) => match apply_text(trust, &keys, &root_keys, &text) {
                    Ok((bundle, selected, keyset)) => {
                        if let Some(keyset) = keyset {
                            keys = keyset_verifier_keys(&keyset);
                            keyset_generation = keyset.generation;
                            if let Ok(new_roots) = keyset_root_keys(&keyset)
                                && !new_roots.is_empty()
                            {
                                if keyset.generation >= root_generation {
                                    if let Some(state_path) = &root_state_path {
                                        if let Err(error) = persist_root_state(
                                            state_path,
                                            keyset.generation,
                                            &new_roots,
                                        ) {
                                            log::warn!(
                                                "trust: persist issuer root state {} failed: {error}",
                                                state_path.display()
                                            );
                                        }
                                    }
                                    root_keys = new_roots;
                                    root_generation = keyset.generation;
                                    status.root_pin = true;
                                } else {
                                    log::warn!(
                                        "trust: ignore stale issuer roots from keyset generation {} (root state generation {})",
                                        keyset.generation,
                                        root_generation
                                    );
                                }
                            }
                        }
                        status.state = "loaded".to_string();
                        status.revision = Some(bundle.revision);
                        status.generated_at = Some(bundle.generated_at.clone());
                        status.anchors_total = bundle.anchors.len();
                        status.anchors_matched = selected.matched.len();
                        status.anchors_expired = selected.expired;
                        status.skipped_service = selected.skipped_service;
                        roots = root_set(&selected.matched);
                        anchors = selected.matched;
                    }
                    Err(error) => {
                        status.state = "invalid".to_string();
                        status.last_error = Some(error.clone());
                        log::error!("trust: bundle {} is invalid: {error}", path.display());
                    }
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    status.state = "not_found".to_string();
                    log::info!(
                        "trust: bundle file {} not found yet; using explicit CA / system roots only",
                        path.display()
                    );
                }
                Err(err) => {
                    status.state = "invalid".to_string();
                    status.last_error = Some(format!("read {}: {err}", path.display()));
                    log::error!("trust: read bundle {} failed: {err}", path.display());
                }
            }
        }
        log_effective(&status);
        Arc::new(Self {
            config: trust.clone(),
            keys: RwLock::new(KeyState {
                verifier_keys: keys,
                keyset_generation,
                root_keys,
                root_generation,
            }),
            root_state_path,
            key_source,
            inner: RwLock::new(Inner {
                status,
                anchors,
                roots,
            }),
        })
    }

    pub fn status(&self) -> TrustStatus {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .status
            .clone()
    }

    pub fn anchors(&self) -> Vec<BundleAnchor> {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .anchors
            .clone()
    }

    /// 校验并应用一份新 bundle（热加载）。返回 `true` 表示有效信任根集合变化（需要重建 client）。
    pub fn apply_bundle(&self, bundle: TrustBundle) -> Result<bool, String> {
        let now = now_secs();
        // peer 可能已经先通过 `/internal/issuer-keys` 更新了 root 集合并落盘；
        // 每次校验前从状态文件同步一次，让 field-api 的 TrustRuntime 跟上自动 root 轮换。
        if let Some(path) = &self.root_state_path
            && let Some((generation, roots)) = load_root_state(path)
        {
            let mut state = self.keys.write().unwrap_or_else(|err| err.into_inner());
            if generation >= state.root_generation && !roots.is_empty() {
                state.root_keys = roots;
                state.root_generation = generation;
            }
        }
        let (legacy_keys, current_generation, root_keys) = {
            let state = self.keys.read().unwrap_or_else(|err| err.into_inner());
            (
                state.verifier_keys.clone(),
                state.keyset_generation,
                state.root_keys.clone(),
            )
        };
        let verified_keyset =
            match verify_bundle_with_keysets(&bundle, &root_keys, &legacy_keys, now) {
                Ok(keyset) => keyset,
                Err(error) => {
                    let detail = error.to_string();
                    self.inner
                        .write()
                        .unwrap_or_else(|err| err.into_inner())
                        .status
                        .last_error = Some(detail.clone());
                    return Err(detail);
                }
            };
        if let Some(keyset) = verified_keyset {
            if keyset.generation < current_generation {
                let detail = "issuer_keys_generation_stale: bundle issuer_keys generation is older than the generation already trusted".to_string();
                self.inner
                    .write()
                    .unwrap_or_else(|err| err.into_inner())
                    .status
                    .last_error = Some(detail.clone());
                return Err(detail);
            }
            if keyset.generation > current_generation {
                let new_roots = keyset_root_keys(&keyset).map_err(|err| err.to_string())?;
                let mut state = self.keys.write().unwrap_or_else(|err| err.into_inner());
                if !new_roots.is_empty() {
                    if keyset.generation >= state.root_generation {
                        if let Some(path) = &self.root_state_path
                            && let Err(error) =
                                persist_root_state(path, keyset.generation, &new_roots)
                        {
                            drop(state);
                            let detail =
                                format!("persist issuer root state {}: {error}", path.display());
                            self.inner
                                .write()
                                .unwrap_or_else(|err| err.into_inner())
                                .status
                                .last_error = Some(detail.clone());
                            return Err(detail);
                        }
                        state.root_keys = new_roots;
                        state.root_generation = keyset.generation;
                    } else {
                        log::warn!(
                            "trust: ignore stale issuer roots from keyset generation {} (root state generation {})",
                            keyset.generation,
                            state.root_generation
                        );
                    }
                }
                state.verifier_keys = keyset_verifier_keys(&keyset);
                state.keyset_generation = keyset.generation;
            }
        }
        let selected = select(&bundle, &self.config.services, now);
        let roots = root_set(&selected.matched);
        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        inner.status.state = "loaded".to_string();
        inner.status.revision = Some(bundle.revision);
        inner.status.generated_at = Some(bundle.generated_at.clone());
        inner.status.anchors_total = bundle.anchors.len();
        inner.status.anchors_matched = selected.matched.len();
        inner.status.anchors_expired = selected.expired;
        inner.status.skipped_service = selected.skipped_service;
        inner.status.last_error = None;
        let changed = inner.roots != roots;
        inner.roots = roots;
        inner.anchors = selected.matched;
        Ok(changed)
    }

    pub fn key_source(&self) -> Option<&str> {
        self.key_source.as_deref()
    }

    pub fn verifier_keys(&self) -> Vec<VerifierKey> {
        self.keys
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .verifier_keys
            .clone()
    }
}

struct Selection {
    matched: Vec<BundleAnchor>,
    expired: usize,
    skipped_service: usize,
}

fn apply_text(
    config: &TrustConfig,
    keys: &[VerifierKey],
    root_keys: &[VerifierKey],
    text: &str,
) -> Result<(TrustBundle, Selection, Option<IssuerKeySet>), String> {
    let bundle: TrustBundle =
        serde_json::from_str(text).map_err(|err| format!("parse trust bundle JSON: {err}"))?;
    if keys.is_empty() && bundle.issuer_keys.is_none() {
        return Err("no trust bundle verification key configured".to_string());
    }
    let now = now_secs();
    let keyset =
        verify_bundle_with_keysets(&bundle, root_keys, keys, now).map_err(|err| err.to_string())?;
    let selection = select(&bundle, &config.services, now);
    Ok((bundle, selection, keyset))
}

fn keyset_verifier_keys(keyset: &IssuerKeySet) -> Vec<VerifierKey> {
    let mut keys = Vec::new();
    for key in &keyset.keys {
        if !key
            .purpose
            .iter()
            .any(|purpose| *purpose == KeyPurpose::TrustBundle)
        {
            continue;
        }
        if key.status == KeyStatus::Retired {
            continue;
        }
        let Some(bytes) = signing::decode_hex(&key.public_key) else {
            continue;
        };
        if let Ok(verifier) = VerifierKey::new(key.alg, bytes)
            && !keys.contains(&verifier)
        {
            keys.push(verifier);
        }
    }
    keys
}

fn load_root_state(path: &Path) -> Option<(u64, Vec<VerifierKey>)> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            log::warn!(
                "trust: read issuer root state {} failed: {err}",
                path.display()
            );
            return None;
        }
    };
    let state: IssuerRootState = match serde_json::from_str(&text) {
        Ok(state) => state,
        Err(err) => {
            log::warn!(
                "trust: parse issuer root state {} failed: {err}",
                path.display()
            );
            return None;
        }
    };
    match state.verifier_keys() {
        Ok(keys) if !keys.is_empty() => Some((state.generation, keys)),
        Ok(_) => {
            log::warn!(
                "trust: issuer root state {} has no roots; using pinned roots",
                path.display()
            );
            None
        }
        Err(err) => {
            log::warn!(
                "trust: issuer root state {} is invalid ({err}); using pinned roots",
                path.display()
            );
            None
        }
    }
}

fn persist_root_state(path: &Path, generation: u64, roots: &[VerifierKey]) -> Result<(), String> {
    let state = IssuerRootState::from_verifier_keys(generation, roots);
    let text = serde_json::to_string_pretty(&state)
        .map_err(|err| format!("serialize issuer root state: {err}"))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("issuer-roots"),
        std::process::id()
    ));
    std::fs::write(&tmp, text.as_bytes())
        .map_err(|err| format!("write {}: {err}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {}: {err}", path.display())
    })
}

fn select(bundle: &TrustBundle, services: &[String], now: i64) -> Selection {
    let mut matched = Vec::new();
    let mut expired = 0usize;
    let mut skipped_service = 0usize;
    for anchor in &bundle.anchors {
        if timestamp_expired(&anchor.not_after, now) {
            expired += 1;
            continue;
        }
        if !services.is_empty() && !services.iter().any(|service| service == &anchor.service) {
            skipped_service += 1;
            continue;
        }
        matched.push(anchor.clone());
    }
    Selection {
        matched,
        expired,
        skipped_service,
    }
}

fn root_set(anchors: &[BundleAnchor]) -> Vec<(String, String)> {
    anchors
        .iter()
        .map(|anchor| (anchor.id.clone(), anchor.sha256.clone()))
        .collect()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn log_effective(status: &TrustStatus) {
    log::info!(
        "trust: bundle_file={} state={} rev={:?} anchors_total={} matched={} skipped_service={} skipped_expired={} services={:?} key_source={:?}",
        status.bundle_file.as_deref().unwrap_or("(none)"),
        status.state,
        status.revision,
        status.anchors_total,
        status.anchors_matched,
        status.skipped_service,
        status.anchors_expired,
        status.services,
        status.key_source
    );
    if status.state == "loaded" && status.anchors_matched == 0 && status.skipped_service > 0 {
        log::warn!(
            "trust: 0 anchors matched: bundle services vs [trust].services={:?} — \
             check the service allowlist (skipped_service={})",
            status.services,
            status.skipped_service
        );
    }
}

/// 构建分发专用 HTTP client：显式 CA + 匹配到的 bundle 锚；禁止重定向与代理。
pub fn build_distribution_client(
    timeout_secs: u64,
    ca_file: Option<&Path>,
    anchors: &[BundleAnchor],
) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_file) = ca_file {
        let pem = std::fs::read(ca_file)
            .with_context(|| format!("read distribution ca file {}", ca_file.display()))?;
        let text = String::from_utf8(pem)
            .with_context(|| format!("distribution ca file {} is not UTF-8", ca_file.display()))?;
        let blocks = certificate_pems(&text);
        if blocks.is_empty() {
            anyhow::bail!(
                "distribution ca file {} contains no CERTIFICATE block",
                ca_file.display()
            );
        }
        for block in blocks {
            let cert = reqwest::Certificate::from_pem(block.as_bytes())
                .with_context(|| format!("parse distribution ca file {}", ca_file.display()))?;
            builder = builder.add_root_certificate(cert);
        }
    }
    for anchor in anchors {
        let cert = reqwest::Certificate::from_pem(anchor.pem.as_bytes())
            .with_context(|| format!("parse trust bundle anchor {}", anchor.id))?;
        builder = builder.add_root_certificate(cert);
    }
    builder.build().context("build distribution HTTP client")
}

fn certificate_pems(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            current.clear();
            current.push_str(trimmed);
            current.push('\n');
        } else if trimmed.starts_with("-----END CERTIFICATE-----") && inside {
            current.push_str(trimmed);
            current.push('\n');
            blocks.push(current.clone());
            inside = false;
        } else if inside {
            current.push_str(trimmed);
            current.push('\n');
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_auth::signing::SignatureAlgorithm;
    use wist_auth::trust_bundle::{
        AnchorKind, AnchorSource, BUNDLE_ISSUER, BUNDLE_VERSION, IssuerKeySet, IssuerPublicKey,
        IssuerRootKey, IssuerRootState, KeyPurpose, KeyStatus, SignatureEntry, inspect_bundle_pem,
        issuer_root_state_path, sign_bundle, sign_keyset,
    };

    fn cert_pem(cn: &str, expired: bool) -> String {
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let key = rcgen::KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self signed").pem()
    }

    fn anchor(id: &str, service: &str, expired: bool) -> BundleAnchor {
        let pem = cert_pem(id, expired);
        let (sha256, subject, issuer, not_before, not_after, _) =
            inspect_bundle_pem(&pem).expect("inspect");
        BundleAnchor {
            id: id.to_string(),
            kind: AnchorKind::Ca,
            service: service.to_string(),
            hosts: Vec::new(),
            pem,
            sha256,
            subject,
            issuer,
            not_before,
            not_after,
            source: AnchorSource::Manual,
        }
    }

    fn signed_bundle(anchors: Vec<BundleAnchor>, revision: u64) -> (TrustBundle, VerifierKey) {
        let (pkcs8, public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("key");
        (
            signed_bundle_with(&pkcs8, anchors, revision),
            VerifierKey::ecdsa_p384(public).expect("verifier key"),
        )
    }

    fn signed_bundle_with(pkcs8: &[u8], anchors: Vec<BundleAnchor>, revision: u64) -> TrustBundle {
        let mut bundle = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision,
            generated_at: "2026-12-18T00:00:00Z".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors,
            issuer_keys: None,
            signatures: Vec::new(),
        };
        let value = sign_bundle(
            &bundle,
            SignatureAlgorithm::EcdsaP384Sha384,
            "trust-bundle-1",
            pkcs8,
        )
        .expect("sign");
        bundle.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "trust-bundle-1".to_string(),
            value,
        });
        bundle
    }

    fn temp_path(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wist-field-trust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn valid_bundle_loads_and_filters_service_and_expiry() {
        let dir = temp_path("load");
        let bundle_file = dir.join("trust-bundle.json");
        let (bundle, key) = signed_bundle(
            vec![
                anchor("center-ca", "wist-center", false),
                anchor("other-ca", "other-service", false),
                anchor("expired-ca", "wist-center", true),
            ],
            3,
        );
        std::fs::write(&bundle_file, serde_json::to_vec(&bundle).unwrap()).unwrap();
        let trust = TrustConfig {
            bundle_file: Some(bundle_file),
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        let runtime = TrustRuntime::load_with(
            &trust,
            Some(ResolvedKeys {
                keys: vec![key],
                source: "test".to_string(),
            }),
        );
        let status = runtime.status();
        assert_eq!(status.state, "loaded", "{status:?}");
        assert_eq!(status.revision, Some(3));
        assert_eq!(status.anchors_total, 3);
        assert_eq!(status.anchors_matched, 1);
        assert_eq!(status.anchors_expired, 1);
        assert_eq!(status.skipped_service, 1);
        let anchors = runtime.anchors();
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].id, "center-ca");

        // 热更新：新 revision 的 bundle 验签通过且信任根变化。
        let (bundle2, _) = signed_bundle(vec![anchor("center-ca-v2", "wist-center", false)], 4);
        // bundle2 uses a different signing key: must be rejected by the pinned key.
        assert!(runtime.apply_bundle(bundle2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_reload_reports_root_changes_and_records_verify_errors() {
        let dir = temp_path("reload");
        let (pkcs8, public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("key");
        let key = VerifierKey::ecdsa_p384(public).expect("verifier key");
        let trust = TrustConfig {
            bundle_file: None,
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        let runtime = TrustRuntime::load_with(
            &trust,
            Some(ResolvedKeys {
                keys: vec![key],
                source: "test".to_string(),
            }),
        );
        let first = signed_bundle_with(&pkcs8, vec![anchor("center-ca", "wist-center", false)], 1);
        assert!(runtime.apply_bundle(first.clone()).expect("apply"));
        // 同一组信任根不触发 client 重建。
        assert!(!runtime.apply_bundle(first).expect("re-apply"));
        // 信任根变化触发重建。
        let second = signed_bundle_with(
            &pkcs8,
            vec![anchor("center-ca-v2", "wist-center", false)],
            2,
        );
        assert!(runtime.apply_bundle(second).expect("apply v2"));
        assert_eq!(runtime.status().revision, Some(2));
        assert_eq!(runtime.anchors()[0].id, "center-ca-v2");
        // 验签失败：记录 last_error 且不替换现有信任根。
        let mut tampered =
            signed_bundle_with(&pkcs8, vec![anchor("evil-ca", "wist-center", false)], 3);
        tampered.revision = 4;
        assert!(runtime.apply_bundle(tampered).is_err());
        assert!(runtime.status().last_error.is_some());
        assert_eq!(runtime.status().revision, Some(2));
        assert_eq!(runtime.anchors()[0].id, "center-ca-v2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_keyset_bootstraps_new_trust_key_and_rejects_stale_generation() {
        let dir = temp_path("bundle-keyset");
        let (root_private, root_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root key");
        let (new_private, new_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("new key");
        let (newer_private, newer_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("newer key");
        let root_verifier = VerifierKey::ecdsa_p384(root_public).expect("root verifier");

        let make_keyset = |generation: u64, kid: &str, public: &[u8]| {
            let mut keyset = IssuerKeySet {
                generation,
                keys: vec![IssuerPublicKey {
                    kid: kid.to_string(),
                    alg: SignatureAlgorithm::EcdsaP384Sha384,
                    purpose: vec![KeyPurpose::TrustBundle],
                    public_key: signing::encode_hex(public),
                    status: KeyStatus::Active,
                    not_before: "2020-01-01T00:00:00+00:00".to_string(),
                    not_after: "2099-01-01T00:00:00+00:00".to_string(),
                }],
                roots: Vec::new(),
                signatures: Vec::new(),
            };
            let value = sign_keyset(
                &keyset,
                SignatureAlgorithm::EcdsaP384Sha384,
                "root-1",
                &root_private,
            )
            .expect("sign keyset");
            keyset.signatures.push(SignatureEntry {
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                kid: "root-1".to_string(),
                value,
            });
            keyset
        };
        let make_bundle = |pkcs8: &[u8], kid: &str, revision: u64, keyset: IssuerKeySet| {
            let mut bundle = TrustBundle {
                bundle_version: BUNDLE_VERSION,
                revision,
                generated_at: "2026-12-18T00:00:00Z".to_string(),
                issuer: BUNDLE_ISSUER.to_string(),
                anchors: vec![anchor("center-ca", "wist-center", false)],
                issuer_keys: Some(keyset),
                signatures: Vec::new(),
            };
            let value = sign_bundle(&bundle, SignatureAlgorithm::EcdsaP384Sha384, kid, pkcs8)
                .expect("sign bundle");
            bundle.signatures.push(SignatureEntry {
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                kid: kid.to_string(),
                value,
            });
            bundle
        };

        let bundle_file = dir.join("trust-bundle.json");
        let bundle1 = make_bundle(&new_private, "new", 1, make_keyset(1, "new", &new_public));
        std::fs::write(&bundle_file, serde_json::to_vec(&bundle1).unwrap()).unwrap();
        let trust = TrustConfig {
            bundle_file: Some(bundle_file),
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        // 本地没有 legacy bundle 公钥，只 pin root：带 keyset 的 bundle 仍能验。
        let runtime = TrustRuntime::load_with_roots(&trust, None, vec![root_verifier.clone()]);
        assert_eq!(runtime.status().state, "loaded", "{:?}", runtime.status());
        assert_eq!(runtime.status().revision, Some(1));
        assert!(runtime.status().root_pin);
        assert_eq!(runtime.anchors().len(), 1);
        assert!(!runtime.verifier_keys().is_empty());

        // 新钥轮换：gen2 keyset 授权 newer；无需本地预先更新公钥。
        let bundle2 = make_bundle(
            &newer_private,
            "newer",
            2,
            make_keyset(2, "newer", &newer_public),
        );
        assert!(runtime.apply_bundle(bundle2).expect("accept rotated key"));
        assert_eq!(runtime.status().revision, Some(2));

        // 旧 generation 的 keyset 重放被拒，不改变当前看到的 bundle。
        let stale = make_bundle(&new_private, "new", 3, make_keyset(1, "new", &new_public));
        let error = runtime.apply_bundle(stale).unwrap_err();
        assert!(error.contains("issuer_keys_generation_stale"), "{error}");
        assert_eq!(runtime.status().revision, Some(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_with_keyset_fails_without_root_pin_but_legacy_bundle_still_works() {
        let dir = temp_path("no-root");
        let (root_private, _root_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("root key");
        let (new_private, new_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("new key");
        let (legacy_private, legacy_public) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("legacy key");
        let legacy_verifier = VerifierKey::ecdsa_p384(legacy_public).expect("legacy verifier");
        let trust = TrustConfig {
            bundle_file: None,
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        let runtime = TrustRuntime::load_with(
            &trust,
            Some(ResolvedKeys {
                keys: vec![legacy_verifier],
                source: "test".to_string(),
            }),
        );
        assert!(!runtime.status().root_pin);

        let mut keyset = IssuerKeySet {
            generation: 1,
            keys: vec![IssuerPublicKey {
                kid: "new".to_string(),
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                purpose: vec![KeyPurpose::TrustBundle],
                public_key: signing::encode_hex(&new_public),
                status: KeyStatus::Active,
                not_before: "2020-01-01T00:00:00+00:00".to_string(),
                not_after: "2099-01-01T00:00:00+00:00".to_string(),
            }],
            roots: Vec::new(),
            signatures: Vec::new(),
        };
        let value = sign_keyset(
            &keyset,
            SignatureAlgorithm::EcdsaP384Sha384,
            "root-1",
            &root_private,
        )
        .expect("sign keyset");
        keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "root-1".to_string(),
            value,
        });
        let mut with_keyset = TrustBundle {
            bundle_version: BUNDLE_VERSION,
            revision: 1,
            generated_at: "2026-12-18T00:00:00Z".to_string(),
            issuer: BUNDLE_ISSUER.to_string(),
            anchors: vec![anchor("center-ca", "wist-center", false)],
            issuer_keys: Some(keyset),
            signatures: Vec::new(),
        };
        let value = sign_bundle(
            &with_keyset,
            SignatureAlgorithm::EcdsaP384Sha384,
            "new",
            &new_private,
        )
        .expect("sign bundle");
        with_keyset.signatures.push(SignatureEntry {
            alg: SignatureAlgorithm::EcdsaP384Sha384,
            kid: "new".to_string(),
            value,
        });
        let error = runtime.apply_bundle(with_keyset).unwrap_err();
        assert!(error.contains("issuer_keyset"), "{error}");

        // 无 keyset 的旧 bundle 继续走本地 pin 公钥。
        let legacy = signed_bundle_with(
            &legacy_private,
            vec![anchor("center-ca", "wist-center", false)],
            1,
        );
        assert!(runtime.apply_bundle(legacy).expect("legacy bundle"));
        assert_eq!(runtime.status().revision, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_root_metadata_rotates_roots_and_persists_state() {
        let dir = temp_path("auto-roots");
        let (root1_priv, root1_pub) =
            signing::generate_signing_key(SignatureAlgorithm::Ed25519).expect("root1");
        let (root2_priv, root2_pub) =
            signing::generate_signing_key(SignatureAlgorithm::Ed25519).expect("root2");
        let (online1_priv, online1_pub) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("online1");
        let (online2_priv, online2_pub) =
            signing::generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("online2");
        let root1_verifier = VerifierKey::ed25519(root1_pub.clone()).expect("root1 verifier");

        let make_keyset = |generation: u64,
                           online_kid: &str,
                           online_public: &[u8],
                           roots: &[(String, Vec<u8>, Vec<u8>)]| {
            let mut keyset = IssuerKeySet {
                generation,
                keys: vec![IssuerPublicKey {
                    kid: online_kid.to_string(),
                    alg: SignatureAlgorithm::EcdsaP384Sha384,
                    purpose: vec![KeyPurpose::TrustBundle],
                    public_key: signing::encode_hex(online_public),
                    status: KeyStatus::Active,
                    not_before: "2020-01-01T00:00:00+00:00".to_string(),
                    not_after: "2099-01-01T00:00:00+00:00".to_string(),
                }],
                roots: roots
                    .iter()
                    .map(|(kid, public, _)| IssuerRootKey {
                        kid: kid.clone(),
                        alg: SignatureAlgorithm::Ed25519,
                        public_key: signing::encode_hex(public),
                    })
                    .collect(),
                signatures: Vec::new(),
            };
            for (kid, _, pkcs8) in roots {
                let value = sign_keyset(&keyset, SignatureAlgorithm::Ed25519, kid, pkcs8)
                    .expect("sign keyset");
                keyset.signatures.push(SignatureEntry {
                    alg: SignatureAlgorithm::Ed25519,
                    kid: kid.clone(),
                    value,
                });
            }
            keyset
        };
        let make_bundle = |pkcs8: &[u8], kid: &str, revision: u64, keyset: IssuerKeySet| {
            let mut bundle = TrustBundle {
                bundle_version: BUNDLE_VERSION,
                revision,
                generated_at: "2026-12-18T00:00:00Z".to_string(),
                issuer: BUNDLE_ISSUER.to_string(),
                anchors: vec![anchor("center-ca", "wist-center", false)],
                issuer_keys: Some(keyset),
                signatures: Vec::new(),
            };
            let value = sign_bundle(&bundle, SignatureAlgorithm::EcdsaP384Sha384, kid, pkcs8)
                .expect("sign bundle");
            bundle.signatures.push(SignatureEntry {
                alg: SignatureAlgorithm::EcdsaP384Sha384,
                kid: kid.to_string(),
                value,
            });
            bundle
        };

        let bundle_file = dir.join("trust-bundle.json");
        let bundle1 = make_bundle(
            &online1_priv,
            "online-1",
            1,
            make_keyset(
                1,
                "online-1",
                &online1_pub,
                &[
                    ("root-1".to_string(), root1_pub.clone(), root1_priv.clone()),
                    ("root-2".to_string(), root2_pub.clone(), root2_priv.clone()),
                ],
            ),
        );
        std::fs::write(&bundle_file, serde_json::to_vec(&bundle1).unwrap()).unwrap();
        let trust = TrustConfig {
            bundle_file: Some(bundle_file.clone()),
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        let runtime = TrustRuntime::load_with_roots(&trust, None, vec![root1_verifier.clone()]);
        assert_eq!(runtime.status().state, "loaded", "{:?}", runtime.status());
        assert!(runtime.status().root_pin);
        let state_path = issuer_root_state_path(&bundle_file);
        let state: IssuerRootState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 1);
        assert_eq!(state.roots.len(), 2);

        // 最终态 keyset 只由 root2 签：旧 root1 pin 也能继续验（已采纳 root2）。
        let bundle2 = make_bundle(
            &online2_priv,
            "online-2",
            2,
            make_keyset(
                2,
                "online-2",
                &online2_pub,
                &[("root-2".to_string(), root2_pub.clone(), root2_priv.clone())],
            ),
        );
        std::fs::write(&bundle_file, serde_json::to_vec(&bundle2).unwrap()).unwrap();
        runtime.apply_bundle(bundle2.clone()).expect("hot reload");
        let state: IssuerRootState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 2);
        assert_eq!(state.roots.len(), 1);

        // 旧 root1 签名的 keyset 重放被拒。
        let bundle3 = make_bundle(
            &online2_priv,
            "online-2",
            3,
            make_keyset(
                3,
                "online-2",
                &online2_pub,
                &[("root-1".to_string(), root1_pub, root1_priv)],
            ),
        );
        assert!(runtime.apply_bundle(bundle3).is_err());

        // 重启：文件里仍是旧 root1 pin，但持久化 root state 已切到 root2。
        let reopened = TrustRuntime::load_with_roots(&trust, None, vec![root1_verifier.clone()]);
        assert_eq!(reopened.status().state, "loaded", "{:?}", reopened.status());
        assert_eq!(reopened.status().revision, Some(2));
        assert!(reopened.status().root_pin);

        // 旧 keyset（gen1，仍被 root2 签过）即使能验过，也不能把 root 集合回滚到 [root1,root2]。
        std::fs::write(&bundle_file, serde_json::to_vec(&bundle1).unwrap()).unwrap();
        let stale_reload =
            TrustRuntime::load_with_roots(&trust, None, vec![root1_verifier.clone()]);
        assert_eq!(
            stale_reload.status().state,
            "loaded",
            "{:?}",
            stale_reload.status()
        );
        let state: IssuerRootState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 2);
        assert_eq!(state.roots.len(), 1);
        assert_eq!(
            state.roots[0],
            wist_auth::trust_bundle::verifier_key_line(
                &VerifierKey::ed25519(root2_pub.clone()).expect("root2 verifier")
            )
        );

        // 热加载路径同样不回退：empty runtime 先加载 root state，再应用旧 keyset bundle。
        std::fs::remove_file(&bundle_file).unwrap();
        let empty = TrustRuntime::load_with_roots(&trust, None, vec![root1_verifier]);
        assert_eq!(empty.status().state, "not_found");
        empty
            .apply_bundle(bundle1)
            .expect("old keyset bundle still verifies with current root");
        let state: IssuerRootState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("root state"))
                .expect("parse root state");
        assert_eq!(state.generation, 2);
        assert_eq!(state.roots.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_keys_is_tolerant_before_enrollment_but_strict_once_bundle_exists() {
        let dir = temp_path("resolve-keys");
        let missing_key = dir.join("identity/trust/trust-bundle-signing.pub");
        let bundle_file = dir.join("trust-bundle.json");
        let mut config = crate::config::Config {
            server: crate::config::ServerConfig {
                listen_addr: "127.0.0.1:0".to_string(),
            },
            auth: crate::config::AuthConfig {
                mode: crate::config::AuthMode::Ingress,
                operator_header: "x-field-operator".to_string(),
                require_tenant_scope: false,
            },
            credentials: None,
            evidence: crate::config::EvidenceConfig {
                base_url: "http://127.0.0.1:8443".to_string(),
                default_tenant: Some("t-001".to_string()),
                allowed_tenants: Vec::new(),
                scopes: vec!["evidence:read".to_string()],
                max_sensitivity: "paths".to_string(),
                timeout_secs: 5,
            },
            atlas: None,
            metrics: None,
            integration: crate::config::IntegrationConfig {
                sink_url: None,
                sink_health_url: None,
                allowed_kinds: Vec::new(),
            },
            distribution: crate::config::DistributionConfig::default(),
            trust: TrustConfig {
                bundle_file: Some(bundle_file.clone()),
                trust_bundle_public_key_file: Some(missing_key),
                default_public_key_file: dir.join("unused.pub"),
                services: vec!["wist-center".to_string()],
            },
            business: Vec::new(),
        };
        // 首次部署：公钥与 bundle 都没有 → 容忍（返回 None，trust 消费关闭）。
        assert!(resolve_verifier_keys(&config).expect("tolerated").is_none());
        // bundle 已经存在但没有公钥 → 启动期报错。
        std::fs::write(&bundle_file, "{}").unwrap();
        assert!(resolve_verifier_keys(&config).is_err());
        // issuer root 公钥放在 trust bundle 公钥同目录（issuer-root.pub）即可自动发现。
        assert!(resolve_root_keys(&config).expect("no root yet").is_none());
        let root_pub = dir.join("identity/trust/issuer-root.pub");
        std::fs::create_dir_all(root_pub.parent().unwrap()).unwrap();
        std::fs::write(
            &root_pub,
            format!(
                "ecdsa-p384-sha384:04{}\necdsa-p384-sha384:04{}\n",
                "ab".repeat(96),
                "cd".repeat(96)
            ),
        )
        .unwrap();
        let roots = resolve_root_keys(&config)
            .expect("root keys")
            .expect("root found");
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].alg, SignatureAlgorithm::EcdsaP384Sha384);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = &mut config;
    }

    #[test]
    fn invalid_or_missing_bundle_is_reported_not_fatal() {
        let dir = temp_path("missing");
        let trust = TrustConfig {
            bundle_file: Some(dir.join("missing.json")),
            trust_bundle_public_key_file: None,
            default_public_key_file: dir.join("unused.pub"),
            services: vec!["wist-center".to_string()],
        };
        let (_, key) = signed_bundle(vec![], 1);
        let runtime = TrustRuntime::load_with(
            &trust,
            Some(ResolvedKeys {
                keys: vec![key],
                source: "test".to_string(),
            }),
        );
        assert_eq!(runtime.status().state, "not_found");
        assert_eq!(runtime.status().anchors_matched, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
