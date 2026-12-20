//! 数据分发：把本栈算出来的数据（如安全访问单元导出）按客户推送到中心快照。
//!
//! 数据流：
//! `atlas 导出接口` → 本服务读取原始 JSON → `PUT {中心}/api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
//!
//! 分发目标来自配置 `[[distribution.targets]]`；周期由 `[distribution].interval_secs` 控制。
//! 定时任务在启动时立即跑一轮，此后按周期执行；`POST /api/distribution/run` 可手动触发一轮。
//! 每轮结果写入 `[distribution].history_path`（默认跟凭据状态表同目录），供页面查看历史。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::{StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::api::{AppState, urlencode_component};
use crate::config::{Config, DistributionSource, DistributionTarget};

/// 最多保留多少轮历史（按轮保存在文件里，避免无限增长）。
const MAX_HISTORY_RECORDS: usize = 100;

/// 一次（目标 × 客户）的分发结果。`ok=false` 时 `detail` 说明失败原因。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionResult {
    pub target: String,
    pub source: String,
    pub kind: String,
    pub tenant: String,
    pub ok: bool,
    pub detail: String,
}

/// 一轮分发（定时或手动）的完整记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionRunRecord {
    pub id: u64,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
    /// `schedule`（后台定时）/ `manual`（`POST /api/distribution/run`）。
    pub trigger: String,
    /// 手动触发的操作者（定时任务为 `None`）。
    pub subject: Option<String>,
    pub ok: bool,
    pub results: Vec<DistributionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistoryFile {
    #[serde(default = "default_history_version")]
    version: u32,
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    records: Vec<DistributionRunRecord>,
}

fn default_history_version() -> u32 {
    1
}

impl Default for HistoryFile {
    fn default() -> Self {
        Self {
            version: 1,
            next_id: 1,
            records: Vec::new(),
        }
    }
}

/// 分发历史服务：串行化一轮分发并持久化结果。
pub struct DistributionService {
    history_path: Option<PathBuf>,
    inner: Mutex<HistoryFile>,
}

impl DistributionService {
    pub fn load(config: &Config) -> Self {
        let history_path = config.distribution.history_path.clone();
        let mut file = HistoryFile::default();
        if let Some(path) = &history_path {
            match fs::read_to_string(path) {
                Ok(text) => match serde_json::from_str::<HistoryFile>(&text) {
                    Ok(mut loaded) => {
                        let max_id = loaded
                            .records
                            .iter()
                            .map(|record| record.id)
                            .max()
                            .unwrap_or(0);
                        loaded.next_id = loaded.next_id.max(max_id + 1).max(1);
                        file = loaded;
                    }
                    Err(err) => {
                        log::warn!(
                            "event=DistributionHistoryCorrupt path={} err={err}",
                            path.display()
                        );
                    }
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    log::warn!(
                        "event=DistributionHistoryReadFailed path={} err={err}",
                        path.display()
                    );
                }
            }
        }
        Self {
            history_path,
            inner: Mutex::new(file),
        }
    }

    /// 全部历史记录（新 → 旧）。
    pub fn records(&self) -> Vec<DistributionRunRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .records
            .clone()
    }

    /// 跑一轮并记入历史。`trigger` 为 `schedule` 或 `manual`。
    pub async fn run_cycle(
        &self,
        state: &AppState,
        trigger: &str,
        subject: Option<&str>,
    ) -> DistributionRunRecord {
        let started_at_ms = now_ms();
        let results = distribute_all(state).await;
        let finished_at_ms = now_ms();
        let ok = results.iter().all(|result| result.ok);

        let mut file = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = file.next_id.max(1);
        file.next_id = id + 1;
        let record = DistributionRunRecord {
            id,
            started_at_ms,
            finished_at_ms,
            trigger: trigger.to_string(),
            subject: subject.map(str::to_string),
            ok,
            results,
        };
        file.records.insert(0, record.clone());
        file.records.truncate(MAX_HISTORY_RECORDS);
        let snapshot = file.clone();
        drop(file);
        self.persist(&snapshot);
        record
    }

    fn persist(&self, file: &HistoryFile) {
        let Some(path) = &self.history_path else {
            return;
        };
        if let Err(err) = write_history(path, file) {
            log::warn!(
                "event=DistributionHistoryPersistFailed path={} err={err}",
                path.display()
            );
        }
    }
}

fn write_history(path: &Path, file: &HistoryFile) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(file)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("distribution-history.json");
    let tmp = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 启动后台分发循环。没有配置目标时什么都不做。
pub fn spawn(state: AppState) {
    let config = state.config.distribution.clone();
    if config.targets.is_empty() {
        return;
    }
    let interval_secs = config.interval_secs.max(1);
    log::info!(
        "distribution loop starting: interval_secs={interval_secs} targets={}",
        config.targets.len()
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let record = state.distributor.run_cycle(&state, "schedule", None).await;
            let failed = record.results.iter().filter(|result| !result.ok).count();
            log::info!(
                "event=DistributionCycle id={} total={} failed={failed}",
                record.id,
                record.results.len()
            );
        }
    });
}

/// 跑一轮全部分发目标 × 已配置客户。
pub async fn distribute_all(state: &AppState) -> Vec<DistributionResult> {
    let mut results = Vec::new();
    let tenants = configured_tenants(state);
    if tenants.is_empty() {
        log::warn!("event=DistributionSkipped reason=no_configured_tenants");
        return results;
    }
    for target in &state.config.distribution.targets {
        for tenant in &tenants {
            let result = distribute_one(state, target, tenant).await;
            if result.ok {
                log::info!(
                    "event=DistributionPushed target={} source={} kind={} tenant={} detail={}",
                    result.target,
                    result.source,
                    result.kind,
                    result.tenant,
                    result.detail
                );
            } else {
                log::warn!(
                    "event=DistributionFailed target={} source={} kind={} tenant={} detail={}",
                    result.target,
                    result.source,
                    result.kind,
                    result.tenant,
                    result.detail
                );
            }
            results.push(result);
        }
    }
    results
}

fn configured_tenants(state: &AppState) -> Vec<String> {
    let evidence = &state.config.evidence;
    if !evidence.allowed_tenants.is_empty() {
        return evidence.allowed_tenants.clone();
    }
    evidence.default_tenant.clone().into_iter().collect()
}

async fn distribute_one(
    state: &AppState,
    target: &DistributionTarget,
    tenant: &str,
) -> DistributionResult {
    let mut result = DistributionResult {
        target: target.id.clone(),
        source: target.source.as_str().to_string(),
        kind: target.kind.clone(),
        tenant: tenant.to_string(),
        ok: false,
        detail: String::new(),
    };
    let Some(atlas) = state.config.atlas.as_ref() else {
        result.detail = "atlas is not configured".to_string();
        return result;
    };

    let source_url = format!(
        "{}{}?tenant={}",
        atlas.base_url.trim_end_matches('/'),
        target.source.atlas_path(),
        urlencode_component(tenant)
    );
    let mut source_request = state.http.get(&source_url);
    if let Some(token) = atlas.auth_token.as_deref() {
        source_request = source_request.bearer_auth(token);
    }
    let source_response = match source_request.send().await {
        Ok(response) => response,
        Err(err) => {
            result.detail = format!("GET {source_url} failed: {err}");
            return result;
        }
    };
    if !source_response.status().is_success() {
        result.detail = format!(
            "GET {} → HTTP {}",
            source_path_label(target.source),
            source_response.status().as_u16()
        );
        return result;
    }
    let content_type = source_response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("application/json")
        .to_string();
    let body = match source_response.bytes().await {
        Ok(bytes) => bytes,
        Err(err) => {
            result.detail = format!("read source body failed: {err}");
            return result;
        }
    };

    let snapshot_url = format!(
        "{}/api/v1/open/atlas/snapshots/{}?tenant={}",
        target.snapshot_base_url.trim_end_matches('/'),
        target.kind,
        urlencode_component(tenant)
    );
    let distribution_http = state
        .distribution_http
        .read()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    let push = distribution_http
        .put(&snapshot_url)
        .bearer_auth(&target.token)
        .header(header::CONTENT_TYPE, content_type)
        .body(body.to_vec())
        .send()
        .await;
    match push {
        Ok(response) => {
            let status = response.status();
            if status.is_success() {
                let changed = response
                    .bytes()
                    .await
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .and_then(|value| value.get("changed").and_then(|v| v.as_bool()));
                result.ok = true;
                result.detail = match changed {
                    Some(changed) => format!("HTTP {} changed={changed}", status.as_u16()),
                    None => format!("HTTP {}", status.as_u16()),
                };
            } else {
                result.detail = format!("PUT snapshot → HTTP {}", status.as_u16());
            }
        }
        Err(err) => {
            let mut detail = format!("PUT snapshot failed: {err}");
            let lowered = err.to_string().to_ascii_lowercase();
            if lowered.contains("certificate")
                || lowered.contains("unknownissuer")
                || lowered.contains("tls")
                || lowered.contains("handshake")
            {
                let trust = state.trust.status();
                if trust.anchors_matched == 0 {
                    detail.push_str(&format!(
                        "; no matching trust anchors for service={:?} (bundle_state={}, services={:?}, skipped_service={})",
                        target.id, trust.state, trust.services, trust.skipped_service
                    ));
                }
            }
            result.detail = detail;
        }
    }
    result
}

fn source_path_label(source: DistributionSource) -> &'static str {
    source.atlas_path()
}

/// 中心快照接口返回的失败状态也按统一错误信封处理（手动触发端点用）。
pub fn failure_status(results: &[DistributionResult]) -> StatusCode {
    if results.iter().any(|result| !result.ok) {
        StatusCode::BAD_GATEWAY
    } else {
        StatusCode::OK
    }
}
