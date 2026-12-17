//! 证据服务的上游客户端。
//!
//! 只做三件事：拼 URL、带上**服务自己的**身份头、把状态码与正文原样交回去。
//! **不缓存**正文、不改写响应、不替证据服务做授权判断。

use std::time::Duration;

use axum::http::StatusCode;
use reqwest::{Client, Method};

use crate::config::EvidenceConfig;

#[derive(Debug)]
pub struct EvidenceClient {
    http: Client,
    base_url: String,
    /// 单客户站点的兜底租户（多客户部署里每次请求带自己的，见 `send`）。
    default_tenant: Option<String>,
    scopes: String,
    max_sensitivity: String,
}

#[derive(Debug)]
pub struct UpstreamResponse {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl EvidenceClient {
    pub fn new(config: &EvidenceConfig) -> anyhow::Result<Self> {
        // 证据服务是内网地址：不吃 `HTTP_PROXY`（文档 §6.1 回环/内网探活规则）。
        let http = Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            default_tenant: config.default_tenant.clone(),
            scopes: config.scopes.join(","),
            max_sensitivity: config.max_sensitivity.clone(),
        })
    }

    /// 单客户站点的兜底租户（`/healthz` 这种不需要租户的调用用它）。
    fn fallback_tenant(&self) -> &str {
        self.default_tenant.as_deref().unwrap_or_default()
    }

    /// `tenant` 必须是**服务端算出来的**（`Principal::resolve_tenant`），绝不直接用浏览器传的值。
    async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        tenant: &str,
    ) -> Result<UpstreamResponse, String> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let response = self
            .http
            .request(method, &url)
            // 身份来自服务端（配置/授权解析），**不接受**浏览器传参（D7 的同一条纪律）。
            .header("x-evidence-tenant", tenant)
            .header("x-evidence-scopes", &self.scopes)
            .header("x-evidence-max-sensitivity", &self.max_sensitivity)
            .send()
            .await
            .map_err(|err| format!("request {url} failed: {err}"))?;
        let status =
            StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let body = response
            .bytes()
            .await
            .map_err(|err| format!("read upstream body failed: {err}"))?
            .to_vec();
        Ok(UpstreamResponse { status, body })
    }

    pub async fn list(
        &self,
        tenant: &str,
        query: Option<&str>,
    ) -> Result<UpstreamResponse, String> {
        let path = match query.filter(|value| !value.is_empty()) {
            Some(query) => format!("/internal/evidence?{query}"),
            None => "/internal/evidence".to_string(),
        };
        self.send(Method::GET, &path, tenant).await
    }

    /// 部署自述（`GET /healthz`）：当前只取 `objects.kind`，`probe` 细节不转给前端。
    /// 证据服务的 `/healthz` 不看租户，这里传兜底值只为了不把 header 弄空。
    pub async fn health(&self) -> Result<UpstreamResponse, String> {
        self.send(Method::GET, "/healthz", self.fallback_tenant())
            .await
    }

    /// 窗口内的接收计数（看板用）：`{received, last_stored_at}`。
    ///
    /// 证据服务的 0.3.x 还没有这个端点（会 404）。BFF 不自己拼（翻页计数对不住量），
    /// 也不去读它的库（跨服务读表比没数字更坑）—— 拿不到就把 `note` 带回去。
    pub async fn stats(
        &self,
        tenant: &str,
        window_seconds: i64,
    ) -> Result<UpstreamResponse, String> {
        let path = format!("/internal/evidence/stats?window_seconds={window_seconds}");
        self.send(Method::GET, &path, tenant).await
    }

    /// 主机流记录的时间倒序查询（证据读口的 `/internal/flows`）。
    ///
    /// 筛选参数（`host_id/since/until/peer/direction/protocol/limit/cursor`）由上游校验，
    /// BFF 不重复实现一套同义校验 —— 两端各自实现会漂成两套口径。
    pub async fn flows(
        &self,
        tenant: &str,
        query: Option<&str>,
    ) -> Result<UpstreamResponse, String> {
        let path = match query.filter(|value| !value.is_empty()) {
            Some(query) => format!("/internal/flows?{query}"),
            None => "/internal/flows".to_string(),
        };
        self.send(Method::GET, &path, tenant).await
    }

    /// 「谁连过这个地址」（上游的 `/internal/flows/peers`）。
    pub async fn flow_peers(
        &self,
        tenant: &str,
        query: Option<&str>,
    ) -> Result<UpstreamResponse, String> {
        let path = match query.filter(|value| !value.is_empty()) {
            Some(query) => format!("/internal/flows/peers?{query}"),
            None => "/internal/flows/peers".to_string(),
        };
        self.send(Method::GET, &path, tenant).await
    }

    /// 流量拓扑聚合（上游的 `/internal/flows/aggregate`）。
    ///
    /// 筛选 / 桶宽 / 阈值全部由上游校验，BFF 只拆 `tenant`、其余原样透传。
    pub async fn flow_aggregate(
        &self,
        tenant: &str,
        query: Option<&str>,
    ) -> Result<UpstreamResponse, String> {
        let path = match query.filter(|value| !value.is_empty()) {
            Some(query) => format!("/internal/flows/aggregate?{query}"),
            None => "/internal/flows/aggregate".to_string(),
        };
        self.send(Method::GET, &path, tenant).await
    }

    /// 内网关注会话查询（上游的 `/internal/flows/internal`）。
    ///
    /// 会话级记录（`wist.internal_flow/v1`）：筛选与时间窗语义（按重叠）全在上游，
    /// BFF 只拆 `tenant`、其余原样透传。
    pub async fn flow_internal(
        &self,
        tenant: &str,
        query: Option<&str>,
    ) -> Result<UpstreamResponse, String> {
        let path = match query.filter(|value| !value.is_empty()) {
            Some(query) => format!("/internal/flows/internal?{query}"),
            None => "/internal/flows/internal".to_string(),
        };
        self.send(Method::GET, &path, tenant).await
    }

    /// 流记录的入库计数（证据读口 `/internal/flows/stats`；老服务 404）。
    ///
    /// 与 `/internal/evidence/stats` 同一口径（累计条数 + 最后一次写入），
    /// 但不带窗口计数：`flow_window` 是窗口聚合表，没有 O(1) 的窗口 count。
    pub async fn flow_stats(&self, tenant: &str) -> Result<UpstreamResponse, String> {
        self.send(Method::GET, "/internal/flows/stats", tenant)
            .await
    }

    pub async fn get(&self, tenant: &str, key: &str) -> Result<UpstreamResponse, String> {
        self.send(Method::GET, &format!("/internal/evidence/{key}"), tenant)
            .await
    }

    /// 短签名。`key` 可以是证据 id 或调查命令 id（定位规则在证据服务）。
    pub async fn presign(&self, tenant: &str, key: &str) -> Result<UpstreamResponse, String> {
        self.send(
            Method::POST,
            &format!("/internal/evidence/{key}:presign"),
            tenant,
        )
        .await
    }

    /// 代理读正文（`GET /internal/evidence/{key}/content`）。
    /// 预签名不可用的部署（证据服务 `objects.kind = file`）走这条。
    pub async fn content(&self, tenant: &str, key: &str) -> Result<UpstreamResponse, String> {
        self.send(
            Method::GET,
            &format!("/internal/evidence/{key}/content"),
            tenant,
        )
        .await
    }
}
