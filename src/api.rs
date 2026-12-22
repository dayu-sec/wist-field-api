//! HTTP 面：浏览器 → BFF。
//!
//! 两条纪律：
//! 1. **浏览器不持凭据**：到证据服务的身份（租户 / scope / 敏感度）只来自配置；
//! 2. **不做二次判断**：证据服务回什么就回什么（404 保持 404），BFF 只负责转发与聚合。

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde_json::json;

use crate::config::{AuthMode, Config};
use crate::credentials::Principal;
use crate::metrics;
use crate::upstream::{EvidenceClient, UpstreamResponse};

/// 数据面的 wparse 通过哪个环境变量拿到本栈 VM 的写入地址。
///
/// 与网关栈（写控制面那份 VM）用的是同一个变量名 —— 同一个业务分组镜像到两份存储时，
/// 只改环境变量的值，不改配置。写在这里是因为它**是协议事实、不是部署事实**：
/// 页面不该再手写一遍，否则名字一改就两边对不上。
const METRICS_ENDPOINT_ENV: &str = "CONSOLE_VM_ENDPOINT";
/// VM 的 JSON line 导入路径（`agent_metrics` 分组用的就是这条）。
const METRICS_IMPORT_PATH: &str = "/api/v1/import";

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub evidence: Arc<EvidenceClient>,
    pub http: reqwest::Client,
    /// 数据分发专用 client（显式 CA + trust bundle 匹配锚；`Policy::none()`）。
    pub distribution_http: Arc<std::sync::RwLock<reqwest::Client>>,
    /// trust bundle 运行时（验签/过滤/热更新状态）。
    pub trust: Arc<crate::trust::TrustRuntime>,
    /// `auth.mode = "cred"` 时存在；`ingress` 时 `None`.
    pub credentials: Option<Arc<crate::credentials::CredentialRuntime>>,
    /// 数据分发：保存历史记录 + 串行化每一轮推送。
    pub distributor: Arc<crate::distribution::DistributionService>,
}

pub fn router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/health", get(health))
        // 单快照：探活 + 两套 spec + 对外地址，页面只打这一个就能渲染整页。
        .route("/api/api-status", get(api_status))
        // 主动自检：用当前调用方令牌在本机回环真调几条固定接口。
        .route("/api/api-self-check", post(api_self_check))
        .route("/api/evidence", get(list_evidence))
        // 能力自述：页面据此选「打开正文」的通路（签名 URL / BFF 代理读）。
        // 静态段优先于下面的 `/api/evidence/{cmd_id}`，不会把 id 吃掉。
        .route("/api/evidence/capabilities", get(evidence_capabilities))
        // 接口清单：证据读接口的对外面就是本服务（浏览器到不了证据服务的 `/internal/*`），
        // 所以由 BFF 出 spec，页面拿它渲染「接口可用性」页，不维护第二份。
        .route("/api/evidence/openapi.json", get(evidence_openapi))
        .route("/api/integration", get(integration))
        // 会话：这次能看哪些客户。前端用它决定“要不要显示客户选择器”。
        // **不返回默认客户**：不在前端猜一个默认值（那类退化是看错客户的来源）。
        .route("/api/session", get(session))
        // 数据分发：历史记录 + 手动触发一轮（定时任务由启动时的 distribution loop 跑）。
        .route("/api/distribution/history", get(distribution_history))
        .route("/api/distribution/run", post(run_distribution))
        // 运行指标：读计算区自己那份 VictoriaMetrics（数据面镜像写进来的）。
        // 概览只读，不做跨栈聚合。
        .route("/api/metrics", get(metrics::overview))
        // 中间件各家族的当前读数（Kafka broker / 消费积压；DB 家族无数据时也列出来）。
        .route("/api/metrics/middleware", get(metrics::middleware))
        // 数据面三条通道「有没有进来、进来多少」（与探活分开：通 ≠ 有数据）。
        .route("/api/ingest/stats", get(metrics::ingest_stats))
        // 资产拓扑的数据面走 BFF：atlas-web 在 `/atlas/` 里发起的 `/atlas/api/...` 被反代到这里，
        // 所以令牌校验与其它 `/api/*` 是同一道门（不再从 nginx 直连 atlas）。
        // 只放 GET：atlas 的写端点是同一监听的 `/internal/atlas`（POST），浏览器不该碰得到。
        .route("/api/atlas/{*rest}", get(proxy_atlas))
        // 退役是唯一放行的 atlas 管理写动作：**显式路径**，不用通配，
        // 也不把 `/api/atlas/{*rest}` 放宽成任意方法 —— 否则整个会写面都对浏览器开门。
        .route(
            "/api/atlas/hosts/{host_id}/retire",
            post(proxy_atlas_retire),
        )
        // 业务单元写面：每条都是显式路径，不放开通配。
        // 这些静态路径会遮住上面的 `/api/atlas/{*rest}` 通配（axum 静态段优先），
        // 所以每条都必须把 GET 一起挂上，否则读列表/详情会被退化成 405。
        .route(
            "/api/atlas/business-units",
            get(proxy_atlas_literal).post(proxy_atlas_create_business_unit),
        )
        .route(
            "/api/atlas/business-units/{unit_id}",
            get(proxy_atlas_literal).patch(proxy_atlas_update_business_unit),
        )
        .route(
            "/api/atlas/business-units/{unit_id}/retire",
            post(proxy_atlas_retire_business_unit),
        )
        .route(
            "/api/atlas/business-memberships",
            get(proxy_atlas_literal).put(proxy_atlas_upsert_business_membership),
        )
        .route(
            "/api/atlas/business-memberships/{membership_id}",
            delete(proxy_atlas_close_business_membership),
        )
        // 安全访问单元写面：与业务单元同一套纪律（显式路径、X-Actor 注入）。
        // `import-from-business-unit` 是静态段，必须声明在 `{unit_id}` 之前。
        .route(
            "/api/atlas/secure-access-units",
            get(proxy_atlas_literal).post(proxy_atlas_create_secure_access_unit),
        )
        .route(
            "/api/atlas/secure-access-units/import-from-business-unit",
            post(proxy_atlas_import_secure_access_unit),
        )
        // 全量导出（下游策略同步）：静态段，同样声明在 `{unit_id}` 之前。
        .route(
            "/api/atlas/secure-access-units/export",
            get(proxy_atlas_literal),
        )
        // 安全访问系统（单元的上一层分组）：与单元同一套纪律。
        .route(
            "/api/atlas/secure-access-systems",
            get(proxy_atlas_literal).post(proxy_atlas_create_secure_access_system),
        )
        .route(
            "/api/atlas/secure-access-systems/{system_id}",
            get(proxy_atlas_literal).patch(proxy_atlas_update_secure_access_system),
        )
        .route(
            "/api/atlas/secure-access-systems/{system_id}/retire",
            post(proxy_atlas_retire_secure_access_system),
        )
        .route(
            "/api/atlas/secure-access-units/{unit_id}",
            get(proxy_atlas_literal).patch(proxy_atlas_update_secure_access_unit),
        )
        .route(
            "/api/atlas/secure-access-units/{unit_id}/retire",
            post(proxy_atlas_retire_secure_access_unit),
        )
        .route(
            "/api/atlas/secure-access-units/{unit_id}/pin",
            post(proxy_atlas_pin_secure_access_unit),
        )
        .route(
            "/api/atlas/secure-access-units/{unit_id}/effective-ips",
            get(proxy_atlas_literal),
        )
        .route(
            "/api/atlas/secure-access-members",
            get(proxy_atlas_literal).put(proxy_atlas_upsert_secure_access_member),
        )
        .route(
            "/api/atlas/secure-access-members/{member_id}",
            delete(proxy_atlas_close_secure_access_member),
        )
        .route(
            "/api/atlas/secure-access-members/{member_id}/exclude",
            post(proxy_atlas_exclude_secure_access_member),
        )
        // 主机流记录：只读查询，经证据读口的 `/internal/flows*`（写在数据面直投，不经 BFF）。
        // 静态段声明在前，与上方证据路由同一顺序约定。
        .route("/api/flows", get(list_flows))
        .route("/api/flows/peers", get(list_flow_peers))
        .route("/api/flows/aggregate", get(list_flow_aggregate))
        .route(
            "/api/flows/aggregate/attributed",
            get(list_flow_aggregate_attributed),
        )
        .route("/api/flows/internal", get(list_flow_internal))
        .route(
            "/api/evidence/{cmd_id}",
            get(get_evidence).post(presign_evidence),
        )
        // 代理读正文：预签名不可用的部署（证据服务 objects.kind = file）走这条。
        .route("/api/evidence/{cmd_id}/content", get(get_evidence_content))
        .with_state(state.clone());

    // 登录端点：把一条访问令牌换成「你是谁 + 给了什么角色」。
    // 契约由 `wist-cred-peer` 统一（0.5 起），宿主只决定挂在哪、要什么角色；
    // 挂在 503 门**之前**：没材料时连令牌都没得验，应当与业务面一起拒。
    if let Some(credentials) = state.credentials.as_ref() {
        router = router.nest(
            "/api",
            wist_cred_peer::login_router(credentials.peer(), credentials.required_roles().to_vec()),
        );
    }

    // 未初始化时只放行 `/__init`（和 `/healthz`）：业务面一律 503 ——
    // 否则会出现“页面能打开但永远 401”的半可用现场。
    router = router.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        require_initialized,
    ));

    // 自注册：未初始化时 `GET/POST /__init`；初始化后它自己回 409。
    if let Some(credentials) = state.credentials.as_ref() {
        router = router.merge(wist_cred_peer::init_router(credentials.peer()));
    }
    router
}

/// 未初始化（没有 cred 材料）时，`/api/*` 一律 503。
async fn require_initialized(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let uninitialized = state
        .credentials
        .as_ref()
        .is_some_and(|credentials| !credentials.is_initialized());
    if uninitialized && request.uri().path().starts_with("/api/") {
        // 这一条是现场**唯一**能看到的状态描述（`/api/health` 自己也在这道门后面），
        // 所以要把“运行中删了材料”这件事直接写在这里，而不是只写进日志。
        let deleted_at_runtime = state
            .credentials
            .as_ref()
            .is_some_and(|credentials| credentials.serving_loaded_tls());
        let message = if deleted_at_runtime {
            "identity materials were removed while this service was running: the push listener \
             still holds the certificate loaded at startup — re-register at /__init, then \
             RESTART this service so the new certificate is actually served"
        } else {
            "this service has no cred materials yet: open /__init to register it"
        };
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "code": "peer_not_initialized",
                    "message": message,
                }
            })),
        )
            .into_response();
    }
    next.run(request).await
}

/// `/healthz`：进程活着 + **部署形态**（配错了第一眼就能看出来）。
///
/// 回显「单/多客户 + 几项」而不是“就绪了”三个字：多客户站点的绝大多数故障都是
/// 「客户集合不对」（清单没与 cells 对齐 / 忘了 localize / 容器没重建），数量不对就能看出来。
///
/// **不回显客户 id**：这个端点不需要任何身份（容器的健康检查要能打），把清单放在这里
/// 等于给未认证的调用方一个「该拿哪个编号去越权」的目录。要看具体清单走 `/api/health`
/// （要操作员身份）。也不报证据地址与 default tenant（那是服务端兜底，不对外）。
async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let tenants = &state.config.evidence.allowed_tenants;
    Json(json!({
        "status": "ok",
        "customers": {
            // 集合里有多个才需要调用方显式选客户；单个/为空都是单客户站点的形态。
            "mode": if tenants.len() > 1 { "multi" } else { "single" },
            "count": tenants.len(),
        },
        "auth": match state.config.auth.mode {
            AuthMode::Cred => "cred",
            AuthMode::Ingress => "ingress",
        },
    }))
}

/// 聚合各数据源的就绪度。`not_configured` 不是错误 —— 是「这个域还没接」。
///
/// `interfaces` 是给「接口可用性」页用的：每个条目要么是一次真请求的结果，
/// 要么是「没配地址」。`covers` 写清楚这一次请求到底验到了哪一层——
/// 运维看「绿」时需要知道它绿的是什么。
#[derive(serde::Serialize)]
struct Health {
    status: &'static str,
    /// 本服务（wist-field-api）的构建版本。页面左下角要能看出「跑的是哪一版」。
    version: &'static str,
    /// 站点栈（wist-field-stack）的版本：由 compose 把栈根 `version.txt` 只读挂进来
    /// （`/config/stack-version.txt`），或直接给 `WIST_FIELD_STACK_VERSION`。
    /// 读不到就是 null，页面显示「—」，不编一个假值。
    stack_version: Option<String>,
    /// 本部署服务的客户集合（只给要操作员身份的 `/api/health`；`/healthz` 只报数量）。
    customers: serde_json::Value,
    sources: serde_json::Value,
    interfaces: serde_json::Value,
    trust: crate::trust::TrustStatus,
}

/// 直接给全栈版本的环境变量（优先于文件）。
const STACK_VERSION_ENV: &str = "WIST_FIELD_STACK_VERSION";
/// 指定全栈版本文件路径的环境变量。
const STACK_VERSION_FILE_ENV: &str = "WIST_FIELD_STACK_VERSION_FILE";
/// 默认挂载点：栈的 `version.txt` 由 compose 只读挂到这里（与 center-stack 同口径）。
const DEFAULT_STACK_VERSION_FILE: &str = "/config/stack-version.txt";

/// 运行期解析全栈版本：环境变量优先，其次读文件；空串一律当「没有」。
fn stack_version() -> Option<String> {
    let env_value = std::env::var(STACK_VERSION_ENV).ok();
    let path = std::env::var(STACK_VERSION_FILE_ENV)
        .ok()
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_STACK_VERSION_FILE.to_string());
    let file_value = std::fs::read_to_string(std::path::Path::new(path.trim())).ok();
    resolve_stack_version(env_value.as_deref(), file_value.as_deref())
}

/// 纯函数形式的取值规则（便于测试）：先环境变量、后文件；trim 后为空则跳过。
fn resolve_stack_version(env_value: Option<&str>, file_value: Option<&str>) -> Option<String> {
    [env_value, file_value]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

async fn health(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(err) = require_operator(&state, &headers) {
        return err.into_response();
    }
    let snapshot = collect_health(&state).await;
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        stack_version: stack_version(),
        customers: customer_manifest(&state),
        interfaces: json!(snapshot.interfaces),
        sources: snapshot.sources,
        trust: state.trust.status(),
    })
    .into_response()
}

/// 一次探活快照：`/api/health` 与 `/api/api-status` 共用，避免两边各发一轮请求。
struct HealthSnapshot {
    interfaces: Vec<serde_json::Value>,
    sources: serde_json::Value,
}

async fn collect_health(state: &AppState) -> HealthSnapshot {
    let write_url = state.config.integration.sink_health_url.clone();
    let atlas_url = state
        .config
        .atlas
        .as_ref()
        .map(|atlas| format!("{}/healthz", atlas.base_url.trim_end_matches('/')));
    let metrics_url = state
        .config
        .metrics
        .as_ref()
        .map(|metrics| format!("{}/health", metrics.base_url.trim_end_matches('/')));

    // 并发探活：一个上游挂掉不该把另外两个的延迟一起拖长。
    let (read_iface, flows_iface, write_iface, atlas_iface, metrics_iface, credentials_iface) = tokio::join!(
        probe_evidence_read(state),
        probe_flows(state),
        probe_opt(
            &state.http,
            "evidence_write",
            "证据写端点",
            "BFF → 证据写监听：端口就绪 + 服务自报的写探针（每 5 分钟一笔真写入）。\n数据面到该地址的网络可达性只能由数据面自己验证。",
            write_url,
            "未配置 integration.sink_health_url（BFF 视角的探活地址）",
        ),
        probe_opt(
            &state.http,
            "atlas",
            "资产拓扑 API",
            "BFF → 资产拓扑：`/healthz` 进程就绪 + 服务自报的写探针\n（转换 → 落库 → 物化 一整条；与 evidence 的 `probe` 块同一形状）。",
            atlas_url,
            "未配置 atlas.base_url",
        ),
        probe_opt(
            &state.http,
            "metrics",
            "运行指标存储",
            "BFF → VictoriaMetrics：`/health` 可查询。只证明存储活着，\n不代表数据面正在上报（那是数据面自己的事）。",
            metrics_url,
            "未配置 metrics.base_url",
        ),
        async { credentials_interface(state) },
    );

    // `sources` 由同一次探活派生，不再重复发请求。
    let evidence = source_from(&read_iface);
    let atlas = source_from(&atlas_iface);
    let metrics = source_from(&metrics_iface);
    let interfaces = vec![
        read_iface,
        flows_iface,
        write_iface,
        atlas_iface,
        metrics_iface,
        credentials_iface,
    ];
    let sources = json!({
        "evidence": evidence,
        "atlas": atlas,
        "metrics": metrics,
        "devices": {
            "status": "not_configured",
            "detail": "containment_capabilities 尚未上报",
        },
    });
    HealthSnapshot {
        interfaces,
        sources,
    }
}

/// `GET /api/api-status`：控制台「接口可用性」页的单快照。
///
/// 一次返回探活、两套 spec、对外地址与身份要求，页面不需要再分别拉 spec；
/// `base_url` 从反代注入的 `X-Forwarded-Proto` + `Host` 推导，dev 下退化成 `http://<Host>`。
async fn api_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(err) = require_operator(&state, &headers) {
        return err.into_response();
    }
    let snapshot = collect_health(&state).await;
    let base_url = base_url_from_headers(&headers);
    let atlas_spec = atlas_openapi(&state).await;
    let evidence_spec = crate::openapi::evidence(base_url.as_deref());
    let required_roles = state
        .config
        .credentials
        .as_ref()
        .map(|credentials| credentials.required_roles.clone())
        .unwrap_or_default();
    let required_role = required_roles.first().cloned().unwrap_or_default();
    Json(json!({
        "enabled": true,
        "listen_addr": state.config.server.listen_addr,
        "base_url": base_url,
        "credentials_enabled": matches!(state.config.auth.mode, AuthMode::Cred),
        "auth_mode": auth_mode_name(state.config.auth.mode),
        "required_role": required_role,
        "required_roles": required_roles,
        "checked_at_ms": now_ms(),
        "version": env!("CARGO_PKG_VERSION"),
        "stack_version": stack_version(),
        "interfaces": snapshot.interfaces,
        "sources": snapshot.sources,
        // `openapi` 是本服务自己那张清单（页面只用它就够）；`specs` 额外带上游 atlas。
        "openapi": evidence_spec.clone(),
        "specs": {
            "evidence": evidence_spec,
            "atlas": atlas_spec,
        },
    }))
    .into_response()
}

/// `POST /api/api-self-check`：用当前调用方令牌在本机回环真调几条固定接口。
///
/// 调用方给不了 URL / 方法 —— 调哪几条写死，避免管理面变成通用代理；
/// 令牌只进请求头，不进日志、不回显。
async fn api_self_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = require_operator(&state, &headers) {
        return err.into_response();
    }
    // body 可选：`{ "token": "wcr_…" }` 表示“用这把令牌验”；空 body = 用当前登录令牌。
    let request = if body.is_empty() {
        SelfCheckRequest { token: None }
    } else {
        match serde_json::from_slice::<SelfCheckRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "field_self_check_invalid_request",
                    "body must be `{ \"token\": \"wcr_…\" }` or empty",
                );
            }
        }
    };
    let body_token = request
        .token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty());
    if let Some(token) = body_token
        && !token_is_plausible(token)
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "field_self_check_invalid_request",
            "token must be a single non-empty credential string",
        );
    }
    let Some(base) = loopback_base(&state.config.server.listen_addr) else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "field_self_check_unavailable",
            format!(
                "cannot derive a loopback address from server.listen_addr = {:?}",
                state.config.server.listen_addr
            ),
        );
    };
    let Some(auth) = SelfCheckAuth::from_request(&state, &headers, body_token) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "field_credential_missing",
            "cannot forward the caller's identity to the loopback self-check",
        );
    };

    let missing = "00000000-0000-4000-8000-000000000000";
    let missing_path = format!("/api/evidence/{missing}");
    let (health, capabilities, spec, negative, baseline) = tokio::join!(
        run_self_check(
            &state,
            &base,
            &auth,
            "health",
            "健康与探活",
            "/api/health",
            200
        ),
        run_self_check(
            &state,
            &base,
            &auth,
            "evidence_capabilities",
            "证据能力自述",
            "/api/evidence/capabilities",
            200,
        ),
        run_self_check(
            &state,
            &base,
            &auth,
            "evidence_openapi",
            "证据接口清单",
            "/api/evidence/openapi.json",
            200,
        ),
        run_self_check(
            &state,
            &base,
            &auth,
            "negative",
            "不存在的证据（鉴权基线）",
            &missing_path,
            404,
        ),
        // 无令牌基线：不拦 401 就是鉴权闸没在工作（或路由没挂）。
        run_self_check_anonymous(
            &state,
            &base,
            "no_token",
            "无令牌基线（鉴权闸）",
            "/api/evidence/capabilities",
            401,
        ),
    );

    let required_roles = state
        .config
        .credentials
        .as_ref()
        .map(|credentials| credentials.required_roles.clone())
        .unwrap_or_default();
    let required_role = required_roles.first().cloned().unwrap_or_default();
    Json(json!({
        "checked_at_ms": now_ms(),
        "listen_addr": state.config.server.listen_addr,
        "base_url": base_url_from_headers(&headers),
        "auth_mode": auth_mode_name(state.config.auth.mode),
        "required_role": required_role,
        "required_roles": required_roles,
        "results": [health, capabilities, spec, negative, baseline],
    }))
    .into_response()
}

fn auth_mode_name(mode: AuthMode) -> &'static str {
    match mode {
        AuthMode::Cred => "cred",
        AuthMode::Ingress => "ingress",
    }
}

/// 从反代注入的头推导对外地址：`X-Forwarded-Proto` + `Host`。
/// 没有代理头（本地直跑）时退化成 `http://<Host>`，与页面实际访问的源一致。
fn base_url_from_headers(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?.trim();
    if host.is_empty() {
        return None;
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| *value == "http" || *value == "https")
        .unwrap_or("http");
    Some(format!("{proto}://{host}"))
}

/// atlas 自己输出的 OpenAPI（经 BFF 带令牌拉）。
/// 没配 atlas / 拉不到 / 不是成功响应都返回 `None`，由页面降级说明。
async fn atlas_openapi(state: &AppState) -> Option<serde_json::Value> {
    let atlas = state.config.atlas.as_ref()?;
    let url = format!("{}/api/openapi.json", atlas.base_url.trim_end_matches('/'));
    let mut request = state
        .http
        .get(url)
        .timeout(std::time::Duration::from_secs(3));
    if let Some(token) = atlas.auth_token.as_deref() {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json().await.ok()
}

/// 自检请求体：**只收令牌**，不接受 URL / 方法。
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfCheckRequest {
    #[serde(default)]
    token: Option<String>,
}

/// 令牌形状只防「随手把别的东西填进来」；对不对由回环调用回答。
const SELF_CHECK_TOKEN_MAX_CHARS: usize = 200;

fn token_is_plausible(token: &str) -> bool {
    !token.is_empty()
        && token.chars().count() <= SELF_CHECK_TOKEN_MAX_CHARS
        && token.is_ascii()
        && !token.chars().any(char::is_whitespace)
}

/// 自检要转发给回环请求的身份：
/// - 请求体给了令牌：用它（可以验证另一张凭据）；
/// - 没给：cred 模式用当前 Bearer，ingress 模式用当前操作员头。
enum SelfCheckAuth {
    Bearer(String),
    Header(String, String),
}

impl SelfCheckAuth {
    fn from_request(
        state: &AppState,
        headers: &HeaderMap,
        body_token: Option<&str>,
    ) -> Option<Self> {
        if let Some(token) = body_token {
            return Some(Self::Bearer(token.to_string()));
        }
        match state.config.auth.mode {
            AuthMode::Cred => bearer_token(headers).map(|token| Self::Bearer(token.to_string())),
            AuthMode::Ingress => {
                let name = &state.config.auth.operator_header;
                headers
                    .get(name.as_str())
                    .and_then(|value| value.to_str().ok())
                    .map(|value| Self::Header(name.clone(), value.to_string()))
            }
        }
    }
}

/// 自检的回环基地址：通配绑定改 127.0.0.1，具体地址原样用。
fn loopback_base(addr: &str) -> Option<String> {
    let addr = addr.trim();
    if addr.is_empty() {
        return None;
    }
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        return Some(format!("http://127.0.0.1:{port}"));
    }
    if let Some(port) = addr.strip_prefix("[::]:") {
        return Some(format!("http://127.0.0.1:{port}"));
    }
    if addr.contains(':') {
        return Some(format!("http://{addr}"));
    }
    None
}

/// 一条带身份的自检：固定方法 / 路径 / 期望码。令牌只进请求头，不进返回值。
async fn run_self_check(
    state: &AppState,
    base: &str,
    auth: &SelfCheckAuth,
    id: &str,
    label: &str,
    path: &str,
    expect: u16,
) -> serde_json::Value {
    send_self_check(state, base, Some(auth), id, label, path, expect).await
}

/// 无令牌基线：不带任何身份打一条受保护路由，预期 401。
/// 它证明「路由已挂 + 鉴权闸在工作」，不证明令牌能用。
async fn run_self_check_anonymous(
    state: &AppState,
    base: &str,
    id: &str,
    label: &str,
    path: &str,
    expect: u16,
) -> serde_json::Value {
    send_self_check(state, base, None, id, label, path, expect).await
}

async fn send_self_check(
    state: &AppState,
    base: &str,
    auth: Option<&SelfCheckAuth>,
    id: &str,
    label: &str,
    path: &str,
    expect: u16,
) -> serde_json::Value {
    let url = format!("{base}{path}");
    let started = std::time::Instant::now();
    let mut request = state
        .http
        .get(&url)
        .timeout(std::time::Duration::from_millis(2500));
    if let Some(auth) = auth {
        request = match auth {
            SelfCheckAuth::Bearer(token) => request.bearer_auth(token),
            SelfCheckAuth::Header(name, value) => request.header(name.as_str(), value.as_str()),
        };
    }
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let latency_ms = started.elapsed().as_millis() as u64;
            let ok = status == expect;
            // 成功不回传体（清单可能很大）；失败只取前 4 KB，让页面能显示错误码。
            let (body, body_truncated) = if ok {
                (serde_json::Value::Null, false)
            } else {
                let raw = response.text().await.unwrap_or_default();
                let (text, cut) = truncate_bytes(&raw, 4096);
                (
                    serde_json::from_str::<serde_json::Value>(&text)
                        .unwrap_or(serde_json::Value::String(text)),
                    cut,
                )
            };
            json!({
                "id": id,
                "label": label,
                "method": "GET",
                "path": path,
                "expect": expect,
                "http_status": status,
                "ok": ok,
                "latency_ms": latency_ms,
                "detail": if ok {
                    format!("GET {path} → {status}（符合预期）")
                } else {
                    format!("GET {path} → {status}（预期 {expect}）")
                },
                "body": body,
                "body_truncated": body_truncated,
            })
        }
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            json!({
                "id": id,
                "label": label,
                "method": "GET",
                "path": path,
                "expect": expect,
                "http_status": serde_json::Value::Null,
                "ok": false,
                "latency_ms": latency_ms,
                "detail": format!("GET {path} 失败：{}", truncate(&err.to_string())),
                "body": serde_json::Value::Null,
                "body_truncated": false,
            })
        }
    }
}

/// 客户清单（**只在有身份之后**才给：页面排障要看具体是哪些 id）。
fn customer_manifest(state: &AppState) -> serde_json::Value {
    let tenants = &state.config.evidence.allowed_tenants;
    json!({
        "mode": if tenants.len() > 1 { "multi" } else { "single" },
        "ids": tenants,
    })
}

/// `GET /api/distribution/history`：分发配置概览（不含 token）+ 历史记录。
async fn distribution_history(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize_principal(&state, &headers) {
        return *response;
    }
    let targets: Vec<serde_json::Value> = state
        .config
        .distribution
        .targets
        .iter()
        .map(|target| {
            json!({
                "id": target.id,
                "source": target.source.as_str(),
                "kind": target.kind,
                "snapshot_base_url": target.snapshot_base_url,
            })
        })
        .collect();
    Json(json!({
        "configured": !state.config.distribution.targets.is_empty(),
        "interval_secs": state.config.distribution.interval_secs,
        "targets": targets,
        "records": state.distributor.records(),
    }))
    .into_response()
}

/// `POST /api/distribution/run`：手动跑一轮数据分发（不改变配置），并写入历史。
async fn run_distribution(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    if state.config.distribution.targets.is_empty() {
        return error_response(
            StatusCode::NOT_FOUND,
            "distribution_not_configured",
            "no [[distribution.targets]] configured",
        );
    }
    log::info!(
        "event=DistributionManualRun subject={} targets={}",
        principal.subject,
        state.config.distribution.targets.len()
    );
    let record = state
        .distributor
        .run_cycle(&state, "manual", Some(&principal.subject))
        .await;
    let status = if record.ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_GATEWAY
    };
    (status, Json(json!({ "record": record }))).into_response()
}

/// `GET /api/session`：把调用方能选的客户如实告诉前端。
///
/// 不返回“默认客户”——单客户站点前端不需要选择器（`tenants` 为空或只有一项），
/// 多客户站点必须由用户显式选（不带 `?tenant=` 一律 400）。
///
/// **凭据声明了 `resources.tenants` 却与本部署不相交时回 403**：空集合在前端代表
/// “不用选”（单客户站点），把它当成同一种状态回出去，页面会看着正常、之后每个请求都被拒。
async fn session(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    if principal.credential_scoped() && principal.tenants().is_empty() {
        return error_response(
            StatusCode::FORBIDDEN,
            "credential_tenant_scope_empty",
            "this access token grants no customer on this deployment: fix the token's \
             `resources.tenants` (or this deployment's allowed tenants), then sign in again",
        );
    }
    Json(json!({
        "subject": principal.subject,
        "roles": principal.roles,
        "tenants": principal.tenants(),
    }))
    .into_response()
}

/// 展示给运维的「数据面接入」：写端点 + 可直接 copy 的 wparse 配置。
///
/// **不回传站点 token**，只回占位符。
async fn integration(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let tenant = match tenant_from_query(&state, &principal, query.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let sink_base = state
        .config
        .integration
        .sink_url
        .clone()
        .unwrap_or_else(|| "http://<证据服务内网地址>:18800".to_string());
    let sink_base = sink_base.trim_end_matches('/').to_string();
    let write_url = format!("{sink_base}/internal/evidence");

    // 环境变量只给**数据面能看到的**地址；atlas 没配写地址就不出现在 env 里。
    let atlas_base = state.config.atlas.as_ref().and_then(|atlas| {
        atlas
            .sink_url
            .as_ref()
            .map(|sink_url| sink_url.trim_end_matches('/').to_string())
    });
    let mut env = serde_json::Map::new();
    env.insert("EVIDENCE_SINK_URL".to_string(), json!(sink_base));
    if let Some(atlas_base) = atlas_base.as_ref() {
        env.insert("ATLAS_SINK_URL".to_string(), json!(atlas_base));
    }

    // 运行指标：**数据面视角**的写入端点 + 协议事实（变量名 / 导入路径）。
    //
    // 这三样必须由配置 + 一处常量坐实：它们出现在页面的可复制样板里，
    // 一旦有人手写一遍，地址或变量名就会与真实部署漂开 ——
    // 而漂开的后果是「接完了但没数据」，最难查。
    let metrics = state.config.metrics.as_ref().and_then(|metrics| {
        let write_url = metrics
            .write_url
            .as_ref()?
            .trim_end_matches('/')
            .to_string();
        env.insert(METRICS_ENDPOINT_ENV.to_string(), json!(write_url));
        Some(json!({
            "write_url": write_url,
            "import_path": METRICS_IMPORT_PATH,
            "env": METRICS_ENDPOINT_ENV,
            // BFF 视角的查询入口（栈内）；页面只用它做探活归属说明。
            "base_url": metrics.base_url,
        }))
    });

    let atlas = atlas_base.map(|base| {
        json!({
            "write_url": format!("{base}/internal/atlas"),
            "auth": "none",
            // `cust_id` 是 atlas 的租户 UUID（不是客户号）：一个 wparse 可以写多个租户。
            "customer": "<atlas 租户 UUID>",
            // 资产拓扑写端点：只有两个字段 —— 证据服务的 `cmd_id` 是它自己的幂等键，
            // atlas 写的是状态快照，幂等键在快照的 `snap_id` 里。
            "record": {
                "cust_id": "<atlas 租户 UUID>",
                "content": { "schema": "v1", "biz": "agent-discovery", "body": "<DSNAP 快照 JSON 字符串>" },
            },
        })
    });

    // 主机流记录：与证据**同一个写端口、不同路径**（`flow_window` 天分区表）。
    // 客户归属由 OML 的 `read(tenant_id)` 带出来（不经网关补字段）。
    let flows = json!({
        "write_url": format!("{sink_base}/internal/flows"),
        "auth": "none",
        // 只有两个字段：`cust_id`（= 租户）与 `body`（`wist.host_flow/v1` 的 JSON 文本）。
        "customer": tenant,
        "record": [{
            "cust_id": tenant,
            "body": "{\"record_schema\":\"wist.host_flow/v1\",…}",
        }],
        // 证据服务侧的上限：超了整批 400（不截断）。
        // 与 `wist-evidence` 的 `MAX_RECORDS_PER_WRITE` / `FLOW_MAX_BODY_BYTES` 同值 ——
        // 那边改了这里也要改（页面只展示，不承担校验）。
        "limits": {
            "records_per_request": 4096,
            "body_bytes_per_request": 4 * 1024 * 1024,
        },
        // 建议的分组批量：一拍 64 条（太大则一批失败丢得多；file sink 是底账）。
        // 页面用它生成可复制片段，避免在前端另写一个数字。
        "suggested_batch_size": 64,
        // 站点侧接法：**复用**证据连接器，只覆盖 endpoint / batch_size——
        // 不为流记录另建一个连接器（能力相同，另建只会多一份漂移面）。
        "connector": "wist-field-evidence",
    });

    Json(json!({
        "evidence": {
            "write_url": write_url,
            "auth": "none",
            // `tenant` 就是客户 id：租户与客户已经合并成一个维度。
            "customer": tenant,
            "allowed_kinds": state.config.integration.allowed_kinds,
            "record": {
                "cust_id": tenant,
                "cmd_id": "cmd-20261105-001",
                "content": { "summary": { "overall": "warn" }, "findings": [] },
            },
        },
        // 资产拓扑写端点：只有两个字段（证据服务的 `cmd_id` 是它自己的幂等键）。
        "atlas": atlas,
        // 主机流记录写端点：与证据同一端口、`/internal/flows` 路径。
        "flows": flows,
        // 运行指标写端点：同样是**数据面视角**。
        // 没配 `[metrics] write_url` 时为 null —— 不编造占位地址。
        "metrics": metrics,
        // 接入样板里的 sink 分组由页面现场拼（复用现成的 `http_sink`），
        // BFF 只回数据面要用的环境变量 —— 不再下发 `[[connectors]]` 定义。
        "warp_parse": {
            "env": env,
        },
    }))
    .into_response()
}

/// `GET /api/evidence/capabilities`：证据服务的部署自述（当前只有对象后端）。
///
/// 页面据 `presign_supported` 决定「打开正文」走哪条路：
/// - `objects.kind = s3`：一次 60s 单对象签名，浏览器直连对象存储；
/// - 其他（`file` / `mixed` / 探测失败 / 老服务不报 `objects`）：走 BFF 代理读正文。
///
/// 为什么只认 `s3`：`mixed` 意味着至少有一个客户在本地目录上（签不出来），
/// 而本地文件与 S3 都能被 BFF 代理读出来 —— 把「能不能签」判宽了，页面会先吃一个 501。
async fn evidence_capabilities(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(err) = require_operator(&state, &headers) {
        return err.into_response();
    }
    let response = match state.evidence.health().await {
        Ok(response) => response,
        Err(err) => return upstream_failed(err),
    };
    let objects_kind = evidence_objects_kind(&response.body);
    let presign_supported = objects_kind.as_deref() == Some("s3");
    Json(json!({
        "objects_kind": objects_kind,
        "presign_supported": presign_supported,
    }))
    .into_response()
}

/// `GET /api/evidence/openapi.json`：证据读接口的 OpenAPI 自述。
///
/// 与 `/api/health` 一样只要操作员身份：spec 本身不含数据，但它是浏览器能看到的
/// 接口清单，没必要在未登录时暴露。
async fn evidence_openapi(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(err) = require_operator(&state, &headers) {
        return err.into_response();
    }
    let base_url = base_url_from_headers(&headers);
    Json(crate::openapi::evidence(base_url.as_deref())).into_response()
}

/// 从证据服务 `/healthz` 正文里取 `objects.kind`；形状不认识就当不知道（`None`）。
fn evidence_objects_kind(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value
        .get("objects")?
        .get("kind")?
        .as_str()
        .map(str::to_string)
}

async fn list_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    match state.evidence.list(&tenant, query.as_deref()).await {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `GET /api/flows?...`：主机流记录查询（透传证据读口的 `/internal/flows`）。
///
/// 客户闸与 `/api/evidence` 完全同一套：`tenant` 先拆出来校验，**其余参数原样转发**
/// —— 筛选与翻页的定义在上游，BFF 不维护第二份（两套同名校验只会漂）。
async fn list_flows(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    match state.evidence.flows(&tenant, query.as_deref()).await {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `GET /api/flows/peers?addr=&since=&until=`：谁连过这个地址。
async fn list_flow_peers(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    match state.evidence.flow_peers(&tenant, query.as_deref()).await {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `GET /api/flows/aggregate?...`：流量拓扑聚合（透传证据读口的 `/internal/flows/aggregate`）。
async fn list_flow_aggregate(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    match state
        .evidence
        .flow_aggregate(&tenant, query.as_deref())
        .await
    {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `GET /api/flows/aggregate/attributed?...`：流量拓扑聚合 + 对端地址的云网络归因。
///
/// 筛选参数与 `/api/flows/aggregate` 完全一致（原样交给证据服务校验）；
/// 归因只查 atlas 的精确过滤接口，命中多个时返回全部候选并标 `ambiguous`，不猜。
async fn list_flow_aggregate_attributed(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let Some(atlas) = state.config.atlas.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "atlas_not_configured",
            "this service has no atlas.base_url configured",
        );
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    let response = match state
        .evidence
        .flow_aggregate(&tenant, query.as_deref())
        .await
    {
        Ok(response) => response,
        Err(err) => return upstream_failed(err),
    };
    if response.status != StatusCode::OK {
        return passthrough(response);
    }
    let aggregate: serde_json::Value = match serde_json::from_slice(&response.body) {
        Ok(value) => value,
        Err(err) => {
            log::warn!("event=FlowAggregateDecodeFailed error={err}");
            return upstream_failed("evidence aggregate response could not be decoded".to_string());
        }
    };
    match crate::attribution::attribute_aggregate(&state.http, atlas, &tenant, aggregate).await {
        Ok(body) => {
            let mut response = Json(body).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(crate::attribution::AttributionError::Upstream(message)) => upstream_failed(message),
    }
}

/// `GET /api/flows/internal?...`：内网关注会话查询（透传证据读口的 `/internal/flows/internal`）。
async fn list_flow_internal(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let (requested, rest) = split_tenant(query.as_deref().unwrap_or(""));
    let tenant = match resolve_tenant(&state, &principal, requested.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let query = Some(rest).filter(|raw| !raw.is_empty());
    match state
        .evidence
        .flow_internal(&tenant, query.as_deref())
        .await
    {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `GET /api/evidence/{cmd_id}`：读一条证据的索引行。
///
/// 路径里的 key 可以是**调查命令 id**（`cmd_id`，发起调查的人手里只有这个），
/// 也可以是列表行里的证据 id（`art_…`）—— 证据服务按先后顺序自己找。
/// BFF 只做路径安全校验与透传，不替调用方判哪个是哪种 id。
async fn get_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let tenant = match tenant_from_query(&state, &principal, query.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let Some(key) = valid_evidence_key(&key) else {
        return not_found();
    };
    match state.evidence.get(&tenant, key).await {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// `POST /api/evidence/{cmd_id}:presign`（key 也接受证据 id）。
///
/// 与证据服务同一条路由技巧：`{cmd_id}` 会把 `art_x:presign` 整段吃下来。
/// `GET /api/evidence/{cmd_id}/content`：原文代理读。
///
/// 本地文件存储（`objects.kind = file`）不签发预签名 URL，页面就用这条拿正文：
/// BFF 带自己的身份去证据服务取原文，浏览器始终不碰任何凭据。
async fn get_evidence_content(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(key): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let tenant = match tenant_from_query(&state, &principal, query.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let Some(key) = valid_evidence_key(&key) else {
        return not_found();
    };
    match state.evidence.content(&tenant, key).await {
        Ok(response) => passthrough_uncached(response),
        Err(err) => upstream_failed(err),
    }
}

/// 资产拓扑读接口的代理：`GET /api/atlas/hosts?tenant=c-a` → `{atlas.base_url}/api/hosts?tenant=c-a`。
///
/// 为什么放在 BFF 而不是让 nginx 直连 atlas：`/atlas/` 里的前端是 iframe，它拿不到
/// 我们塞在 JS 里的令牌；把它收到 BFF 后面，鉴权就只有一条路（`require_principal`）。
///
/// 多客户：atlas 0.4 起读接口按 `?tenant=<cust_id>` 选库。这里用**与证据同一套**
/// 校验（400 `tenant_required` / 403 `tenant_not_allowed`），然后把**自己校验过的**
/// 客户追加给上游 —— 浏览器传的值不直接透传（漏一个就是越权）。
async fn proxy_atlas(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    proxy_atlas_read(&state, &headers, &rest, query.as_deref()).await
}

/// 显式路径上的 atlas 读代理（`/api/atlas/business-units` 这类）。
///
/// 这些路径同时也是写路由的挂载点，axum 静态段优先会遮住 `/api/atlas/{*rest}`，
/// 所以 GET 必须自己挂一遍；路径从 `OriginalUri` 里还原，不再依赖通配提取器。
async fn proxy_atlas_literal(
    State(state): State<AppState>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    RawQuery(query): RawQuery,
) -> Response {
    let rest = uri
        .path()
        .strip_prefix("/api/atlas/")
        .unwrap_or_default()
        .to_string();
    proxy_atlas_read(&state, &headers, &rest, query.as_deref()).await
}

async fn proxy_atlas_read(
    state: &AppState,
    headers: &HeaderMap,
    rest: &str,
    query: Option<&str>,
) -> Response {
    let principal = match authorize_principal(state, headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let Some(atlas) = state.config.atlas.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "atlas_not_configured",
            "this service has no atlas.base_url configured",
        );
    };
    // 写端点与路径穿越都不放行：这里只代理 atlas 的公开读接口。
    let rest = rest.trim_start_matches('/');
    if rest.is_empty() || rest.contains("..") || rest.contains("//") || rest.starts_with("internal")
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid atlas path",
        );
    }

    // 选定本次客户：多客户站点必须显式带 `?tenant=`（与证据同一个出口，同一种错误码）。
    let tenant = match tenant_from_query(state, &principal, query) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    // `tenant` 是 BFF 的“选”，不是上游的过滤条件：先摘掉浏览器传的，再补上校验过的那个。
    let (_, rest_query) = split_tenant(query.unwrap_or(""));

    // atlas 的读接口都在 `/api/*` 下（写端点是 `/internal/atlas`）。
    // 前端看到的是 `/api/atlas/hosts`，到这里剩下 `hosts`，补回 `/api` 才是 atlas 的路径。
    let mut url = format!("{}/api/{rest}", atlas.base_url.trim_end_matches('/'));
    let mut parts: Vec<String> = Vec::new();
    if !rest_query.is_empty() {
        parts.push(rest_query);
    }
    parts.push(format!("tenant={}", urlencode_component(&tenant)));
    url.push('?');
    url.push_str(&parts.join("&"));

    // atlas 从 0.3.4 起读接口要令牌；BFF 是唯一该拿到它的调用方。
    let mut request = state.http.get(&url);
    if let Some(token) = atlas.auth_token.as_deref() {
        request = request.bearer_auth(token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/json")),
    );
    // 拓扑数据是“某一刻的状态”，不进浏览器缓存。
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// 人工退役：`POST /api/atlas/hosts/{id}/retire` → atlas `POST /api/hosts/{id}/retire`。
///
/// 只开这一条显式写路由（不通配）：atlas 还有数据面写入口 `/internal/atlas`，
/// 浏览器不应该碰到任何其它可写路径。退役本身是幂等的，重试不会产生第二次状态变更。
async fn proxy_atlas_retire(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(host_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let Some(atlas) = state.config.atlas.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "atlas_not_configured",
            "this service has no atlas.base_url configured",
        );
    };
    // 只允许 uuid 形状的 host id 上拼：Path 提取器不会给出 `/`，但白名单更直接。
    if !is_uuid_like(&host_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid host id",
        );
    }

    let tenant = match tenant_from_query(&state, &principal, query.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let (_, rest_query) = split_tenant(query.as_deref().unwrap_or(""));

    let mut url = format!(
        "{}/api/hosts/{host_id}/retire",
        atlas.base_url.trim_end_matches('/')
    );
    let mut parts: Vec<String> = Vec::new();
    if !rest_query.is_empty() {
        parts.push(rest_query);
    }
    parts.push(format!("tenant={}", urlencode_component(&tenant)));
    url.push('?');
    url.push_str(&parts.join("&"));

    let mut request = state.http.post(&url);
    if let Some(token) = atlas.auth_token.as_deref() {
        request = request.bearer_auth(token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/json")),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn is_uuid_like(value: &str) -> bool {
    value.len() == 36
        && value.matches('-').count() == 4
        && value.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

/// 业务单元写代理的公共实现。
///
/// 三条纪律：
/// 1. 只走显式路由，不通配；
/// 2. 身份由 BFF 注入 `X-Actor`，浏览器不能自报；
/// 3. 客户由 BFF 校验后追加，浏览器传的值不直接透传。
async fn forward_atlas_write(
    state: AppState,
    headers: HeaderMap,
    method: reqwest::Method,
    path: &str,
    query: Option<&str>,
    body: Bytes,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let Some(atlas) = state.config.atlas.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "atlas_not_configured",
            "this service has no atlas.base_url configured",
        );
    };
    if !atlas.write_roles.is_empty()
        && !atlas
            .write_roles
            .iter()
            .any(|required| principal.roles.iter().any(|role| role == required))
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "atlas_write_forbidden",
            "the caller's roles do not allow atlas writes",
        );
    }
    let tenant = match tenant_from_query(&state, &principal, query) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let (_, rest_query) = split_tenant(query.unwrap_or(""));
    let mut url = format!("{}/api/{path}", atlas.base_url.trim_end_matches('/'));
    let mut parts: Vec<String> = Vec::new();
    if !rest_query.is_empty() {
        parts.push(rest_query);
    }
    parts.push(format!("tenant={}", urlencode_component(&tenant)));
    url.push('?');
    url.push_str(&parts.join("&"));

    let mut request = state
        .http
        .request(method, &url)
        .header("x-actor", principal.subject.clone());
    if let Some(token) = atlas.auth_token.as_deref() {
        request = request.bearer_auth(token);
    }
    if !body.is_empty() {
        request = request
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(err) => return upstream_failed(err.to_string()),
    };
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/json")),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn proxy_atlas_create_business_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        "business-units",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_update_business_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(unit_id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    if !is_uuid_like(&unit_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid business unit id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::PATCH,
        &format!("business-units/{unit_id}"),
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_retire_business_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(unit_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&unit_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid business unit id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        &format!("business-units/{unit_id}/retire"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_upsert_business_membership(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::PUT,
        "business-memberships",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_close_business_membership(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(membership_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&membership_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid membership id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::DELETE,
        &format!("business-memberships/{membership_id}"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_create_secure_access_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        "secure-access-units",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_import_secure_access_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        "secure-access-units/import-from-business-unit",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_update_secure_access_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(unit_id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    if !is_uuid_like(&unit_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access unit id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::PATCH,
        &format!("secure-access-units/{unit_id}"),
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_retire_secure_access_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(unit_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&unit_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access unit id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        &format!("secure-access-units/{unit_id}/retire"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_pin_secure_access_unit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(unit_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&unit_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access unit id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        &format!("secure-access-units/{unit_id}/pin"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_create_secure_access_system(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        "secure-access-systems",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_update_secure_access_system(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(system_id): Path<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    if !is_uuid_like(&system_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access system id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::PATCH,
        &format!("secure-access-systems/{system_id}"),
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_retire_secure_access_system(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(system_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&system_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access system id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        &format!("secure-access-systems/{system_id}/retire"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_upsert_secure_access_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::PUT,
        "secure-access-members",
        query.as_deref(),
        body,
    )
    .await
}

async fn proxy_atlas_close_secure_access_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(member_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&member_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access member id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::DELETE,
        &format!("secure-access-members/{member_id}"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn proxy_atlas_exclude_secure_access_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(member_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if !is_uuid_like(&member_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "atlas_path_invalid",
            "invalid secure access member id",
        );
    }
    forward_atlas_write(
        state,
        headers,
        reqwest::Method::POST,
        &format!("secure-access-members/{member_id}/exclude"),
        query.as_deref(),
        Bytes::new(),
    )
    .await
}

async fn presign_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let principal = match authorize_principal(&state, &headers) {
        Ok(principal) => principal,
        Err(response) => return *response,
    };
    let tenant = match tenant_from_query(&state, &principal, query.as_deref()) {
        Ok(tenant) => tenant,
        Err(err) => return tenant_error(err),
    };
    let Some(key) = raw.strip_suffix(":presign") else {
        return not_found();
    };
    let Some(key) = valid_evidence_key(key) else {
        return not_found();
    };
    match state.evidence.presign(&tenant, key).await {
        Ok(response) => passthrough(response),
        Err(err) => upstream_failed(err),
    }
}

/// 调用方身份：谁在看这个界面（审计日志用）。
///
/// - `cred`（默认）：`Authorization: Bearer wcr_…` → 摘要表比对 → 角色判权；
/// - `ingress`：入口（VPN / 堡垒机 / 反代）已认证，把操作员写在头里。
///
/// 没有「不校验」这一档：任何一个分支都必须能说出「这是谁」。
fn require_operator(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<String>, OperatorError> {
    require_principal(state, headers).map(|principal| Some(principal.subject))
}

/// 真正的校验：返回调用方主体（subject / roles / 可看哪些客户）。
///
/// - `ingress`：作用域就是站点配置（入口已认证，没有凭据范围）；
/// - `cred`：作用域 = 令牌的 `resources.tenants` ∩ 站点配置（仅收窄、不放宽）；
///   没声明 `resources.tenants` 的令牌保持 M1.5 的旧行为（站点集合）。
fn require_principal(state: &AppState, headers: &HeaderMap) -> Result<Principal, OperatorError> {
    match state.config.auth.mode {
        AuthMode::Ingress => {
            let name = &state.config.auth.operator_header;
            let value = headers
                .get(name.as_str())
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match value {
                Some(operator) => Ok(Principal::station(
                    operator.to_string(),
                    Vec::new(),
                    state.config.evidence.allowed_tenants.clone(),
                )),
                None => Err(OperatorError::MissingHeader(name.clone())),
            }
        }
        AuthMode::Cred => {
            let Some(token) = bearer_token(headers) else {
                return Err(OperatorError::MissingCredential);
            };
            // 配置层保证 `cred` 模式一定有 credentials；这里只是不让 None 静默放行。
            let Some(verifier) = state.credentials.as_ref() else {
                log::error!("auth.mode = cred but no credential runtime is wired");
                return Err(OperatorError::InvalidCredential);
            };
            match verifier.verify(token) {
                Ok(caller) => {
                    // 本部署要求凭据声明作用域：没有 `resources.tenants` 的令牌等于“全客户可见”，
                    // 那正是这个开关要拦住的那一类（旧令牌 / 签发时漏填）。
                    if state.config.auth.require_tenant_scope && caller.scoped_tenants.is_none() {
                        log::warn!(
                            "event=FieldTenantScopeRequired subject={} — this deployment requires \
                             credentials to declare `resources.tenants`",
                            caller.subject
                        );
                        return Err(OperatorError::TenantScopeRequired);
                    }
                    Ok(Principal::from_caller(
                        caller,
                        &state.config.evidence.allowed_tenants,
                        state.config.evidence.default_tenant.as_deref(),
                    ))
                }
                Err(crate::credentials::VerifyError::RoleRequired) => {
                    Err(OperatorError::RoleRequired)
                }
                Err(crate::credentials::VerifyError::StoreUnavailable) => {
                    Err(OperatorError::StoreUnavailable)
                }
                // 不对外区分「不认识 / 过期 / 撤销 / audience 不符」。
                Err(crate::credentials::VerifyError::Invalid) => {
                    Err(OperatorError::InvalidCredential)
                }
            }
        }
    }
}

/// 与 `authorize` 同一道门，但把调用方交回来（运行指标要按客户过滤）。
pub(crate) fn authorize_principal(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Principal, Box<Response>> {
    require_principal(state, headers).map_err(|err| Box::new(err.into_response()))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// 小结构而不是 `Response`：后者会把 `Result` 撑到上百字节（clippy::result_large_err）。
enum OperatorError {
    /// `ingress` 模式：入口没注入操作者头。
    MissingHeader(String),
    /// `cred` 模式：没带 token。
    MissingCredential,
    /// `cred` 模式：token 不认识 / 过期 / 撤销。
    InvalidCredential,
    /// `cred` 模式：token 有效，但角色不够（403，不是 401）。
    RoleRequired,
    /// `cred` 模式：本部署要求凭据声明 `resources.tenants`，而这张令牌没有（403）。
    TenantScopeRequired,
    /// 摘要表读不了：服务端故障，**不是**「你的令牌不对」（503）。
    StoreUnavailable,
}

impl OperatorError {
    fn into_response(self) -> Response {
        match self {
            Self::MissingHeader(header) => error_response(
                StatusCode::UNAUTHORIZED,
                "field_operator_missing",
                format!("missing ingress operator header {header}"),
            ),
            Self::MissingCredential => error_response(
                StatusCode::UNAUTHORIZED,
                "field_credential_missing",
                "missing access token: send `Authorization: Bearer <token>`",
            ),
            Self::InvalidCredential => error_response(
                StatusCode::UNAUTHORIZED,
                "field_credential_invalid",
                "access token is not valid for this service",
            ),
            Self::RoleRequired => error_response(
                StatusCode::FORBIDDEN,
                "field_role_required",
                "access token is valid but does not grant access",
            ),
            Self::TenantScopeRequired => error_response(
                StatusCode::FORBIDDEN,
                "field_tenant_scope_required",
                "this deployment requires access tokens to declare `resources.tenants`: \
                 re-issue this credential with an explicit customer scope",
            ),
            Self::StoreUnavailable => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "field_credential_store_unavailable",
                "credential store is unavailable; this is a server-side problem, not your token",
            ),
        }
    }
}

/// 路径里的证据 key（证据 id 或调查命令 id）只做**路径安全**校验。
///
/// 不在这里判断它是 `art_…` 还是 `cmd_…`：那是证据服务的定位规则，
/// BFF 只负责不让 `/`、`..` 之类的段穿过去。
fn valid_evidence_key(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains("..") {
        return None;
    }
    Some(trimmed)
}

/// 百分号编码一个 query 值（RFC 3986 unreserved 以外的字节都转义）。
///
/// 为什么不用现成 crate：只需要编码一个短字符串，引入依赖不值当；
/// 不编码的话客户号里一旦有 `&` / `=` / 空格，拼出来的 URL 就变味了。
pub(crate) fn urlencode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 租户参数从 query 里拆出来：**先拆、再校验**，绝不直接把浏览器传的值转给证据服务。
///
/// 返回 `(tenant, 剩余 query)`。
pub(crate) fn split_tenant(query: &str) -> (Option<String>, String) {
    let mut tenant = None;
    let rest = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            if let Some(value) = pair.strip_prefix("tenant=") {
                // 取最后一个 `tenant=`（重复参数时行为可预测）
                tenant = Some(value.to_string());
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    (tenant, rest)
}

/// 选客户失败 → 400 / 403。
///
/// `NotAllowed` **不回显该客户是否存在**：只告诉调用方“不在你的可选集合里”。
pub(crate) fn tenant_error(err: crate::credentials::TenantError) -> Response {
    use crate::credentials::TenantError;
    match err {
        TenantError::Required => error_response(
            StatusCode::BAD_REQUEST,
            "tenant_required",
            "this deployment serves multiple customers: pass `?tenant=<id>`",
        ),
        TenantError::NotAllowed => error_response(
            StatusCode::FORBIDDEN,
            "tenant_not_allowed",
            "the requested tenant is not in this caller's tenant set",
        ),
    }
}

/// 从 query 里取 `?tenant=` 并校验（不传 = 按集合大小决策）。
pub(crate) fn tenant_from_query(
    state: &AppState,
    principal: &Principal,
    query: Option<&str>,
) -> Result<String, crate::credentials::TenantError> {
    let (requested, _rest) = split_tenant(query.unwrap_or(""));
    resolve_tenant(state, principal, requested.as_deref())
}

/// 定下本次请求的客户：先看显式参数，再按集合大小决策，最后才是配置的兜底租户。
pub(crate) fn resolve_tenant(
    state: &AppState,
    principal: &Principal,
    requested: Option<&str>,
) -> Result<String, crate::credentials::TenantError> {
    principal.resolve_tenant(requested, state.config.evidence.default_tenant.as_deref())
}

fn passthrough(response: UpstreamResponse) -> Response {
    let mut builder = Response::new(axum::body::Body::from(response.body));
    *builder.status_mut() = response.status;
    builder.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    builder
}

/// 正文透传：多带两条头。
/// - `no-store`：证据正文不能被浏览器 / 中间代理缓存（它有过期与保密要求）；
/// - `nosniff`：正文是 JSON 文件，不能让浏览器猜成 HTML。
fn passthrough_uncached(response: UpstreamResponse) -> Response {
    let mut builder = passthrough(response);
    builder
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    builder.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    builder
}

fn upstream_failed(message: String) -> Response {
    error_response(StatusCode::BAD_GATEWAY, "field_upstream_failed", message)
}

/// 没配地址的接口直接标 `not_configured`；这是「还没接」，不是故障。
async fn probe_opt(
    http: &reqwest::Client,
    id: &str,
    label: &str,
    covers: &str,
    target: Option<String>,
    missing_detail: &str,
) -> serde_json::Value {
    match target {
        Some(url) => probe(http, id, label, covers, &url).await,
        None => entry(
            id,
            label,
            covers,
            None,
            "not_configured",
            Some(missing_detail.to_string()),
            None,
        ),
    }
}

/// 单接口探活：状态 + 延迟 + 检查时间。错误信息截断，避免把整段 reqwest 报错塞进页面。
async fn probe(
    http: &reqwest::Client,
    id: &str,
    label: &str,
    covers: &str,
    url: &str,
) -> serde_json::Value {
    let started = std::time::Instant::now();
    let result = http
        .get(url)
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(response) if response.status().is_success() => {
            // 证据服务的 `/healthz` 会带 `probe` 块（每 5 分钟一条真实写入的结果），
            // 有就翻成一句人话，没有就留空。
            let detail = write_probe_detail(response).await;
            entry(id, label, covers, Some(url), "ok", detail, Some(latency_ms))
        }
        Ok(response) => entry(
            id,
            label,
            covers,
            Some(url),
            "unavailable",
            Some(format!("HTTP {}", response.status().as_u16())),
            Some(latency_ms),
        ),
        Err(err) => entry(
            id,
            label,
            covers,
            Some(url),
            "unavailable",
            Some(truncate(&err.to_string())),
            Some(latency_ms),
        ),
    }
}

/// 访问凭据的状态：**不发请求**，看的就是本进程手里的两个事实 ——
/// 收数 listener 还在不在、摘要表里登记了几条。
///
/// 这条必须存在：peer 在 cred 侧「注册了但没有 endpoint」时，现象只是「令牌全 401」，
/// 页面上一眼看不出来；而 `registered = 0` 直接把「还没人推过来」摆到脸上。
fn credentials_interface(state: &AppState) -> serde_json::Value {
    let Some(credentials) = state.credentials.as_ref() else {
        return entry(
            "credentials",
            "访问凭据（wist-cred）",
            "本服务是 `wist-cred` 的验证方：cred 通过 mTLS 推摘要，浏览器用 `Bearer wcr_…` 访问。\n\
             当前 `auth.mode = ingress`，凭据不参与认证。",
            None,
            "not_configured",
            Some("auth.mode = ingress：认证交给入口".to_string()),
            None,
        );
    };

    let registered = credentials.registered();
    let rejected = credentials.rejected_on_load();
    let alive = credentials.listener_alive();
    let listen = credentials.listen();

    let (status, detail) = if !credentials.is_initialized() {
        if credentials.serving_loaded_tls() {
            // 运行中删了材料：listener 还在用启动时加载的那套证书。
            // 不说清楚的话，注册完会出现“看着成功了、新证书其实没被加载”的静默不一致。
            (
                "unavailable",
                "身份材料在运行期被删除：收数监听仍在用启动时加载的旧证书。\
                 重新注册（/__init）之后必须**重启**本服务，新证书才会生效"
                    .to_string(),
            )
        } else {
            (
                "unavailable",
                "尚未初始化：浏览器打开 /__init，填 setup code + 接入券完成注册（业务面现在全部 503）"
                    .to_string(),
            )
        }
    } else if !alive {
        (
            "unavailable",
            format!(
                "收数监听 {listen} 不在运行：新凭据推不进来（已登记的 {registered} 条仍然有效）"
            ),
        )
    } else if registered == 0 {
        (
            "unavailable",
            format!(
                "收数监听 {listen} 在线，但一条凭据都没登记：先看 cred 页面上这个系统是不是 \
                 no_endpoint（没登记地址就永远不会推过来；地址在 cred 页面 / 部署栈里登记，\
                 不是接入命令的参数），再看 cred 到 {listen} 的可达性"
            ),
        )
    } else {
        (
            "ok",
            format!("已登记 {registered} 条凭据；收数监听 {listen} 在线"),
        )
    };
    // “正在降级运行”不能只写在日志里（运维不看容器日志就会以为一切正常）。
    let detail = if credentials.signature_deferred() {
        format!(
            "{detail}；⚠ 授权记录验签**未启用**：启动时公钥还没下发（自注册之前无法存在），\
             完成注册后重启本服务即开始强制验签"
        )
    } else {
        detail
    };

    let mut detail = detail;
    if rejected > 0 {
        detail.push_str(&format!(
            "。⚠ 启动时有 {rejected} 条记录因签名不合格被丢弃（磁盘被改过 / 签名密钥换过）"
        ));
    }

    entry(
        "credentials",
        "访问凭据（wist-cred）",
        "本服务是 `wist-cred` 的验证方：cred 通过 mTLS 推摘要（只存 sha256），\
         浏览器用 `Authorization: Bearer wcr_…` 访问。这一条挂掉 = 没人能登录。",
        None,
        status,
        Some(detail),
        None,
    )
}

/// 读端点用**真读**探活（`limit=1`）：鉴权、租户/敏感度闸、PG 索引都会走到，
/// 比只戳 `/healthz` 有意义——读端点挂了，证据页就是空的。
/// 探活用**兜底租户**（单客户站点就是它；多客户站点能验证读链路即可）。
fn probe_tenant(state: &AppState) -> String {
    state
        .config
        .evidence
        .default_tenant
        .clone()
        .or_else(|| state.config.evidence.allowed_tenants.first().cloned())
        .unwrap_or_default()
}

/// 主机流记录的读链路：真读一次 `/internal/flows?limit=1`（鉴权 + 租户闸 + `flow_window` 查询）。
/// 空结果是 200 —— 只采一端是公网的连接，零记录不是故障。
async fn probe_flows(state: &AppState) -> serde_json::Value {
    const COVERS: &str = "BFF → 证据服务：带服务身份真读一次 `GET /internal/flows?limit=1`，\
覆盖鉴权、租户闸与 flow_window 查询。空结果是 200：只采一端是公网的连接，零记录不是故障。";
    let url = format!(
        "{}/internal/flows?limit=1",
        state.config.evidence.base_url.trim_end_matches('/')
    );
    let started = std::time::Instant::now();
    let probe_tenant = probe_tenant(state);
    let result = state.evidence.flows(&probe_tenant, Some("limit=1")).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(response) if response.status.is_success() => entry(
            "flows_read",
            "流量读取",
            COVERS,
            Some(&url),
            "ok",
            None,
            Some(latency_ms),
        ),
        Ok(response) => {
            // 404 是租户闸 / scope 闸的**统一答案**（不区分「不存在」与「不能看」）；
            // 这里给一句提示，免得现场把它当成「流量功能没上」。
            let hint = if response.status == reqwest::StatusCode::NOT_FOUND {
                "（租户不在调用方集合内，或缺少 evidence:read scope）"
            } else {
                ""
            };
            entry(
                "flows_read",
                "流量读取",
                COVERS,
                Some(&url),
                "unavailable",
                Some(format!("HTTP {}{hint}", response.status.as_u16())),
                Some(latency_ms),
            )
        }
        Err(err) => entry(
            "flows_read",
            "流量读取",
            COVERS,
            Some(&url),
            "unavailable",
            Some(truncate(&err)),
            Some(latency_ms),
        ),
    }
}

async fn probe_evidence_read(state: &AppState) -> serde_json::Value {
    const COVERS: &str = "BFF → 证据服务：带服务身份真读一次 `GET /internal/evidence?limit=1`，\
覆盖鉴权、租户与敏感度闸、PG 索引。这一条挂了，证据页就是空的。";
    let url = format!(
        "{}/internal/evidence?limit=1",
        state.config.evidence.base_url.trim_end_matches('/')
    );
    let started = std::time::Instant::now();
    let probe_tenant = probe_tenant(state);
    let result = state.evidence.list(&probe_tenant, Some("limit=1")).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(response) if response.status.is_success() => entry(
            "evidence_read",
            "证据读端点",
            COVERS,
            Some(&url),
            "ok",
            None,
            Some(latency_ms),
        ),
        Ok(response) => entry(
            "evidence_read",
            "证据读端点",
            COVERS,
            Some(&url),
            "unavailable",
            Some(format!("HTTP {}", response.status.as_u16())),
            Some(latency_ms),
        ),
        Err(err) => entry(
            "evidence_read",
            "证据读端点",
            COVERS,
            Some(&url),
            "unavailable",
            Some(truncate(&err)),
            Some(latency_ms),
        ),
    }
}

/// 探活结果统一形状：没配地址时不计延迟/时间（那不是一次检查）。
/// `{"probe":{...}}` → 「写探针 12 秒前成功（3 ms）」。
/// 不是证据服务的健康响应 / 没开探针时返回 `None`。
async fn write_probe_detail(response: reqwest::Response) -> Option<String> {
    let body: serde_json::Value = response.json().await.ok()?;
    let probe = body.get("probe")?;
    let last_ok = probe.get("last_ok").and_then(serde_json::Value::as_bool);
    let failures = probe
        .get("consecutive_failures")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    match last_ok {
        Some(false) => return Some(format!("写探针失败（连续 {failures} 次）")),
        None => return Some("写探针还没跑过".to_string()),
        Some(true) => {}
    }
    let checked_at_ms = probe
        .get("last_at_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let latency_ms = probe
        .get("last_latency_ms")
        .and_then(serde_json::Value::as_u64);
    let age_secs = (now_ms().saturating_sub(checked_at_ms)) / 1000;
    match latency_ms {
        Some(latency_ms) => Some(format!("写探针 {age_secs} 秒前成功（{latency_ms} ms）")),
        None => Some(format!("写探针 {age_secs} 秒前成功")),
    }
}

fn entry(
    id: &str,
    label: &str,
    covers: &str,
    url: Option<&str>,
    status: &str,
    detail: Option<String>,
    latency_ms: Option<u64>,
) -> serde_json::Value {
    let mut value = json!({
        "id": id,
        "label": label,
        "covers": covers,
        "status": status,
    });
    if let Some(url) = url {
        value["url"] = json!(url);
    }
    if let Some(detail) = detail {
        value["detail"] = json!(detail);
    }
    if let Some(latency_ms) = latency_ms {
        value["latency_ms"] = json!(latency_ms);
        value["checked_at_ms"] = json!(now_ms());
    }
    value
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn truncate(text: &str) -> String {
    let mut out: String = text.chars().take(180).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// 按 UTF-8 边界截断到 `limit` 字节（自检回传体上限 4 KB）。返回 (文本, 是否截断)。
fn truncate_bytes(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_string(), false);
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

/// 接口探活结果 → 数据源就绪度（只取状态与详情，丢掉延迟这类接口级字段）。
fn source_from(probe: &serde_json::Value) -> serde_json::Value {
    match probe.get("detail") {
        Some(detail) => json!({ "status": probe["status"], "detail": detail }),
        None => json!({ "status": probe["status"] }),
    }
}

fn not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "evidence_not_found",
        "artifact not found",
    )
}

pub(crate) fn error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

#[cfg(test)]
mod retire_path_tests {
    use super::is_uuid_like;

    #[test]
    fn retire_path_only_accepts_uuid_shaped_ids() {
        assert!(is_uuid_like("33bab514-b838-24db-ed28-9f4aee735237"));
    }

    #[test]
    fn retire_path_rejects_traversal_and_extra_segments() {
        assert!(!is_uuid_like(".."));
        assert!(!is_uuid_like("hosts/../internal"));
        assert!(!is_uuid_like("33bab514b83824dbed289f4aee735237"));
        assert!(!is_uuid_like("33bab514-b838-24db-ed28-9f4aee735237/extra"));
        assert!(!is_uuid_like(""));
    }
}

#[cfg(test)]
mod stack_version_tests {
    use super::resolve_stack_version;

    #[test]
    fn env_wins_over_file() {
        assert_eq!(
            resolve_stack_version(Some(" 0.2.7 \n"), Some("0.2.6")),
            Some("0.2.7".to_string())
        );
    }

    #[test]
    fn falls_back_to_file() {
        assert_eq!(
            resolve_stack_version(None, Some("0.2.7\n")),
            Some("0.2.7".to_string())
        );
        // 环境变量给了但是空的 → 继续看文件。
        assert_eq!(
            resolve_stack_version(Some("   "), Some("0.2.7")),
            Some("0.2.7".to_string())
        );
    }

    #[test]
    fn missing_everywhere_is_none() {
        assert_eq!(resolve_stack_version(None, None), None);
        assert_eq!(resolve_stack_version(Some("  "), Some("\n")), None);
    }
}

#[cfg(test)]
mod api_status_tests {
    use super::{
        SELF_CHECK_TOKEN_MAX_CHARS, base_url_from_headers, loopback_base, token_is_plausible,
        truncate_bytes,
    };
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn base_url_uses_forwarded_proto_and_host() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("field.example.com"));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            base_url_from_headers(&headers).as_deref(),
            Some("https://field.example.com")
        );
    }

    #[test]
    fn base_url_falls_back_to_http_without_forwarded_proto() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("127.0.0.1:8080"));
        assert_eq!(
            base_url_from_headers(&headers).as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(base_url_from_headers(&HeaderMap::new()), None);
    }

    #[test]
    fn self_check_token_shape_guard() {
        assert!(token_is_plausible("wcr_abc123"));
        assert!(!token_is_plausible(""));
        assert!(!token_is_plausible("wcr_a b"));
        assert!(!token_is_plausible("令牌"));
        assert!(!token_is_plausible(
            &"x".repeat(SELF_CHECK_TOKEN_MAX_CHARS + 1)
        ));
    }

    #[test]
    fn loopback_base_maps_wildcard_bindings() {
        assert_eq!(
            loopback_base("0.0.0.0:8080").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            loopback_base("[::]:8080").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            loopback_base("127.0.0.1:8080").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(loopback_base(""), None);
    }

    #[test]
    fn self_check_body_truncation_stays_on_utf8_boundaries() {
        // 短正文原样返回。
        assert_eq!(truncate_bytes("ok", 8), ("ok".to_string(), false));
        // 「中」占 3 字节；上限 4 不能把它劈开。
        let (text, cut) = truncate_bytes("中中", 4);
        assert_eq!(text, "中");
        assert!(cut);
        // 刚好等于上限不算截断。
        assert_eq!(truncate_bytes("abcd", 4), ("abcd".to_string(), false));
    }
}
