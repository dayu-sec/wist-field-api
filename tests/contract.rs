//! BFF 契约测试：身份头、透传语义、健康聚合。
//!
//! 上游是**进程内真 HTTP**（同一个 axum），不 mock：要验的正是"头有没有真的带上"。

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, RawQuery};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use wist_field_api::api::{self, AppState};
use wist_field_api::config::{
    AtlasConfig, AuthConfig, AuthMode, Config, DistributionConfig, DistributionSource,
    DistributionTarget, EvidenceConfig, IntegrationConfig, MetricsConfig, ServerConfig,
    TrustConfig,
};
use wist_field_api::upstream::EvidenceClient;

fn config(base_url: String, mode: AuthMode) -> Config {
    Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
        },
        auth: AuthConfig {
            mode,
            operator_header: "x-console-operator".to_string(),
            require_tenant_scope: false,
        },
        credentials: None,
        evidence: EvidenceConfig {
            base_url,
            default_tenant: Some("t-001".to_string()),
            allowed_tenants: Vec::new(),
            scopes: vec!["evidence:read".to_string()],
            max_sensitivity: "paths".to_string(),
            timeout_secs: 5,
        },
        atlas: None,
        metrics: None,
        integration: IntegrationConfig {
            sink_url: None,
            sink_health_url: None,
            allowed_kinds: vec!["investigation_report".to_string()],
        },
        distribution: DistributionConfig::default(),
        trust: TrustConfig {
            bundle_file: None,
            trust_bundle_public_key_file: None,
            default_public_key_file: std::path::PathBuf::from(
                "identity/trust/trust-bundle-signing.pub",
            ),
            services: vec!["wist-center".to_string()],
        },
        business: Vec::new(),
    }
}

fn config_with_atlas(base: String, atlas_base: String, token: Option<String>) -> Config {
    let mut cfg = config(base, AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        base_url: atlas_base,
        write_roles: Vec::new(),
        auth_token: token,
        sink_url: None,
    });
    cfg
}

fn state(config: Config) -> AppState {
    let evidence = EvidenceClient::new(&config.evidence).expect("evidence client");
    let distributor = Arc::new(wist_field_api::distribution::DistributionService::load(
        &config,
    ));
    // 与生产一致：探活 / 自检打回环，不能吃 `HTTP_PROXY`。
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");
    let trust = wist_field_api::trust::TrustRuntime::load(&config, None);
    AppState {
        config: Arc::new(config),
        evidence: Arc::new(evidence),
        http: http.clone(),
        distribution_http: Arc::new(std::sync::RwLock::new(http)),
        trust,
        credentials: None,
        distributor,
    }
}

async fn stub_list(headers: HeaderMap, RawQuery(query): RawQuery) -> axum::Json<Value> {
    axum::Json(json!({
        "artifacts": [],
        "next_cursor": null,
        "seen_query": query,
        "seen_tenant": headers.get("x-evidence-tenant").and_then(|v| v.to_str().ok()),
        "seen_scopes": headers.get("x-evidence-scopes").and_then(|v| v.to_str().ok()),
        "seen_sensitivity": headers.get("x-evidence-max-sensitivity").and_then(|v| v.to_str().ok()),
    }))
}

/// 写代理的桩：把上游真正收到的路径 / query / 身份头回显回来。
async fn stub_echo(
    uri: axum::http::Uri,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> axum::Json<Value> {
    axum::Json(json!({
        "status": "ok",
        "data": {
            "uri": uri.path(),
            "query": query,
            "actor": headers.get("x-actor").and_then(|value| value.to_str().ok()),
            "has_authorization": headers.get("authorization").is_some(),
        }
    }))
}

async fn stub_get(Path(artifact_id): Path<String>) -> axum::Json<Value> {
    axum::Json(json!({ "artifact_id": artifact_id, "kind": "investigation_report" }))
}

async fn stub_presign(Path(raw): Path<String>) -> axum::Json<Value> {
    axum::Json(json!({
        "artifact_id": raw.trim_end_matches(":presign"),
        "url": "memory://objects/x?expires=1",
        "expires_in_seconds": 60,
        "expires_at": "2026-11-02T00:00:00Z",
    }))
}

/// 代理读正文：证据服务直接把原文交回来（本地文件模式没有签名 URL）。
async fn stub_content(Path(artifact_id): Path<String>) -> axum::Json<Value> {
    axum::Json(json!({ "artifact_id": artifact_id, "body": "original-report" }))
}

/// 流记录查询的桩：回显收到的 query 与身份头（断言「转了什么、带了谁」）。
async fn stub_flows(headers: HeaderMap, RawQuery(query): RawQuery) -> axum::Json<Value> {
    axum::Json(json!({
        "rows": [],
        "next_cursor": null,
        "seen_query": query,
        "seen_tenant": headers.get("x-evidence-tenant").and_then(|v| v.to_str().ok()),
    }))
}

/// VictoriaMetrics 的 `/api/v1/query` 桩：按 PromQL 的形状回不同结果。
///
/// 真实 VM 的响应形状就是 `{data:{result:[{metric:{…}, value:[ts,"v"]}]}}`；
/// 这里只需要把 BFF 的四种查询（目录 / 每 agent 序列数 / 即时值 / 样本数）区分开。
async fn stub_vm_query(Query(params): Query<HashMap<String, String>>) -> axum::Json<Value> {
    let expr = params.get("query").cloned().unwrap_or_default();
    let result = if expr.contains("count by (__name__)") {
        json!([
            { "metric": { "__name__": "agent_cpu_ratio" }, "value": [1_700_000_000, "1"] },
            { "metric": { "__name__": "system_memory_total_bytes" }, "value": [1_700_000_000, "1"] },
        ])
    } else if expr.contains("count_over_time") {
        json!([{ "metric": { "agent": "agent-a" }, "value": [1_700_000_000, "10"] }])
    } else if expr.contains("system_network_internet_receive_bytes_total") {
        json!([{ "metric": { "agent": "agent-a" }, "value": [1_700_000_000, "2048"] }])
    } else if expr.contains("system_network_internet_transmit_bytes_total") {
        json!([{ "metric": { "agent": "agent-a" }, "value": [1_700_000_000, "512"] }])
    } else if expr.contains("count by (agent)") {
        json!([{ "metric": { "agent": "agent-a" }, "value": [1_700_000_000, "42"] }])
    } else {
        json!([
            {
                "metric": { "__name__": "agent_cpu_ratio", "agent": "agent-a", "env": "dev" },
                "value": [1_700_000_000, "0.0816"]
            },
            {
                "metric": { "__name__": "agent_memory_bytes", "agent": "agent-a", "env": "dev" },
                "value": [1_700_000_000, "104857600"]
            },
            {
                "metric": { "__name__": "agent_cpu_cores", "agent": "agent-a", "env": "dev" },
                "value": [1_700_000_000, "8"]
            },
            {
                "metric": { "__name__": "agent_admin_latency_seconds", "agent": "agent-a", "env": "dev" },
                "value": [1_700_000_000, "0.0153"]
            },
            {
                "metric": {
                    "__name__": "agent_collect_targets",
                    "agent": "agent-a",
                    "target_kind": "host",
                    "outcome": "succeeded"
                },
                "value": [1_700_000_000, "3"]
            },
            {
                "metric": {
                    "__name__": "agent_collect_targets",
                    "agent": "agent-a",
                    "target_kind": "process",
                    "outcome": "dropped"
                },
                "value": [1_700_000_000, "1"]
            },
        ])
    };
    axum::Json(json!({ "status": "success", "data": { "resultType": "vector", "result": result } }))
}

/// 老一套指标 label：**没有** `tenant_id`。多客户站点能拦不拦就看这条。
fn vm_labels_without_tenant() -> Vec<String> {
    ["__name__", "agent", "env"]
        .iter()
        .map(|label| label.to_string())
        .collect()
}

async fn spawn_stub() -> String {
    spawn_stub_full(
        json!({ "status": "ok", "objects": { "kind": "file" } }),
        vm_labels_without_tenant(),
    )
    .await
}

/// 数据面已经打上 `tenant_id` 的站点（网关租户绑定生效后的形状）。
async fn spawn_stub_with_tenant_labels() -> String {
    let mut labels = vm_labels_without_tenant();
    labels.push("tenant_id".to_string());
    spawn_stub_full(
        json!({ "status": "ok", "objects": { "kind": "file" } }),
        labels,
    )
    .await
}

/// 同一个桩，但指定证据服务 `/healthz` 的正文 ——
/// 用来验「老证据服务不报 `objects` 时不把能力当成不支持」。
async fn spawn_stub_with_healthz(healthz_body: Value) -> String {
    spawn_stub_full(healthz_body, vm_labels_without_tenant()).await
}

/// 桩的可变部分（证据服务 `/healthz` 正文、指标 label 集合）都在这里定。
async fn spawn_stub_full(healthz_body: Value, vm_labels: Vec<String>) -> String {
    let app = Router::new()
        .route(
            "/healthz",
            get(move || {
                let body = healthz_body.clone();
                async move { axum::Json(body) }
            }),
        )
        // VictoriaMetrics 的健康端点（console 的 metrics 探活用）。
        .route("/health", get(|| async { "OK" }))
        .route("/api/v1/query", get(stub_vm_query))
        // BFF 靠这个端点判断「指标里到底有没有 tenant_id」。
        .route(
            "/api/v1/labels",
            get(move || {
                let labels = vm_labels.clone();
                async move { axum::Json(json!({ "status": "success", "data": labels })) }
            }),
        )
        // atlas 的读接口（console 以 `/api/atlas/*` 代理过去）。
        // 把收到的 query 原样回显，用例才能断言 BFF 究竟转了什么给上游。
        .route(
            "/api/hosts",
            get(|RawQuery(query): RawQuery| async move {
                axum::Json(json!({
                    "status": "ok",
                    "data": { "hosts": [] },
                    "seenQuery": query,
                }))
            }),
        )
        // 业务单元读接口。注意它们是 `/api/atlas` 通配下的**静态**路径，
        // 写路由就挂在同名静态路径上 —— 这里能拿到 200 才能证明 GET 没被写路由遮掉。
        .route(
            "/api/business-units",
            get(|| async { axum::Json(json!({ "status": "ok", "units": [] })) }).post(stub_echo),
        )
        .route(
            "/api/business-units/{unit_id}",
            get(stub_echo).patch(stub_echo),
        )
        .route(
            "/api/business-units/{unit_id}/retire",
            axum::routing::post(stub_echo),
        )
        .route(
            "/api/business-memberships",
            get(|| async { axum::Json(json!({ "status": "ok", "memberships": [] })) })
                .put(stub_echo),
        )
        .route(
            "/api/business-memberships/{membership_id}",
            axum::routing::delete(stub_echo),
        )
        // 安全访问单元读/写接口：同名静态路径同时挂 GET 与写方法，
        // 验证 BFF 的显式写路由没遮掉读代理。
        .route(
            "/api/secure-access-units",
            get(|| async { axum::Json(json!({ "status": "ok", "units": [] })) }).post(stub_echo),
        )
        .route(
            "/api/secure-access-units/import-from-business-unit",
            axum::routing::post(stub_echo),
        )
        .route("/api/secure-access-units/export", get(stub_echo))
        .route(
            "/api/secure-access-units/{unit_id}",
            get(stub_echo).patch(stub_echo),
        )
        .route(
            "/api/secure-access-units/{unit_id}/retire",
            axum::routing::post(stub_echo),
        )
        .route(
            "/api/secure-access-units/{unit_id}/pin",
            axum::routing::post(stub_echo),
        )
        .route(
            "/api/secure-access-units/{unit_id}/effective-ips",
            get(stub_echo),
        )
        .route(
            "/api/secure-access-systems",
            get(|| async { axum::Json(json!({ "status": "ok", "systems": [] })) }).post(stub_echo),
        )
        .route(
            "/api/secure-access-systems/{system_id}",
            get(stub_echo).patch(stub_echo),
        )
        .route(
            "/api/secure-access-systems/{system_id}/retire",
            axum::routing::post(stub_echo),
        )
        .route(
            "/api/secure-access-members",
            get(|| async { axum::Json(json!({ "status": "ok", "members": [] })) }).put(stub_echo),
        )
        .route(
            "/api/secure-access-members/{member_id}",
            axum::routing::delete(stub_echo),
        )
        .route(
            "/api/secure-access-members/{member_id}/exclude",
            axum::routing::post(stub_echo),
        )
        .route("/internal/evidence", get(stub_list))
        .route("/internal/flows", get(stub_flows))
        .route("/internal/flows/peers", get(stub_flows))
        .route("/internal/flows/aggregate", get(stub_flows))
        .route("/internal/flows/internal", get(stub_flows))
        .route(
            "/internal/evidence/{artifact_id}",
            get(stub_get).post(stub_presign),
        )
        .route(
            "/internal/evidence/{artifact_id}/content",
            get(stub_content),
        )
        // 证据服务开了写探针时的 /healthz 形状。
        .route(
            "/probe-healthz",
            get(|| async {
                axum::Json(json!({
                    "status": "ok",
                    "probe": {
                        "last_ok": true,
                        "last_at_ms": 1_700_000_000_000u64,
                        "last_latency_ms": 3,
                        "consecutive_failures": 0,
                        "purged_total": 7
                    }
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

#[derive(Debug, Clone)]
struct SeenRequest {
    path: String,
    query: HashMap<String, String>,
    authorization: Option<String>,
    evidence_tenant: Option<String>,
}

fn record_request(
    captured: &Arc<Mutex<Vec<SeenRequest>>>,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) {
    captured.lock().unwrap().push(SeenRequest {
        path: uri.path().to_string(),
        query: query.clone(),
        authorization: headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        evidence_tenant: headers
            .get("x-evidence-tenant")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    });
}

fn split_filter(query: &HashMap<String, String>, name: &str) -> Vec<String> {
    query
        .get(name)
        .map(|value| {
            value
                .split(',')
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn eni_fixture(id: &str, ip: &str, vpc: &str, host_id: &str, host_name: &str) -> Value {
    json!({
        "resource_id": format!("rid-{id}"),
        "resource_name": id,
        "external_ref": id,
        "cloud_account": "tencent:1300000000",
        "region": "ap-guangzhou",
        "status": "available",
        "vpc_external_ref": vpc,
        "network_domain_id": format!("domain-{vpc}"),
        "subnet_external_ref": format!("subnet-{vpc}"),
        "network_segment_id": format!("segment-{vpc}"),
        "network_segment_name": format!("{vpc}-a"),
        "attached_instance_external_ref": host_id,
        "attached_host_id": format!("host-{host_id}"),
        "attached_host_name": host_name,
        "private_ips": [{ "address": ip, "is_primary": true }],
        "security_group_ids": ["sg-id-1"],
        "security_group_names": ["allow-web"]
    })
}

fn public_address_fixture(id: &str, address: &str, eni_id: &str, private_ip: &str) -> Value {
    json!({
        "resource_id": format!("rid-{id}"),
        "resource_name": address,
        "address": address,
        "address_kind": "eip",
        "address_family": "ipv4",
        "cloud_account": "tencent:1300000000",
        "region": "ap-guangzhou",
        "provider": "tencent",
        "reported_status": "bind",
        "binding": {
            "target_resource_type": "network_interface",
            "target_resource_id": format!("rid-{eni_id}"),
            "target_external_ref": eni_id,
            "target_private_address": private_ip
        }
    })
}

/// 证据聚合 + atlas V2 过滤接口的真实 HTTP 桩：按过滤条件返回固定夹具，并记下收到的请求。
async fn spawn_attribution_stub(
    edges: Value,
    public_addresses: Vec<Value>,
    network_interfaces: Vec<Value>,
) -> (String, Arc<Mutex<Vec<SeenRequest>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));

    let aggregate_captured = captured.clone();
    let aggregate = Router::new().route(
        "/internal/flows/aggregate",
        get(
            move |uri: axum::http::Uri,
                  headers: HeaderMap,
                  Query(query): Query<HashMap<String, String>>| {
                let captured = aggregate_captured.clone();
                let edges = edges.clone();
                async move {
                    record_request(&captured, &uri, &headers, &query);
                    axum::Json(json!({
                        "plane": "full",
                        "total_edges": edges.as_array().map(|items| items.len()).unwrap_or(0),
                        "hidden_edges": 0,
                        "truncated": false,
                        "edges": edges,
                        "buckets": [],
                        "coverage": { "truncated_windows": 0, "partial_windows": 0 }
                    }))
                }
            },
        ),
    );

    let public_captured = captured.clone();
    let public_items = public_addresses;
    let network_captured = captured.clone();
    let network_items = network_interfaces;

    let app = aggregate
        .route(
            "/api/v2/public-addresses",
            get(
                move |uri: axum::http::Uri,
                      headers: HeaderMap,
                      Query(query): Query<HashMap<String, String>>| {
                    let captured = public_captured.clone();
                    let items = public_items.clone();
                    async move {
                        record_request(&captured, &uri, &headers, &query);
                        let requested: BTreeSet<String> =
                            split_filter(&query, "address").into_iter().collect();
                        let filtered: Vec<Value> = items
                            .into_iter()
                            .filter(|item| {
                                item["address"]
                                    .as_str()
                                    .is_some_and(|address| requested.contains(address))
                            })
                            .collect();
                        axum::Json(json!({
                            "status": "ok",
                            "data": { "items": filtered, "next_cursor": null }
                        }))
                    }
                },
            ),
        )
        .route(
            "/api/v2/network-interfaces",
            get(
                move |uri: axum::http::Uri,
                      headers: HeaderMap,
                      Query(query): Query<HashMap<String, String>>| {
                    let captured = network_captured.clone();
                    let items = network_items.clone();
                    async move {
                        record_request(&captured, &uri, &headers, &query);
                        let requested: BTreeSet<String> =
                            split_filter(&query, "private_ip").into_iter().collect();
                        let filtered: Vec<Value> = items
                            .into_iter()
                            .filter(|item| {
                                item["private_ips"].as_array().is_some_and(|ips| {
                                    ips.iter().any(|ip| {
                                        ip["address"]
                                            .as_str()
                                            .is_some_and(|address| requested.contains(address))
                                    })
                                })
                            })
                            .collect();
                        axum::Json(json!({
                            "status": "ok",
                            "data": { "items": filtered, "next_cursor": null }
                        }))
                    }
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), captured)
}

fn flow_edge(peer_addr: &str) -> Value {
    json!({
        "host_id": "host-a",
        "host_name": "app-1",
        "peer_addr": peer_addr,
        "protocol": "6",
        "peer_port": "443",
        "bytes_in": 10,
        "bytes_out": 20,
        "packets_in": 1,
        "packets_out": 2,
        "windows_in": 1,
        "windows_out": 1,
        "first_seen": "2026-12-22T00:00:00Z",
        "last_seen": "2026-12-22T00:05:00Z",
        "initiator": "unknown"
    })
}

async fn spawn_router(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.expect("oneshot");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn an_out_of_set_tenant_is_rejected_instead_of_being_silently_dropped() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    // 单客户站点：`t-001` 是唯一可用的客户；传别的 → 403（不再静默改用配置值）。
    let request = Request::builder()
        .uri("/api/evidence?tenant=t-999&kind=investigation_report")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");
}

#[tokio::test]
async fn single_tenant_site_uses_the_configured_default() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence?kind=investigation_report")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_query"], "kind=investigation_report");
    assert_eq!(body["seen_tenant"], "t-001");
    assert_eq!(body["seen_scopes"], "evidence:read");
    assert_eq!(body["seen_sensitivity"], "paths");
}

#[tokio::test]
async fn list_filter_by_command_id_is_passed_through() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence?cmd_id=cmd-filter-1")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 命令 id 是页面上的主筛选位：BFF 必须原样透传给证据服务。
    assert_eq!(body["seen_query"], "cmd_id=cmd-filter-1");
}

#[tokio::test]
async fn flow_queries_reach_the_evidence_read_port() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));

    let request = Request::builder()
        .uri("/api/flows?host_id=host-1&limit=2")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 浏览器传的筛选参数原样到上游；客户走 BFF 自己的身份头。
    assert_eq!(body["seen_query"], "host_id=host-1&limit=2");
    assert_eq!(body["seen_tenant"], "t-001");

    // `plane` 也原样透传：BFF 不维护第二份取值白名单，定义在证据服务（非法值由它回 400）。
    let request = Request::builder()
        .uri("/api/flows?plane=all&host_id=host-1")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_query"], "plane=all&host_id=host-1");

    // `tenant` 先拆出来校验：越界客户与证据接口同一道闸。
    let request = Request::builder()
        .uri("/api/flows?tenant=t-999&host_id=host-1")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");

    let request = Request::builder()
        .uri("/api/flows/peers?addr=1.1.1.1")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_query"], "addr=1.1.1.1");
    assert_eq!(body["seen_tenant"], "t-001");

    // 对端反查的平面同样透传（`all` 由证据服务拒，BFF 不替它判）。
    let request = Request::builder()
        .uri("/api/flows/peers?addr=1.1.1.1&plane=full")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_query"], "addr=1.1.1.1&plane=full");

    // 流量拓扑聚合：不带查询参数时也透传；带了参数仍原样到上游。
    let request = Request::builder()
        .uri("/api/flows/aggregate")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["seen_query"].is_null(),
        "无查询参数时不应拼问号：{body}"
    );
    assert_eq!(body["seen_tenant"], "t-001");

    let request = Request::builder()
        .uri("/api/flows/aggregate?host_id=host-1&min_bytes=1024&plane=full")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["seen_query"],
        "host_id=host-1&min_bytes=1024&plane=full"
    );
    assert_eq!(body["seen_tenant"], "t-001");

    // `tenant` 同样先拆出来校验，越界客户与其余流接口同一道闸。
    let request = Request::builder()
        .uri("/api/flows/aggregate?tenant=t-999&host_id=host-1")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");

    // 空 `tenant=` 在单客户站点回落默认值，且不留在透传查询串里。
    let request = Request::builder()
        .uri("/api/flows/aggregate?tenant=&plane=full")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_query"], "plane=full");
    assert_eq!(body["seen_tenant"], "t-001");

    let request = Request::builder()
        .uri("/api/flows/aggregate?tenant=")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["seen_query"].is_null(),
        "tenant 拆完后没有查询参数：{body}"
    );
    assert_eq!(body["seen_tenant"], "t-001");

    // 内网关注会话：与其余流接口同一套透传与租户闸。
    let request = Request::builder()
        .uri("/api/flows/internal?rule_id=internal-watch&traffic_role=forwarded")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["seen_query"],
        "rule_id=internal-watch&traffic_role=forwarded"
    );
    assert_eq!(body["seen_tenant"], "t-001");

    let request = Request::builder()
        .uri("/api/flows/internal")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["seen_query"].is_null(), "{body}");
    assert_eq!(body["seen_tenant"], "t-001");

    let request = Request::builder()
        .uri("/api/flows/internal?tenant=t-999&rule_id=r")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");

    // 聚合端点也走同一道操作者头闸门。
    let request = Request::builder()
        .uri("/api/flows/aggregate")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn flow_attribution_classifies_exact_ambiguous_unresolved_and_enriches_public_bindings() {
    let edges = json!([
        flow_edge("10.0.0.1"),
        flow_edge("10.0.0.2"),
        flow_edge("203.0.113.5"),
        flow_edge("10.9.9.9"),
        flow_edge("not-an-ip"),
    ]);
    let interfaces = vec![
        eni_fixture("eni-1", "10.0.0.1", "vpc-1", "ins-1", "node-a"),
        eni_fixture("eni-2", "10.0.0.2", "vpc-1", "ins-2", "node-b"),
        eni_fixture("eni-3", "10.0.0.2", "vpc-2", "ins-3", "node-c"),
    ];
    let public_addresses = vec![public_address_fixture(
        "pa-1",
        "203.0.113.5",
        "eni-1",
        "10.0.0.1",
    )];
    let (base, captured) = spawn_attribution_stub(edges, public_addresses, interfaces).await;
    let cfg = config_with_atlas(base.clone(), base, Some("atlas-token".to_string()));
    let app = api::router(state(cfg));

    let request = Request::builder()
        .uri("/api/flows/aggregate/attributed?plane=full&limit=10")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["edges"].as_array().unwrap().len(), 5);
    assert_eq!(body["plane"], "full");

    let attribution = |address: &str| -> Value {
        body["attributions"]
            .as_array()
            .unwrap_or_else(|| panic!("missing attributions: {body}"))
            .iter()
            .find(|item| item["address"] == address)
            .cloned()
            .unwrap_or_else(|| panic!("missing attribution for {address}: {body}"))
    };

    let exact_private = attribution("10.0.0.1");
    assert_eq!(exact_private["match_kind"], "exact", "{exact_private}");
    assert_eq!(exact_private["candidate"]["kind"], "network_interface");
    assert_eq!(exact_private["candidate"]["external_ref"], "eni-1");
    assert_eq!(exact_private["candidate"]["vpc_external_ref"], "vpc-1");
    assert_eq!(exact_private["candidate"]["attached_host_name"], "node-a");
    assert_eq!(
        exact_private["candidate"]["network_segment_name"],
        "vpc-1-a"
    );
    assert_eq!(
        exact_private["candidate"]["security_group_names"][0],
        "allow-web"
    );

    let ambiguous = attribution("10.0.0.2");
    assert_eq!(ambiguous["match_kind"], "ambiguous", "{ambiguous}");
    let candidates = ambiguous["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 2, "{ambiguous}");
    let mut vpcs: Vec<&str> = candidates
        .iter()
        .map(|item| item["vpc_external_ref"].as_str().unwrap())
        .collect();
    vpcs.sort();
    assert_eq!(vpcs, vec!["vpc-1", "vpc-2"]);

    let public = attribution("203.0.113.5");
    assert_eq!(public["match_kind"], "exact", "{public}");
    assert_eq!(public["candidate"]["kind"], "public_address");
    assert_eq!(public["candidate"]["address"], "203.0.113.5");
    assert_eq!(
        public["candidate"]["binding"]["network_interface"]["external_ref"],
        "eni-1"
    );
    assert_eq!(
        public["candidate"]["binding"]["network_interface"]["vpc_external_ref"],
        "vpc-1"
    );

    for address in ["10.9.9.9", "not-an-ip"] {
        let unresolved = attribution(address);
        assert_eq!(unresolved["match_kind"], "unresolved", "{unresolved}");
        assert!(unresolved.get("candidate").is_none(), "{unresolved}");
        assert!(unresolved.get("candidates").is_none(), "{unresolved}");
    }

    let seen = captured.lock().unwrap();
    let evidence_requests: Vec<&SeenRequest> = seen
        .iter()
        .filter(|item| item.path == "/internal/flows/aggregate")
        .collect();
    assert_eq!(evidence_requests.len(), 1);
    assert_eq!(
        evidence_requests[0].evidence_tenant.as_deref(),
        Some("t-001")
    );
    assert_eq!(
        evidence_requests[0].query.get("plane").map(String::as_str),
        Some("full")
    );
    assert_eq!(
        evidence_requests[0].query.get("limit").map(String::as_str),
        Some("10")
    );

    let atlas_requests: Vec<&SeenRequest> = seen
        .iter()
        .filter(|item| item.path.starts_with("/api/v2/"))
        .collect();
    assert_eq!(atlas_requests.len(), 2, "{atlas_requests:?}");
    for request in &atlas_requests {
        assert_eq!(request.authorization.as_deref(), Some("Bearer atlas-token"));
        assert_eq!(
            request.query.get("tenant").map(String::as_str),
            Some("t-001")
        );
        assert_eq!(request.query.get("limit").map(String::as_str), Some("500"));
    }
    let public_request = atlas_requests
        .iter()
        .find(|item| item.path == "/api/v2/public-addresses")
        .expect("public-addresses request");
    let addresses = split_filter(&public_request.query, "address");
    assert!(addresses.contains(&"203.0.113.5".to_string()));
    assert!(!addresses.contains(&"not-an-ip".to_string()));
    let network_request = atlas_requests
        .iter()
        .find(|item| item.path == "/api/v2/network-interfaces")
        .expect("network-interfaces request");
    let private_ips = split_filter(&network_request.query, "private_ip");
    assert!(private_ips.contains(&"10.0.0.1".to_string()));
    assert!(private_ips.contains(&"203.0.113.5".to_string()));
    assert!(!private_ips.contains(&"not-an-ip".to_string()));
}

#[tokio::test]
async fn flow_attribution_chunks_atlas_ip_filters() {
    let edges = Value::Array(
        (0..201)
            .map(|index| flow_edge(&format!("10.1.{}.{}", index / 250, index % 250 + 1)))
            .collect(),
    );
    let (base, captured) = spawn_attribution_stub(edges, Vec::new(), Vec::new()).await;
    let cfg = config_with_atlas(base.clone(), base, None);
    let app = api::router(state(cfg));

    let request = Request::builder()
        .uri("/api/flows/aggregate/attributed")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["attributions"].as_array().unwrap().len(), 201);
    assert!(
        body["attributions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["match_kind"] == "unresolved")
    );

    let seen = captured.lock().unwrap();
    let public_requests: Vec<&SeenRequest> = seen
        .iter()
        .filter(|item| item.path == "/api/v2/public-addresses")
        .collect();
    let network_requests: Vec<&SeenRequest> = seen
        .iter()
        .filter(|item| item.path == "/api/v2/network-interfaces")
        .collect();
    assert_eq!(public_requests.len(), 2, "201 个地址按 200 分两批");
    assert_eq!(network_requests.len(), 2);
    for request in public_requests {
        assert!(split_filter(&request.query, "address").len() <= 200);
    }
    for request in network_requests {
        assert!(split_filter(&request.query, "private_ip").len() <= 200);
    }
}

#[tokio::test]
async fn flow_attribution_requires_atlas_and_passes_through_evidence_errors() {
    // 没配 atlas：明确 404，不先去打证据服务。
    let (base, captured) = spawn_attribution_stub(
        Value::Array(vec![flow_edge("10.0.0.1")]),
        Vec::new(),
        Vec::new(),
    )
    .await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/flows/aggregate/attributed")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "atlas_not_configured");
    assert!(captured.lock().unwrap().is_empty());

    // 证据服务的 400 原样透传，不被 BFF 当成 502。
    let error_stub = spawn_router(Router::new().route(
        "/internal/flows/aggregate",
        get(|| async {
            (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "error": { "code": "flow_query_invalid", "message": "bad filter" }
                })),
            )
        }),
    ))
    .await;
    let app = api::router(state(config_with_atlas(
        error_stub.clone(),
        error_stub,
        Some("atlas-token".to_string()),
    )));
    let request = Request::builder()
        .uri("/api/flows/aggregate/attributed?plane=bad")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "flow_query_invalid");

    // atlas 自己的错误变成 502（归因是必需输出，不静默降级成 unresolved）。
    let atlas_error_stub = spawn_router(
        Router::new()
            .route(
                "/internal/flows/aggregate",
                get(|| async {
                    axum::Json(json!({
                        "plane": "internet",
                        "total_edges": 1,
                        "hidden_edges": 0,
                        "truncated": false,
                        "edges": [flow_edge("10.0.0.1")],
                        "buckets": [],
                        "coverage": { "truncated_windows": 0, "partial_windows": 0 }
                    }))
                }),
            )
            .route(
                "/api/v2/public-addresses",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            ),
    )
    .await;
    let app = api::router(state(config_with_atlas(
        atlas_error_stub.clone(),
        atlas_error_stub,
        Some("atlas-token".to_string()),
    )));
    let request = Request::builder()
        .uri("/api/flows/aggregate/attributed")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"]["code"], "field_upstream_failed");
}

#[tokio::test]
async fn missing_operator_header_is_401() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "field_operator_missing");
}

#[tokio::test]
async fn cred_mode_rejects_a_missing_bearer_token() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Cred)));
    let request = Request::builder()
        .uri("/api/evidence")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    // 没有「不校验」这一档：cred 模式下没 token 就是 401，且原因与「token 不认识」分开。
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "field_credential_missing");
}

#[tokio::test]
async fn presign_is_passed_through() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .method("POST")
        .uri("/api/evidence/art_01ABC:presign")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["artifact_id"], "art_01ABC");
    assert_eq!(body["expires_in_seconds"], 60);
}

#[tokio::test]
async fn a_command_id_is_passed_through_as_the_read_key() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let command_id = "cmd_agent-001_investigate_45";

    // 发起调查的人手里只有命令 id：BFF 不能把它当成非法证据 id 排掉。
    let request = Request::builder()
        .uri(format!("/api/evidence/{command_id}"))
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["artifact_id"], command_id);

    // 签名 / 正文走同一条定位规则（`{cmd_id}:presign` 由路由整体吃下来）。
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api/evidence/{command_id}:presign"))
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["artifact_id"], command_id);
}

#[tokio::test]
async fn evidence_openapi_describes_the_browser_facing_read_surface() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));

    // 和别的 `/api/*` 一样只有一道门：没有令牌就不给清单。
    let request = Request::builder()
        .uri("/api/evidence/openapi.json")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let request = Request::builder()
        .uri("/api/evidence/openapi.json")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["openapi"], "3.1.0");
    assert_eq!(body["info"]["title"], "数据场 · 证据读取 API");

    // 清单里必须是浏览器**真能调**的路径（证据服务 `/internal/*` 不能出现在这里）。
    for path in [
        "/api/evidence",
        "/api/evidence/capabilities",
        "/api/evidence/{cmd_id}",
        "/api/evidence/{cmd_id}:presign",
        "/api/evidence/{cmd_id}/content",
        "/api/flows",
        "/api/flows/peers",
        "/api/flows/aggregate",
        "/api/flows/aggregate/attributed",
        "/api/flows/internal",
    ] {
        assert!(body["paths"].get(path).is_some(), "missing {path}: {body}");
    }
    // 详情读的路径参数是**调查命令 id**：发起调查的人手里只有它（证据 id 只做兼容）。
    assert_eq!(
        body["paths"]["/api/evidence/{cmd_id}"]["get"]["parameters"][0]["name"],
        "cmd_id"
    );
    // 列表页也是 cmd_id 主位：第一个查询参数就是它。
    assert_eq!(
        body["paths"]["/api/evidence"]["get"]["parameters"][0]["name"],
        "cmd_id"
    );
    // 流记录的「观测面」：列表支持 all，对端反查**不支持**（两族相加）。
    let params = |path: &str| -> Vec<Value> {
        body["paths"][path]["get"]["parameters"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let plane = |path: &str| -> Value {
        params(path)
            .into_iter()
            .find(|item| item["name"] == "plane")
            .unwrap_or(Value::Null)
    };
    assert_eq!(
        plane("/api/flows")["schema"]["enum"],
        json!(["internet", "full", "all"]),
        "列表 plane 要写成三个取值"
    );
    assert_eq!(
        plane("/api/flows")["schema"]["default"],
        json!("internet"),
        "缺省保持历史口径（一端是公网）"
    );
    assert_eq!(
        plane("/api/flows/peers")["schema"]["enum"],
        json!(["internet", "full"]),
        "对端反查不能收 `all`：那正是两族相加"
    );
    assert_eq!(
        plane("/api/flows/aggregate")["schema"]["enum"],
        json!(["internet", "full"]),
        "聚合视图不能收 `all`：两个面不得混算"
    );
    // 聚合响应的 schema 与关键参数（桶宽 / 阈值）都在清单里。
    assert!(
        body["components"]["schemas"]
            .get("FlowAggregatePage")
            .is_some()
    );
    assert!(body["components"]["schemas"].get("FlowEdgeRow").is_some());
    assert!(
        body["components"]["schemas"]
            .get("InternalFlowPage")
            .is_some()
    );
    assert!(
        body["components"]["schemas"]
            .get("InternalFlowRow")
            .is_some()
    );
    let internal_params = params("/api/flows/internal");
    for name in [
        "rule_id",
        "traffic_role",
        "instigated_by",
        "initiated_direction",
        "since",
        "until",
    ] {
        assert!(
            internal_params.iter().any(|item| item["name"] == name),
            "missing internal flow parameter {name}"
        );
    }
    assert_eq!(
        body["paths"]["/api/flows/internal"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/InternalFlowPage"
    );
    let aggregate_params = params("/api/flows/aggregate");
    for name in ["min_bytes", "limit", "bucket_seconds", "port", "peer_port"] {
        assert!(
            aggregate_params.iter().any(|item| item["name"] == name),
            "missing aggregate parameter {name}"
        );
    }
    assert_eq!(
        body["paths"]["/api/flows/aggregate"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/FlowAggregatePage"
    );
    // 归因端点：参数与聚合一致，响应是带 attributions 的完整对象。
    let attributed_params = params("/api/flows/aggregate/attributed");
    for name in ["min_bytes", "limit", "bucket_seconds", "plane", "peer_port"] {
        assert!(
            attributed_params.iter().any(|item| item["name"] == name),
            "missing attributed parameter {name}"
        );
    }
    assert_eq!(
        body["paths"]["/api/flows/aggregate/attributed"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/FlowAttributedAggregatePage"
    );
    for schema in [
        "FlowAttributedAggregatePage",
        "FlowAddressAttribution",
        "FlowAddressAttributionExact",
        "FlowAddressAttributionAmbiguous",
        "FlowAddressAttributionUnresolved",
        "AttributionCandidate",
        "AttributionNetworkInterface",
        "AttributionPublicAddress",
        "AttributionPublicAddressBinding",
    ] {
        assert!(
            body["components"]["schemas"].get(schema).is_some(),
            "missing schema {schema}"
        );
    }
    assert!(
        body["components"]["schemas"]["Error"]["properties"]["error"]["properties"]["code"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "atlas_not_configured")
    );
    assert_eq!(
        body["paths"]["/api/evidence/{cmd_id}:presign"]["post"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/PresignResult"
    );
    // 文档级鉴权：页面据此给每个接口打「需要令牌」。
    assert_eq!(body["security"][0]["bearerAuth"], json!([]));
}

#[tokio::test]
async fn health_reports_unconfigured_domains() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base.clone(), AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/health")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sources"]["evidence"]["status"], "ok");
    assert_eq!(body["sources"]["atlas"]["status"], "not_configured");
    assert_eq!(body["sources"]["metrics"]["status"], "not_configured");
    assert_eq!(body["sources"]["devices"]["status"], "not_configured");

    // 接口可用性：读端点探的是一次**真实读**（鉴权 + PG 索引都会走到），
    // 写端点与 atlas 没配地址时显式 `not_configured`。
    let interfaces = body["interfaces"].as_array().expect("interfaces array");
    assert_eq!(interfaces.len(), 6, "{body}");
    assert_eq!(interfaces[0]["id"], "evidence_read");
    assert_eq!(interfaces[0]["status"], "ok", "{body}");
    assert!(interfaces[0]["latency_ms"].is_u64());
    assert!(interfaces[0]["checked_at_ms"].is_u64());
    // 读端点探的是一次真读（不是只戳 /healthz），且告诉页面这一次验到了哪一层。
    assert_eq!(
        interfaces[0]["url"],
        format!("{base}/internal/evidence?limit=1")
    );
    assert!(!interfaces[0]["covers"].as_str().unwrap_or("").is_empty());
    // 流量读取：与证据读同一套真读探针（空结果是 200，不代表故障）。
    assert_eq!(interfaces[1]["id"], "flows_read");
    assert_eq!(interfaces[1]["status"], "ok", "{body}");
    assert_eq!(
        interfaces[1]["url"],
        format!("{base}/internal/flows?limit=1")
    );
    assert_eq!(interfaces[2]["id"], "evidence_write");
    assert_eq!(interfaces[2]["status"], "not_configured");
    assert_eq!(interfaces[3]["id"], "atlas");
    assert_eq!(interfaces[3]["status"], "not_configured");
    assert_eq!(interfaces[4]["id"], "metrics");
    assert_eq!(interfaces[4]["status"], "not_configured");
    // 凭据：ingress 模式不参与认证，但条目要在，页面才知道这一域存在。
    assert_eq!(interfaces[5]["id"], "credentials");
    assert_eq!(interfaces[5]["status"], "not_configured");
}

#[tokio::test]
async fn interfaces_are_probed_when_configured() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base.clone(),
        auth_token: None,
        sink_url: None,
    });
    cfg.integration.sink_health_url = Some(format!("{base}/healthz"));
    cfg.metrics = Some(MetricsConfig {
        base_url: base.clone(),
        write_url: None,
    });
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/health")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for entry in body["interfaces"].as_array().expect("interfaces array") {
        // `credentials` 看的是本进程手里的状态，不发请求，所以没有延迟；
        // 这个用例只验「配了地址的都能探通」。
        if entry["id"] == "credentials" {
            assert_eq!(entry["status"], "not_configured", "{body}");
            continue;
        }
        assert_eq!(entry["status"], "ok", "{body}");
        assert!(entry["latency_ms"].is_u64(), "{body}");
    }
}

#[tokio::test]
async fn integration_page_shows_the_sink_contract() {
    let base = spawn_stub().await;
    let mut cfg = config(base, AuthMode::Ingress);
    cfg.integration.sink_url = Some("http://10.0.0.5:18800".to_string());
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/integration")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["evidence"]["write_url"],
        "http://10.0.0.5:18800/internal/evidence"
    );
    assert_eq!(body["evidence"]["auth"], "none");
    // 租户就是客户：这一格现在给的是客户 id。
    assert_eq!(body["evidence"]["customer"], "t-001");
    assert_eq!(body["evidence"]["record"]["cust_id"], "t-001");
    assert_eq!(body["evidence"]["record"]["cmd_id"], "cmd-20261105-001");

    // 主机流记录：同一写端口、不同路径；两字段（cust_id + body），复用证据连接器。
    assert_eq!(
        body["flows"]["write_url"],
        "http://10.0.0.5:18800/internal/flows"
    );
    assert_eq!(body["flows"]["auth"], "none");
    assert_eq!(body["flows"]["customer"], "t-001");
    assert_eq!(body["flows"]["record"][0]["cust_id"], "t-001");
    assert_eq!(body["flows"]["limits"]["records_per_request"], 4096);
    assert_eq!(
        body["flows"]["limits"]["body_bytes_per_request"],
        4 * 1024 * 1024
    );
    assert_eq!(body["flows"]["suggested_batch_size"], 64);
    assert_eq!(body["flows"]["connector"], "wist-field-evidence");

    // 接入页不再下发连接器定义：统一复用现成的 `http_sink`，BFF 只给环境变量。
    assert!(body["warp_parse"]["connector"].is_null());
    assert!(body["warp_parse"]["sink_group"].is_null());
    assert_eq!(
        body["warp_parse"]["env"]["EVIDENCE_SINK_URL"],
        "http://10.0.0.5:18800"
    );
}

#[tokio::test]
async fn integration_page_shows_the_metrics_endpoint_from_config() {
    // 运行指标的接入样板不能再手写地址：写端点来自 `[metrics] write_url`，
    // 变量名与导入路径来自 BFF 的一处常量。
    let base = spawn_stub().await;
    let mut cfg = config(base, AuthMode::Ingress);
    cfg.metrics = Some(MetricsConfig {
        base_url: "http://metrics:8428".to_string(),
        write_url: Some("http://10.0.0.5:18428/".to_string()),
    });
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/integration")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 尾斜杠被去掉：页面会自己拼 `${ENV}/api/v1/import`。
    assert_eq!(body["metrics"]["write_url"], "http://10.0.0.5:18428");
    assert_eq!(body["metrics"]["import_path"], "/api/v1/import");
    assert_eq!(body["metrics"]["env"], "CONSOLE_VM_ENDPOINT");
    // 数据面进程要看到的环境变量同步下发。
    assert_eq!(
        body["warp_parse"]["env"]["CONSOLE_VM_ENDPOINT"],
        "http://10.0.0.5:18428"
    );
}

#[tokio::test]
async fn metrics_block_is_null_when_no_dataplane_address_is_configured() {
    // 没配就**不展示写入样板**，而不是编一个占位地址 ——
    // 占位地址被 copy 出去就是「接完了但没数据」。
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.metrics = Some(MetricsConfig {
        base_url: base,
        write_url: None,
    });
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/integration")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["metrics"].is_null());
    assert!(body["warp_parse"]["env"]["CONSOLE_VM_ENDPOINT"].is_null());
}

#[tokio::test]
async fn atlas_is_probed_when_configured() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/health")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sources"]["atlas"]["status"], "ok");
}

#[tokio::test]
async fn capabilities_report_the_file_backend() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/capabilities")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // `objects.kind = file`：没有签名 URL，页面直接走 BFF 代理读，不再先撞一次 501。
    assert_eq!(body["objects_kind"], "file", "{body}");
    assert_eq!(body["presign_supported"], false, "{body}");
}

#[tokio::test]
async fn capabilities_leave_the_old_behaviour_when_the_backend_is_unknown() {
    // 老证据服务的 /healthz 不报 `objects`：不能因此把签名路径判死，
    // 否则切回 s3 的部署反而读不了正文。
    // 0.3.0 起口径改了：只有**明确报了 `s3`** 才声明可签名——
    // 多客户部署可能是 `mixed`（部分客户在本地目录），判宽了页面会先吃一个 501；
    // 而 `file` / `mixed` / 不知道 都能被 BFF 代理读出来（`/api/evidence/{id}/content`）。
    let base = spawn_stub_with_healthz(json!({ "status": "ok" })).await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/capabilities")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["objects_kind"].is_null(), "{body}");
    assert_eq!(body["presign_supported"], false, "{body}");
}

#[tokio::test]
async fn capabilities_report_mixed_backends_as_not_signable() {
    // 多客户站点：至少一个客户在本地目录上，签名一定签不出来。
    let base = spawn_stub_with_healthz(json!({
        "status": "ok",
        "objects": { "kind": "mixed" },
        "cells": [{ "cust_id": "c-001", "index": "postgres", "objects": "file" }],
    }))
    .await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/capabilities")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["objects_kind"], "mixed", "{body}");
    assert_eq!(body["presign_supported"], false, "{body}");
}

#[tokio::test]
async fn healthz_reports_the_shape_without_leaking_the_customer_ids() {
    // `/healthz` 不需任何身份（容器的健康检查要能打）：只报形态与数量，
    // 不能把客户清单当成未认证的“越权目录”送出去。
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["customers"]["mode"], "multi", "{body}");
    assert_eq!(body["customers"]["count"], 2, "{body}");
    assert!(
        body["customers"].get("ids").is_none(),
        "未认证的 /healthz 不能回显客户 id：{body}"
    );
    assert_eq!(body["auth"], "ingress", "{body}");
    // 默认租户是服务端兜底，不外露（与 `/api/session` 同一条纪律）。
    assert!(body.get("default_tenant").is_none(), "{body}");

    // 具体清单只给有身份的人（运维排障看的就是这个）。
    let (status, body) = call(&app, operator_get("/api/health")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["customers"]["mode"], "multi", "{body}");
    assert_eq!(
        body["customers"]["ids"],
        json!(["t-001", "t-002"]),
        "{body}"
    );
    assert!(body.get("default_tenant").is_none(), "{body}");
}

#[tokio::test]
async fn capabilities_require_the_operator_header() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/capabilities")
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn content_is_proxied_through_the_bff() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/art_01ABC/content")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 原文由 BFF 从证据服务取回、原样交出；浏览器不碰预签名 URL。
    assert_eq!(body["artifact_id"], "art_01ABC");
    assert_eq!(body["body"], "original-report");
}

#[tokio::test]
async fn content_requires_the_operator_header() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/art_01ABC/content")
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn proxied_content_is_not_cacheable() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/evidence/art_01ABC/content")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK);
    // 证据正文不能进浏览器 / 中间代理的缓存。
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
}

#[tokio::test]
async fn write_interface_reports_the_probe() {
    // 证据服务的 /healthz 带 probe 块时，接口可用性那一行要能看出「真的写进去了」。
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.integration.sink_health_url = Some(format!("{base}/probe-healthz"));
    let app = api::router(state(cfg));
    let request = Request::builder()
        .uri("/api/health")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let write = body["interfaces"]
        .as_array()
        .expect("interfaces")
        .iter()
        .find(|entry| entry["id"] == "evidence_write")
        .expect("evidence_write entry");
    let detail = write["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("写探针"), "{detail}");
    assert!(detail.contains("成功"), "{detail}");
}

#[tokio::test]
async fn atlas_reads_go_through_the_bff() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    // 没有身份 → 401：资产数据面与其它 /api/* 是同一道门。
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/atlas/hosts")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // 有身份 → 透传 atlas 的响应，并加 no-store。
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/atlas/hosts")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["hosts"].as_array().unwrap().len(), 0);

    // 写端点前缀（/internal/*）不经过 BFF 暴露给浏览器。
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/atlas/internal/atlas")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "atlas_path_invalid");
}

#[tokio::test]
async fn business_unit_reads_are_not_shadowed_by_their_write_routes() {
    // 写面挂在 `/api/atlas/business-units` 这类静态路径上，而读面走 `/api/atlas/{*rest}` 通配。
    // axum 静态段优先：写路由如果只挂 POST，同一路径的 GET 会变成 405，页面拉列表就挂了。
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    for uri in [
        "/api/atlas/business-units",
        "/api/atlas/business-memberships",
        "/api/atlas/secure-access-units",
        "/api/atlas/secure-access-units/export",
        "/api/atlas/secure-access-systems",
        "/api/atlas/secure-access-units/11111111-1111-4111-8111-111111111111/effective-ips",
        "/api/atlas/secure-access-members",
    ] {
        let (status, body) = call(
            &app,
            Request::builder()
                .uri(uri)
                .header("x-console-operator", "zhangsan")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        assert_eq!(body["status"], "ok", "{uri}: {body}");
    }
}

/// 自注册闸门：没有 cred 材料时业务面一律 503，只留 `/__init`（与容器的 `/healthz`）。
///
/// 这一条防的是"半可用现场"：页面能打开、接口永远 401，运维只能猜。
#[tokio::test]
async fn an_uninitialized_service_serves_only_the_init_page() {
    let dir = std::env::temp_dir().join(format!(
        "wist-console-init-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0),
        // macOS 的 `SystemTime` 只到微秒：只靠时间戳，两个测试会撞同一目录。
        {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        }
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cred_file = dir.join("cred.toml");
    std::fs::write(
        &cred_file,
        r#"
[verify]
audience = "wist-console"
allowed_issuers = ["wist-cred"]
roles = ["read"]

[init]
setup_code = "crp_test_setup_code"

[publish]
endpoint = "https://console.internal:18802/api/v1/internal/credentials"
"#,
    )
    .expect("cred.toml");

    let runtime = wist_field_api::credentials::build(&wist_field_api::config::CredentialsConfig {
        file: cred_file,
        listen_addr: "127.0.0.1:0".to_string(),
        store_path: dir.join("credentials.json"),
        required_roles: vec!["read".to_string()],
        trust_anchors: Vec::new(),
    })
    .expect("credentials");
    assert!(!runtime.is_initialized());

    let base = spawn_stub().await;
    let mut app_state = state(config(base, AuthMode::Cred));
    app_state.credentials = Some(Arc::new(runtime));
    let app = api::router(app_state);

    // 业务面 → 503，并给出可执行的下一步（去 /__init），而不是 401。
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/evidence")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "peer_not_initialized");

    // 容器的健康检查不能被闸门拦住，否则 compose 会一直重启。
    let (status, _) = call(
        &app,
        Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 初始化页本身可用。
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/__init")
            .header("accept", "application/json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "uninitialized");

    // 登录端点也在这道门后面：没材料时连令牌都没得验。
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"token":"wcr_x"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "peer_not_initialized");

    let _ = std::fs::remove_dir_all(&dir);
}

/// 运行中把材料删掉 → 门后面的 503 要说清「重新注册后必须重启」。
///
/// 这条文案是现场**唯一**能看到的状态描述：`/api/health` 自己也在这道门后面。
#[tokio::test]
async fn deleting_materials_at_runtime_is_reported_in_the_503_body() {
    fn write_materials(dir: &std::path::Path) {
        use wist_pki::CertificateAuthority;
        wist_pki::tls::install_crypto_provider();

        let (authority, ca_pem, _key) = CertificateAuthority::generate("Stub CA").expect("ca");
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "console.internal".to_string());
        let csr = params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem");
        let issued = authority
            .issue_server_certificate(&csr, &["console.internal".to_string()], 3600)
            .expect("issue");
        std::fs::write(dir.join("server.crt"), &issued.certificate_pem).expect("cert");
        std::fs::write(dir.join("server.key"), key.serialize_pem()).expect("key");
        std::fs::write(dir.join("client-ca.pem"), &ca_pem).expect("ca");
    }

    let dir = std::env::temp_dir().join(format!(
        "wist-console-gone-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0),
        {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        }
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    write_materials(&dir);
    let cred_file = dir.join("cred.toml");
    std::fs::write(
        &cred_file,
        r#"
[identity]
cert = "server.crt"
key = "server.key"
client_ca = "client-ca.pem"

[verify]
audience = "wist-console"
allowed_issuers = ["wist-cred"]
roles = ["read"]
"#,
    )
    .expect("cred.toml");

    let runtime = Arc::new(
        wist_field_api::credentials::build(&wist_field_api::config::CredentialsConfig {
            file: cred_file,
            listen_addr: "127.0.0.1:0".to_string(),
            store_path: dir.join("credentials.json"),
            required_roles: vec!["read".to_string()],
            trust_anchors: Vec::new(),
        })
        .expect("credentials"),
    );
    assert!(runtime.is_initialized());

    let base = spawn_stub().await;
    let mut app_state = state(config(base, AuthMode::Cred));
    app_state.credentials = Some(runtime);
    let app = api::router(app_state);

    for name in ["server.crt", "server.key", "client-ca.pem"] {
        std::fs::remove_file(dir.join(name)).expect("remove");
    }

    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/evidence")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "peer_not_initialized");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("RESTART"), "{message}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// 登录端点：把令牌换成身份/权限（由 `wist-cred-peer` 提供契约）。
///
/// 这里只验“宿主挂对了、状态码与错误码符合契约”；令牌有效/角色不足/摘要表故障
/// 由 `wist-cred-peer` 自己的用例覆盖（它才是这段逻辑的归属地）。
#[tokio::test]
async fn login_endpoint_reports_the_peer_contract() {
    fn write_materials(dir: &std::path::Path) {
        use wist_pki::CertificateAuthority;
        wist_pki::tls::install_crypto_provider();

        let (authority, ca_pem, _key) = CertificateAuthority::generate("Stub CA").expect("ca");
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "console.internal".to_string());
        let csr = params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem");
        let issued = authority
            .issue_server_certificate(&csr, &["console.internal".to_string()], 3600)
            .expect("issue");
        std::fs::write(dir.join("server.crt"), &issued.certificate_pem).expect("cert");
        std::fs::write(dir.join("server.key"), key.serialize_pem()).expect("key");
        std::fs::write(dir.join("client-ca.pem"), &ca_pem).expect("ca");
    }

    let dir = std::env::temp_dir().join(format!(
        "wist-console-login-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0),
        {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        }
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    write_materials(&dir);
    let cred_file = dir.join("cred.toml");
    std::fs::write(
        &cred_file,
        r#"
[identity]
cert = "server.crt"
key = "server.key"
client_ca = "client-ca.pem"

[verify]
audience = "wist-console"
allowed_issuers = ["wist-cred"]
roles = ["read"]
"#,
    )
    .expect("cred.toml");

    let runtime = Arc::new(
        wist_field_api::credentials::build(&wist_field_api::config::CredentialsConfig {
            file: cred_file,
            listen_addr: "127.0.0.1:0".to_string(),
            store_path: dir.join("credentials.json"),
            required_roles: vec!["read".to_string()],
            trust_anchors: Vec::new(),
        })
        .expect("credentials"),
    );

    let base = spawn_stub().await;
    let mut app_state = state(config(base, AuthMode::Cred));
    app_state.credentials = Some(runtime);
    let app = api::router(app_state);

    // 没带令牌 → 401 credential_missing（不是“field_credential_*”：这是登录端点，
    // 契约由 cred-peer 统一，中心/ingest 接入时同一个语义）。
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/login")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "credential_missing");

    // 令牌不认识 → 401 credential_invalid（不区分过期/撤销/audience）。
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"token":"wcr_nope"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "credential_invalid");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn metrics_page_reads_the_compute_zone_victoria_metrics() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.metrics = Some(MetricsConfig {
        base_url: base.clone(),
        write_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/metrics")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 存储目录：名字 + 序列数（页面按前缀分组）。
    assert_eq!(body["totals"]["names"], 2, "{body}");
    assert_eq!(body["totals"]["series"], 2, "{body}");
    assert_eq!(body["totals"]["agents"], 1, "{body}");
    assert_eq!(body["window_seconds"], 300);

    // 即时值：单位在 BFF 就换算成页面口径（百分比 / 毫秒），前端不做算术。
    let agent = &body["agents"][0];
    assert_eq!(agent["agent_id"], "agent-a");
    assert_eq!(agent["labels"]["env"], "dev");
    assert_eq!(agent["series"], 42);
    assert_eq!(agent["samples"], 10);
    assert!((agent["cpu_percent"].as_f64().unwrap() - 8.16).abs() < 1e-6);
    assert_eq!(agent["cpu_cores"], 8.0);
    assert_eq!(agent["memory_bytes"], 104_857_600.0);
    assert_eq!(agent["admin_latency_ms"], 15.0);
    // 采集记账按 outcome 汇总；`target_kind` 不进身份 label。
    // 「采集目标」只算真正试过的（succeeded + failed）：`dropped` 单列，
    // 混进来会把目标数虚增（153 个容器 / 丢 150 → 曾显示 303）。
    assert_eq!(agent["collect_targets"], 3.0);
    assert_eq!(agent["collect_dropped"], 1.0);
    assert!(agent["labels"].get("target_kind").is_none(), "{body}");
}

#[tokio::test]
async fn metrics_without_a_store_is_503_not_an_error_page() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let (status, body) = call(
        &app,
        Request::builder()
            .uri("/api/metrics")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    // 「这一域还没接」与「存储坏了」必须分开：前者是 503 + 明确缺哪个配置项。
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "metrics_not_configured");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("metrics.base_url")
    );
}

// ── 多客户（M1.5）：`?tenant=` 校验与 `/api/session` ────────────────────

fn config_with_tenants(
    base_url: String,
    mode: AuthMode,
    default_tenant: Option<&str>,
    allowed: &[&str],
) -> Config {
    let mut cfg = config(base_url, mode);
    cfg.evidence.default_tenant = default_tenant.map(str::to_string);
    cfg.evidence.allowed_tenants = allowed.iter().map(|t| t.to_string()).collect();
    cfg
}

fn operator_get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn multi_tenant_site_requires_an_explicit_tenant() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(&app, operator_get("/api/evidence")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "tenant_required");
}

#[tokio::test]
async fn multi_tenant_site_routes_to_the_requested_tenant() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(&app, operator_get("/api/evidence?tenant=t-002&kind=x")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-002");
    // `tenant` 不能当成过滤条件透传给证据服务。
    assert_eq!(body["seen_query"], "kind=x");
}

#[tokio::test]
async fn multi_tenant_site_rejects_a_tenant_outside_the_set() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(&app, operator_get("/api/evidence?tenant=t-999")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");
}

#[tokio::test]
async fn session_lists_tenants_and_never_the_default() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(&app, operator_get("/api/session")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenants"], json!(["t-001", "t-002"]));
    // 默认客户**不得**回给前端：那会让前端“猜一个默认值”，正是看错客户的来源。
    assert!(body.get("default_tenant").is_none(), "{body}");
}

#[tokio::test]
async fn single_tenant_site_has_an_empty_session_set() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let (status, body) = call(&app, operator_get("/api/session")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenants"], json!([]));
}

// ── 多客户：边界、兼容与不泄露（R2/R3/R4）────────────────────────────

#[tokio::test]
async fn an_empty_tenant_parameter_falls_back_in_a_single_tenant_site() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let (status, body) = call(&app, operator_get("/api/evidence?tenant=&kind=x")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-001");
    // 空的 `tenant=` 也不能被当成过滤条件透传。
    assert_eq!(body["seen_query"], "kind=x");
}

#[tokio::test]
async fn a_repeated_tenant_parameter_takes_the_last_one() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    )));
    let (status, body) = call(
        &app,
        operator_get("/api/evidence?tenant=t-001&tenant=t-002"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-002");
}

#[tokio::test]
async fn the_rejection_does_not_echo_the_requested_tenant() {
    let base = spawn_stub().await;
    let app = api::router(state(config_with_tenants(
        base,
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001"],
    )));
    let (status, body) = call(&app, operator_get("/api/evidence?tenant=secret-customer")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let text = body.to_string();
    assert!(
        !text.contains("secret-customer"),
        "越界响应不能回显客户 id（会泄露存在性）：{text}"
    );
}

#[tokio::test]
async fn a_tenant_is_required_on_every_read_path_not_only_the_list() {
    let base = spawn_stub().await;
    for uri in ["/api/evidence/art_1", "/api/evidence/art_1/content"] {
        let app = api::router(state(config_with_tenants(
            base.clone(),
            AuthMode::Ingress,
            Some("t-001"),
            &["t-001", "t-002"],
        )));
        let (status, body) = call(&app, operator_get(uri)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "tenant_required", "{uri}");
    }
}

#[tokio::test]
async fn atlas_proxy_forwards_the_validated_tenant() {
    // 多客户站点：浏览器（或 atlas 组件）带 `?tenant=`，BFF 校验后用**自己的**值转发上游；
    // 其它 query 参数原样保留。
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(
        base.clone(),
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    );
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(
        &app,
        operator_get("/api/atlas/hosts?tenant=t-002&include_stale=true"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = body["seenQuery"].as_str().unwrap_or_default();
    assert!(seen.contains("tenant=t-002"), "{seen}");
    assert!(seen.contains("include_stale=true"), "{seen}");
    // `tenant` 只能出现一次：先摘掉再补，不能既透传又补。
    assert_eq!(seen.matches("tenant=").count(), 1, "{seen}");
}

#[tokio::test]
async fn atlas_proxy_requires_a_tenant_on_multi_customer_sites() {
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(
        base.clone(),
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    );
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(&app, operator_get("/api/atlas/hosts")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "tenant_required");
}

#[tokio::test]
async fn atlas_proxy_rejects_a_tenant_outside_the_set() {
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(
        base.clone(),
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    );
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(
        &app,
        operator_get("/api/atlas/hosts?tenant=secret-customer"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");
    let text = body.to_string();
    assert!(!text.contains("t-001") && !text.contains("t-002"), "{text}");
}

#[tokio::test]
async fn atlas_proxy_still_works_with_a_single_customer() {
    // 单客户站点（含“白名单里只有一个客户”的站点）不需要显式选客户。
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(base.clone(), AuthMode::Ingress, Some("t-001"), &["t-001"]);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(&app, operator_get("/api/atlas/hosts")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 上游仍会看到 `tenant=`（单客户自动选中那一个）。
    assert!(
        body["seenQuery"]
            .as_str()
            .unwrap_or_default()
            .contains("tenant=t-001"),
        "{body}"
    );
}

// ── 多客户站点：指标必须真带 `tenant_id`（S7）──────────────────────────

/// 多客户站点里所有客户共用一个 VM，唯一的隔离手段就是 `tenant_id` label。
/// 数据面没打标时查询只会返回空 —— 页面看起来像“这个客户没数据”，没人会往
/// “网关没绑定租户”上想。所以这里必须明确报错，而不是给一张空图表。
#[tokio::test]
async fn multi_customer_metrics_are_blocked_without_a_tenant_label() {
    // 桩默认就是老一套 label（没有 tenant_id）。
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(
        base.clone(),
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    );
    cfg.metrics = Some(MetricsConfig {
        base_url: base,
        write_url: None,
    });
    let app = api::router(state(cfg));

    let uri = "/api/metrics?tenant=t-001";
    let (status, body) = call(&app, operator_get(uri)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
    assert_eq!(body["error"]["code"], "metrics_tenant_label_missing");
}

#[tokio::test]
async fn multi_customer_metrics_pass_once_the_tenant_label_exists() {
    let base = spawn_stub_with_tenant_labels().await;
    let mut cfg = config_with_tenants(
        base.clone(),
        AuthMode::Ingress,
        Some("t-001"),
        &["t-001", "t-002"],
    );
    cfg.metrics = Some(MetricsConfig {
        base_url: base,
        write_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(&app, operator_get("/api/metrics?tenant=t-001")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agents"][0]["agent_id"], "agent-a");
}

/// 单客户站点的老数据可能就没打标，不能因此把既有页面弄挂。
#[tokio::test]
async fn single_customer_metrics_do_not_require_a_tenant_label() {
    let base = spawn_stub().await;
    let mut cfg = config_with_tenants(base.clone(), AuthMode::Ingress, Some("t-001"), &["t-001"]);
    cfg.metrics = Some(MetricsConfig {
        base_url: base,
        write_url: None,
    });
    let app = api::router(state(cfg));

    let (status, body) = call(&app, operator_get("/api/metrics")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agents"][0]["agent_id"], "agent-a");
    // 公网出入：上游是计数器，BFF 按采样窗口换成字节/秒后再下发。
    assert_eq!(
        body["agents"][0]["host"]["internet_receive_bytes_per_second"].as_f64(),
        Some(2048.0),
        "{body}"
    );
    assert_eq!(
        body["agents"][0]["host"]["internet_transmit_bytes_per_second"].as_f64(),
        Some(512.0),
        "{body}"
    );
}

// ── cred 模式：凭据 `resources.tenants` 的租户作用域（M2）─────────────────
//
// 这几条必须走 HTTP 层：租户隔离的全部执行点，是 `resolve_tenant` 之后那个
// `x-evidence-tenant` 头。只在 `Principal` 上单测，等于没验「请求真的被拦住」。

const SCOPED_TOKEN: &str = "wcr_scoped_field_tok";
const UNSCOPED_TOKEN: &str = "wcr_unscoped_field_tok";

/// 一套真的 mTLS 材料（`credentials::build` 缺文件会拒启动）。
fn write_cred_materials(dir: &std::path::Path) {
    use wist_pki::CertificateAuthority;
    wist_pki::tls::install_crypto_provider();

    let (authority, ca_pem, _key) = CertificateAuthority::generate("Stub CA").expect("ca");
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "field.internal".to_string());
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("csr pem");
    let issued = authority
        .issue_server_certificate(&csr, &["field.internal".to_string()], 3600)
        .expect("issue");
    std::fs::write(dir.join("server.crt"), &issued.certificate_pem).expect("cert");
    std::fs::write(dir.join("server.key"), key.serialize_pem()).expect("key");
    std::fs::write(dir.join("client-ca.pem"), &ca_pem).expect("ca");
}

/// `auth.mode = cred` 的 app：摘要表里只有一条凭据（`token` 的 sha256）。
///
/// `scoped_tenants`：
/// - `None`：令牌**没有** `resources.tenants`（M1.5 的旧令牌，作用域 = 站点集合）；
/// - `Some(list)`：令牌显式声明了作用域（`&[]` = 空集合，什么都看不到）。
fn cred_app(
    base: String,
    allowed: &[&str],
    token: &str,
    scoped_tenants: Option<&[&str]>,
    require_tenant_scope: bool,
) -> (Router, std::path::PathBuf) {
    cred_app_with(
        base,
        allowed,
        token,
        &["read"],
        scoped_tenants,
        require_tenant_scope,
        None,
    )
}

/// 和 `cred_app` 相同，但可以指定令牌角色和 atlas 配置（写面角色判权用）。
fn cred_app_with(
    base: String,
    allowed: &[&str],
    token: &str,
    roles: &[&str],
    scoped_tenants: Option<&[&str]>,
    require_tenant_scope: bool,
    atlas: Option<AtlasConfig>,
) -> (Router, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "wist-field-api-cred-scope-{}-{}",
        std::process::id(),
        {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        }
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    write_cred_materials(&dir);

    let cred_file = dir.join("cred.toml");
    // 已知角色要和令牌角色一致：`[verify].roles` 是服务端认得的那一档。
    let known_roles = roles
        .iter()
        .map(|role| format!("\"{role}\""))
        .collect::<Vec<_>>()
        .join(", ");
    std::fs::write(
        &cred_file,
        format!(
            r#"
[identity]
cert = "server.crt"
key = "server.key"
client_ca = "client-ca.pem"

[verify]
audience = "wist-field-api"
allowed_issuers = ["wist-cred"]
roles = [{known_roles}]
"#
        ),
    )
    .expect("cred.toml");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs() as i64;
    let mut entry = json!({
        "credential_id": "cred_field_1",
        "digest": format!("sha256:{}", wist_auth::sha256_hex(token)),
        "subject": "wist-mcp",
        "roles": roles,
        "audience": "wist-field-api",
        "issued_at": now,
        "expires_at": now + 3600,
        "revision": 1
    });
    if let Some(tenants) = scoped_tenants {
        entry["resources"] = json!({ "tenants": tenants });
    }
    let store_path = dir.join("credentials.json");
    std::fs::write(
        &store_path,
        json!({ "revision": 1, "credentials": [entry] }).to_string(),
    )
    .expect("credentials.json");

    let runtime = wist_field_api::credentials::build(&wist_field_api::config::CredentialsConfig {
        file: cred_file,
        listen_addr: "127.0.0.1:0".to_string(),
        store_path,
        required_roles: vec!["read".to_string()],
        trust_anchors: Vec::new(),
    })
    .expect("credentials runtime");

    let mut cfg = config_with_tenants(base, AuthMode::Cred, allowed.first().copied(), allowed);
    cfg.auth.require_tenant_scope = require_tenant_scope;
    cfg.atlas = atlas;
    let mut app_state = state(cfg);
    app_state.credentials = Some(Arc::new(runtime));
    (api::router(app_state), dir)
}

// ── 数据分发：定时 / 手动把 atlas 导出推送到中心快照 ─────────────────────

#[derive(Clone)]
struct DistCapture(Arc<Mutex<Vec<Value>>>);

async fn dist_source_get(
    axum::extract::State(cap): axum::extract::State<DistCapture>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> axum::Json<Value> {
    cap.0.lock().unwrap().push(json!({
        "side": "atlas",
        "path": uri.path(),
        "query": query,
        "auth": headers.get("authorization").and_then(|v| v.to_str().ok()),
    }));
    axum::Json(json!({
        "status": "ok",
        "data": { "units": [{ "id": "u1", "name": "prod", "state": "active", "addrs": ["10.0.0.1"] }] }
    }))
}

async fn dist_center_put(
    axum::extract::State(cap): axum::extract::State<DistCapture>,
    Path(kind): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: axum::body::Bytes,
) -> axum::Json<Value> {
    cap.0.lock().unwrap().push(json!({
        "side": "center",
        "kind": kind,
        "query": query,
        "auth": headers.get("authorization").and_then(|v| v.to_str().ok()),
        "content_type": headers.get("content-type").and_then(|v| v.to_str().ok()),
        "body": String::from_utf8_lossy(&body),
    }));
    axum::Json(json!({ "changed": true }))
}

async fn spawn_one(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn spawn_distribution_stubs() -> (String, String, Arc<Mutex<Vec<Value>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let atlas = Router::new()
        .route("/api/secure-access-units/export", get(dist_source_get))
        .route("/api/export/ztna/asset-model", get(dist_source_get))
        .route("/api/export/external-addresses", get(dist_source_get))
        .with_state(DistCapture(captured.clone()));
    let center = Router::new()
        .route(
            "/api/v1/open/atlas/snapshots/{kind}",
            axum::routing::put(dist_center_put),
        )
        .with_state(DistCapture(captured.clone()));
    let atlas_base = spawn_one(atlas).await;
    let center_base = spawn_one(center).await;
    (atlas_base, center_base, captured)
}

#[tokio::test]
async fn distribution_run_pushes_atlas_exports_to_center_snapshots() {
    let (atlas_base, center_base, captured) = spawn_distribution_stubs().await;
    let mut cfg = config_with_tenants(atlas_base.clone(), AuthMode::Ingress, None, &["c-a", "c-b"]);
    cfg.atlas = Some(AtlasConfig {
        base_url: atlas_base,
        write_roles: Vec::new(),
        auth_token: Some("atlas-secret".to_string()),
        sink_url: None,
    });
    let history_dir = std::env::temp_dir().join(format!(
        "wist-field-api-distribution-{}-{}",
        std::process::id(),
        line!()
    ));
    let history_path = history_dir.join("distribution-history.json");
    let _ = std::fs::remove_dir_all(&history_dir);
    cfg.distribution = DistributionConfig {
        interval_secs: 300,
        history_path: Some(history_path.clone()),
        ca_file: None,
        targets: vec![
            DistributionTarget {
                id: "center-sau".to_string(),
                source: DistributionSource::SecureAccessUnits,
                kind: "secure-access-units".to_string(),
                snapshot_base_url: format!("{center_base}/"),
                token: "center-secret".to_string(),
            },
            DistributionTarget {
                id: "center-ztna".to_string(),
                source: DistributionSource::ZtnaAssetModel,
                kind: "ztna-asset-model".to_string(),
                snapshot_base_url: center_base.clone(),
                token: "center-secret".to_string(),
            },
            DistributionTarget {
                id: "center-external-addresses".to_string(),
                source: DistributionSource::ExternalAddresses,
                kind: "external-addresses".to_string(),
                snapshot_base_url: center_base.clone(),
                token: "center-secret".to_string(),
            },
        ],
    };
    let app = api::router(state(cfg));
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/distribution/run")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let record = &body["record"];
    assert_eq!(record["trigger"], "manual", "{body}");
    assert_eq!(record["subject"], "zhangsan", "{body}");
    assert_eq!(record["ok"], true, "{body}");
    let results = record["results"].as_array().expect("results");
    assert_eq!(results.len(), 6, "{body}");
    assert!(results.iter().all(|result| result["ok"] == true), "{body}");

    // 历史可查 + 落盘；配置概览不回显 token。
    let (status, history) = call(&app, operator_get("/api/distribution/history")).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["configured"], true);
    assert_eq!(history["interval_secs"], 300);
    assert_eq!(history["records"].as_array().expect("records").len(), 1);
    assert_eq!(history["records"][0]["trigger"], "manual");
    assert_eq!(
        history["records"][0]["results"].as_array().unwrap().len(),
        6
    );
    assert!(
        history["targets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|target| target.get("token").is_none()),
        "{history}"
    );
    let persisted: Value =
        serde_json::from_str(&std::fs::read_to_string(&history_path).expect("history file"))
            .expect("history json");
    assert_eq!(persisted["records"].as_array().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&history_dir);

    let events = captured.lock().unwrap().clone();
    assert_eq!(events.len(), 12, "6 source GETs + 6 center PUTs");
    let atlas_gets: Vec<&Value> = events
        .iter()
        .filter(|event| event["side"] == "atlas")
        .collect();
    let center_puts: Vec<&Value> = events
        .iter()
        .filter(|event| event["side"] == "center")
        .collect();
    assert_eq!(atlas_gets.len(), 6);
    assert_eq!(center_puts.len(), 6);
    assert!(
        atlas_gets
            .iter()
            .all(|event| event["auth"] == "Bearer atlas-secret"),
        "{atlas_gets:?}"
    );
    assert!(
        atlas_gets
            .iter()
            .any(|event| event["path"] == "/api/secure-access-units/export")
    );
    assert!(
        atlas_gets
            .iter()
            .any(|event| event["path"] == "/api/export/ztna/asset-model")
    );
    assert!(
        atlas_gets
            .iter()
            .any(|event| event["path"] == "/api/export/external-addresses")
    );
    for tenant in ["c-a", "c-b"] {
        assert!(
            atlas_gets
                .iter()
                .any(|event| event["query"] == format!("tenant={tenant}"))
        );
        assert!(
            center_puts
                .iter()
                .any(|event| event["query"] == format!("tenant={tenant}"))
        );
    }
    for put in &center_puts {
        assert_eq!(put["auth"], "Bearer center-secret");
        assert_eq!(put["content_type"], "application/json");
        assert!(
            put["body"]
                .as_str()
                .unwrap_or_default()
                .contains("\"units\""),
            "{put}"
        );
    }
    assert!(
        center_puts
            .iter()
            .any(|event| event["kind"] == "secure-access-units")
    );
    assert!(
        center_puts
            .iter()
            .any(|event| event["kind"] == "ztna-asset-model")
    );
    assert!(
        center_puts
            .iter()
            .any(|event| event["kind"] == "external-addresses")
    );
}

#[tokio::test]
async fn distribution_run_without_targets_is_404() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/distribution/run")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "distribution_not_configured");

    let (status, history) = call(&app, operator_get("/api/distribution/history")).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["configured"], false);
    assert_eq!(history["records"].as_array().unwrap().len(), 0);
}

fn bearer_get(uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn a_scoped_token_cannot_read_another_customer() {
    let base = spawn_stub().await;
    let (app, dir) = cred_app(
        base,
        &["t-001", "t-002"],
        SCOPED_TOKEN,
        Some(&["t-001"]),
        false,
    );

    // 站点白名单里有 t-002，但令牌只授权了 t-001 → 403（不静默改用别的客户）。
    let (status, body) = call(&app, bearer_get("/api/evidence?tenant=t-002", SCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");

    // 令牌范围内 → 正常转发，且上游看到的是**服务端算出来的**客户。
    let (status, body) = call(&app, bearer_get("/api/evidence?kind=x", SCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-001");
    assert_eq!(body["seen_query"], "kind=x");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_token_scoped_out_of_the_deployment_is_refused_everywhere() {
    let base = spawn_stub().await;
    let (app, dir) = cred_app(
        base,
        &["t-001", "t-002"],
        SCOPED_TOKEN,
        Some(&["t-999"]),
        false,
    );

    // 与本部署不相交 → 所有数据接口都拒，**绝不**回落到 default_tenant。
    for uri in [
        "/api/evidence",
        "/api/evidence?tenant=t-001",
        "/api/flows",
        "/api/flows/internal",
        "/api/metrics",
    ] {
        let (status, body) = call(&app, bearer_get(uri, SCOPED_TOKEN)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert_eq!(body["error"]["code"], "tenant_not_allowed", "{uri}");
    }

    // session 必须把「令牌没授权任何客户」和「单客户站点」分开说：
    // 回空集合会让前端不弹选择器，之后每个请求都 403（页面看着正常但全挂）。
    let (status, body) = call(&app, bearer_get("/api/session", SCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "credential_tenant_scope_empty");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn session_reports_the_token_scope_not_the_station_list() {
    let base = spawn_stub().await;
    let (app, dir) = cred_app(
        base,
        &["t-001", "t-002"],
        SCOPED_TOKEN,
        Some(&["t-002"]),
        false,
    );

    let (status, body) = call(&app, bearer_get("/api/session", SCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenants"], json!(["t-002"]), "{body}");
    // 默认客户不回去：前端不许猜默认值。
    assert!(body.get("default_tenant").is_none(), "{body}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_token_without_resources_tenants_keeps_the_old_behaviour() {
    let base = spawn_stub().await;
    let (app, dir) = cred_app(base, &["t-001", "t-002"], UNSCOPED_TOKEN, None, false);

    // 旧令牌没有 `resources.tenants`：作用域就是站点集合（M1.5 行为，升级不打断现场）。
    let (status, body) = call(&app, bearer_get("/api/session", UNSCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenants"], json!(["t-001", "t-002"]), "{body}");

    // 多客户：不带 `?tenant=` 仍然 400，带站点内的就可以。
    let (status, body) = call(&app, bearer_get("/api/evidence", UNSCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "tenant_required");
    let (status, body) = call(
        &app,
        bearer_get("/api/evidence?tenant=t-002", UNSCOPED_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-002");

    let _ = std::fs::remove_dir_all(&dir);
}

/// 多客户站点的强烈建议配置：**每条令牌都必须声明 `resources.tenants`**。
///
/// 没有这个开关时，“漏配 / 旧令牌”就等于全客户可见，而页面上看不出来。
#[tokio::test]
async fn a_token_without_a_tenant_scope_is_refused_when_the_deployment_requires_it() {
    let base = spawn_stub().await;

    // 没有 `resources.tenants` 的令牌 → 403（不是 401：令牌本身是好的，是授权不够）。
    let (app, dir) = cred_app(
        base.clone(),
        &["t-001", "t-002"],
        UNSCOPED_TOKEN,
        None,
        true,
    );
    let (status, body) = call(
        &app,
        bearer_get("/api/evidence?tenant=t-001", UNSCOPED_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "field_tenant_scope_required");
    let _ = std::fs::remove_dir_all(&dir);

    // 同一部署里带了作用域的令牌照常可用。
    let (app, dir) = cred_app(
        base,
        &["t-001", "t-002"],
        SCOPED_TOKEN,
        Some(&["t-001"]),
        true,
    );
    let (status, body) = call(&app, bearer_get("/api/evidence?kind=x", SCOPED_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["seen_tenant"], "t-001");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn business_unit_writes_forward_actor_tenant_and_no_store() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let unit_id = "11111111-1111-4111-8111-111111111111";
    let membership_id = "22222222-2222-4222-8222-222222222222";

    async fn write_call(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-console-operator", "zhangsan");
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(
                body.map(|body| Body::from(body.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    // 建单元：上游收到的路径 / tenant / 身份头
    let (status, headers, body) = write_call(
        &app,
        "POST",
        "/api/atlas/business-units",
        Some(r#"{"name":"电商事业部"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(body["data"]["uri"], "/api/business-units");
    assert_eq!(body["data"]["query"], "tenant=t-001");
    assert_eq!(body["data"]["actor"], "zhangsan");

    // PATCH / DELETE 的路径映射
    let (status, _, body) = write_call(
        &app,
        "PATCH",
        &format!("/api/atlas/business-units/{unit_id}"),
        Some(r#"{"name":"改名"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/business-units/{unit_id}")
    );

    let (status, _, body) = write_call(
        &app,
        "PUT",
        "/api/atlas/business-memberships",
        Some(r#"{"businessUnitId":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["uri"], "/api/business-memberships");

    let (status, _, body) = write_call(
        &app,
        "DELETE",
        &format!("/api/atlas/business-memberships/{membership_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/business-memberships/{membership_id}")
    );
    assert_eq!(body["data"]["actor"], "zhangsan");

    // 不在本部署客户集合里的 tenant：写请求也必须拒绝，不能透传给 atlas。
    let (status, _, body) = write_call(
        &app,
        "POST",
        "/api/atlas/business-units?tenant=t-999",
        Some(r#"{"name":"越权"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");
}

#[tokio::test]
async fn secure_access_writes_forward_actor_tenant_and_no_store() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: Vec::new(),
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    let unit_id = "11111111-1111-4111-8111-111111111111";
    let member_id = "22222222-2222-4222-8222-222222222222";

    async fn write_call(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-console-operator", "zhangsan");
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(
                body.map(|body| Body::from(body.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    // 建单元：静态路径必须精确映射到 atlas 的 `/api/secure-access-units`。
    let (status, headers, body) = write_call(
        &app,
        "POST",
        "/api/atlas/secure-access-units",
        Some(r#"{"name":"生产访问"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(body["data"]["uri"], "/api/secure-access-units");
    assert_eq!(body["data"]["query"], "tenant=t-001");
    assert_eq!(body["data"]["actor"], "zhangsan");

    // `import-from-business-unit` 是静态段，不能被 `{unit_id}` 吃掉。
    let (status, _, body) = write_call(
        &app,
        "POST",
        "/api/atlas/secure-access-units/import-from-business-unit",
        Some(r#"{"unitId":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        "/api/secure-access-units/import-from-business-unit"
    );

    // 安全访问系统：建 / 改 / 退。
    let (status, _, body) = write_call(
        &app,
        "POST",
        "/api/atlas/secure-access-systems",
        Some(r#"{"name":"订单系统"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["uri"], "/api/secure-access-systems");

    let system_id = "22222222-2222-4222-8222-222222222222";
    let (status, _, body) = write_call(
        &app,
        "PATCH",
        &format!("/api/atlas/secure-access-systems/{system_id}"),
        Some(r#"{"name":"改名"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-systems/{system_id}")
    );

    let (status, _, body) = write_call(
        &app,
        "POST",
        &format!("/api/atlas/secure-access-systems/{system_id}/retire"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-systems/{system_id}/retire")
    );

    // PATCH / retire：动态段透传
    let (status, _, body) = write_call(
        &app,
        "PATCH",
        &format!("/api/atlas/secure-access-units/{unit_id}"),
        Some(r#"{"name":"改名"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-units/{unit_id}")
    );

    let (status, _, body) = write_call(
        &app,
        "POST",
        &format!("/api/atlas/secure-access-units/{unit_id}/retire"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-units/{unit_id}/retire")
    );

    let (status, _, body) = write_call(
        &app,
        "POST",
        &format!("/api/atlas/secure-access-units/{unit_id}/pin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-units/{unit_id}/pin")
    );

    // 成员：PUT / DELETE / exclude
    let (status, _, body) = write_call(
        &app,
        "PUT",
        "/api/atlas/secure-access-members",
        Some(r#"{"unitId":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["uri"], "/api/secure-access-members");

    let (status, _, body) = write_call(
        &app,
        "DELETE",
        &format!("/api/atlas/secure-access-members/{member_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-members/{member_id}")
    );

    let (status, _, body) = write_call(
        &app,
        "POST",
        &format!("/api/atlas/secure-access-members/{member_id}/exclude"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["uri"],
        format!("/api/secure-access-members/{member_id}/exclude")
    );

    // 路径参数不是 UUID：在 BFF 就地拒绝，不打扰 atlas。
    let (status, _, body) = write_call(
        &app,
        "PATCH",
        "/api/atlas/secure-access-units/not-a-uuid",
        Some(r#"{"name":"x"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "atlas_path_invalid");

    // 不在本部署客户集合里的 tenant：写请求也必须拒绝，不能透传给 atlas。
    let (status, _, body) = write_call(
        &app,
        "POST",
        "/api/atlas/secure-access-units?tenant=t-999",
        Some(r#"{"name":"越权"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_allowed");
}

#[tokio::test]
async fn business_unit_writes_are_forbidden_without_the_configured_role() {
    let base = spawn_stub().await;
    let mut cfg = config(base.clone(), AuthMode::Ingress);
    cfg.atlas = Some(AtlasConfig {
        write_roles: vec!["ops".to_string()],
        base_url: base,
        auth_token: None,
        sink_url: None,
    });
    let app = api::router(state(cfg));

    // ingress 身份没有角色：写被拒，读不受影响。
    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/atlas/business-units")
            .header("x-console-operator", "zhangsan")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"x"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "atlas_write_forbidden");

    let (status, _) = call(
        &app,
        Request::builder()
            .uri("/api/atlas/business-units")
            .header("x-console-operator", "zhangsan")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn business_unit_writes_pass_with_a_token_that_carries_the_role() {
    let base = spawn_stub().await;
    let atlas = AtlasConfig {
        write_roles: vec!["write".to_string()],
        base_url: base.clone(),
        auth_token: Some("atlas-token".to_string()),
        sink_url: None,
    };
    let (app, dir) = cred_app_with(
        base,
        &["t-001"],
        "tok-write-1",
        &["read", "write"],
        Some(&["t-001"]),
        true,
        Some(atlas),
    );

    let (status, body) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/atlas/business-units")
            .header("authorization", "Bearer tok-write-1")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"x"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // 身份取自令牌 subject；atlas 的 Bearer 是 BFF 自己的，不是浏览器的。
    assert_eq!(body["data"]["actor"], "wist-mcp");
    assert_eq!(body["data"]["has_authorization"], true);
    assert_eq!(body["data"]["query"], "tenant=t-001");

    let _ = std::fs::remove_dir_all(dir);
}

/// 文档 §4.2：管理面只打一个 `/api/api-status`，信封里同时有探活、spec、对外地址与身份要求。
#[tokio::test]
async fn api_status_matches_the_console_envelope() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .uri("/api/api-status")
        .header("x-console-operator", "zhangsan")
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for key in [
        "enabled",
        "listen_addr",
        "base_url",
        "credentials_enabled",
        "required_role",
        "checked_at_ms",
        "interfaces",
        "openapi",
    ] {
        assert!(
            body.get(key).is_some(),
            "envelope is missing `{key}`: {body}"
        );
    }
    assert_eq!(body["enabled"], true);
    // ingress 模式下没有凭据服务：页面据此隐藏 token 输入。
    assert_eq!(body["credentials_enabled"], false);
    assert_eq!(body["openapi"]["openapi"], "3.1.0");
    assert!(body["openapi"]["paths"].is_object(), "{body}");
}

/// 文档 §6.3：自检必须包含「无令牌基线」，否则分不清「令牌坏了」和「鉴权闸没工作」。
#[tokio::test]
async fn self_check_reports_a_no_token_baseline() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    let request = Request::builder()
        .method("POST")
        .uri("/api/api-self-check")
        .header("x-console-operator", "zhangsan")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let results = body["results"].as_array().expect("results array");
    let baseline = results
        .iter()
        .find(|item| item["id"] == "no_token")
        .expect("no_token baseline");
    assert_eq!(baseline["expect"], 401);
    assert!(body.get("base_url").is_some(), "{body}");
    assert!(body.get("required_role").is_some(), "{body}");
}

/// 文档 §10.6：自检只收 `{ "token": "…" }`，形状不对一律 400，不猜也不透传。
#[tokio::test]
async fn self_check_rejects_malformed_bodies() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    for body in [
        "not json",
        r#"{"token": 42}"#,
        r#"{"tokn": "wcr_typo"}"#,
        r#"{"token": "has space"}"#,
        r#"{"token": "wcr_x", "url": "http://evil"}"#,
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/api-self-check")
            .header("x-console-operator", "zhangsan")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, payload) = call(&app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} -> {payload}");
        assert_eq!(
            payload["error"]["code"], "field_self_check_invalid_request",
            "{body} -> {payload}"
        );
    }
}

/// 空 body / 空串 / 纯空白都等于「用当前身份」，不是错误（文档 §6.3）。
#[tokio::test]
async fn self_check_accepts_empty_identity_as_caller() {
    let base = spawn_stub().await;
    let app = api::router(state(config(base, AuthMode::Ingress)));
    for body in ["", "{}", r#"{"token": ""}"#, r#"{"token": "   "}"#] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/api-self-check")
            .header("x-console-operator", "zhangsan")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, payload) = call(&app, request).await;
        assert_eq!(status, StatusCode::OK, "{body} -> {payload}");
        assert!(
            payload["results"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
            "{body} -> {payload}"
        );
    }
}

/// 回环自检必须带上**调用方身份**：否则 `/api/health` 会被自己的鉴权闸拦成 401。
#[tokio::test]
async fn self_check_loopback_forwards_the_caller_identity() {
    let upstream = spawn_stub().await;
    let mut cfg = config(upstream, AuthMode::Ingress);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("loopback addr");
    cfg.server.listen_addr = addr.to_string();
    let app = api::router(state(cfg));
    let server = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, server).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let request = Request::builder()
        .method("POST")
        .uri("/api/api-self-check")
        .header("x-console-operator", "zhangsan")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let results = body["results"].as_array().expect("results array");
    let health = results
        .iter()
        .find(|item| item["id"] == "health")
        .expect("health check");
    assert_eq!(
        health["http_status"], 200,
        "caller identity was not forwarded on loopback: {health}"
    );
    let baseline = results
        .iter()
        .find(|item| item["id"] == "no_token")
        .expect("no_token baseline");
    assert_eq!(baseline["http_status"], 401, "{baseline}");
}
