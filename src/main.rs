//! `wist-field-api` 进程入口。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use wist_field_api::api::{self, AppState};
use wist_field_api::config::{AuthMode, Config};
use wist_field_api::credentials;
use wist_field_api::upstream::EvidenceClient;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;

    // trust bundle：解析验签公钥并加载现有 bundle（配了 bundle_file 但无公钥 → 启动期报错）。
    let resolved_trust = wist_field_api::trust::resolve_verifier_keys(&config)
        .map_err(|err| anyhow::anyhow!("trust: {err}"))?;
    let issuer_root_keys = wist_field_api::trust::resolve_root_keys(&config)
        .map_err(|err| anyhow::anyhow!("trust: {err}"))?
        .unwrap_or_default();
    let trust = wist_field_api::trust::TrustRuntime::load_with_roots(
        &config.trust,
        resolved_trust,
        issuer_root_keys.clone(),
    );

    // 凭据运行时：启动期就把 mTLS 建好（证书缺失 / 链不对 → 直接拒启，
    // 不出现「业务面只认凭据、凭据 listener 起不来」的半启用状态）。
    let credentials = match (&config.credentials, config.auth.mode) {
        (Some(credentials_config), AuthMode::Cred) => Some(Arc::new(
            credentials::build_with_trust(
                credentials_config,
                config.trust.bundle_file.as_deref(),
                &trust.verifier_keys(),
                &issuer_root_keys,
            )
            .map_err(|err| anyhow::anyhow!("credentials: {err}"))?,
        )),
        // 配了材料却选了 ingress：不装 listener，但要说一声 —— 否则运维会以为
        // `wist-cred` 推得进来，实际上一辈子都是空的。
        (Some(_), AuthMode::Ingress) => {
            log::warn!(
                "[credentials] is configured but auth.mode = ingress: the push listener is NOT started"
            );
            None
        }
        _ => None,
    };
    if let Some(runtime) = credentials.as_ref() {
        credentials::spawn_listener(Arc::clone(runtime));
    }

    let evidence = EvidenceClient::new(&config.evidence)?;
    // 探活 / 自检都是**回环与内网**调用：不能让 `HTTP_PROXY` 把它们发出去
    // （文档 §6.1：必须 `no_proxy()`，否则代理会替我们“验证”一个不相干的端点）。
    // 中心私有 CA 只进 distribution_http，不扩大到 evidence/atlas 的信任根。
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.evidence.timeout_secs))
        .no_proxy()
        .build()?;
    let distribution_http = Arc::new(std::sync::RwLock::new(
        wist_field_api::trust::build_distribution_client(
            config.evidence.timeout_secs,
            config.distribution.ca_file.as_deref(),
            &trust.anchors(),
        )?,
    ));

    log::info!(
        "wist-field-api starting: listen={} auth={:?} evidence={} atlas={}",
        config.server.listen_addr,
        config.auth.mode,
        config.evidence.base_url,
        config
            .atlas
            .as_ref()
            .map(|atlas| atlas.base_url.as_str())
            .unwrap_or("(none)")
    );
    // 租户态：多客户站点最常见的问题就是“页面 400/403 但不知道为什么”，
    // 启动时把“有几个可选客户”打出来，比现场猜配置快得多。
    log::info!(
        "evidence tenants: default={} allowed={} {}",
        config
            .evidence
            .default_tenant
            .as_deref()
            .unwrap_or("(none)"),
        config.evidence.allowed_tenants.len(),
        if config.evidence.allowed_tenants.len() > 1 {
            "(multi-customer: requests must pass ?tenant=<id>)"
        } else {
            "(single-customer site)"
        }
    );

    let distributor = Arc::new(wist_field_api::distribution::DistributionService::load(
        &config,
    ));
    let state = AppState {
        config: Arc::new(config.clone()),
        evidence: Arc::new(evidence),
        http,
        distribution_http: distribution_http.clone(),
        trust: trust.clone(),
        credentials: credentials.clone(),
        distributor,
    };
    // 热加载：peer 收到新 bundle → 再验签/过滤 → 有效信任根变化才重建分发 client。
    if let Some(runtime) = credentials.as_ref() {
        let mut bundle_rx = runtime.trust_bundle_rx();
        let trust = trust.clone();
        let client = distribution_http;
        let timeout_secs = config.evidence.timeout_secs;
        let ca_file = config.distribution.ca_file.clone();
        tokio::spawn(async move {
            loop {
                if bundle_rx.changed().await.is_err() {
                    break;
                }
                let bundle = bundle_rx.borrow().clone();
                let Some(bundle) = bundle else {
                    continue;
                };
                match trust.apply_bundle((*bundle).clone()) {
                    Ok(true) => match wist_field_api::trust::build_distribution_client(
                        timeout_secs,
                        ca_file.as_deref(),
                        &trust.anchors(),
                    ) {
                        Ok(rebuilt) => {
                            *client.write().unwrap_or_else(|err| err.into_inner()) = rebuilt;
                            let status = trust.status();
                            log::info!(
                                "event=TrustBundleReloaded revision={:?} anchors={}",
                                status.revision,
                                status.anchors_matched
                            );
                        }
                        Err(error) => {
                            log::error!("event=TrustBundleReloadFailed error={error:#}");
                        }
                    },
                    Ok(false) => {}
                    Err(error) => {
                        log::error!(
                            "event=TrustBundleInvalid revision={} error={error}",
                            bundle.revision
                        );
                    }
                }
            }
        });
    }
    wist_field_api::distribution::spawn(state.clone());
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&config.server.listen_addr)
        .await
        .with_context(|| format!("bind {}", config.server.listen_addr))?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
