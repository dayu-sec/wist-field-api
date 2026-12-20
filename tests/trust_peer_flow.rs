//! 端到端（消费侧）：cred 签名 bundle → peer 路由 PUT 验签落盘 + watch →
//! field-api `TrustRuntime` 验签过滤 → 分发 client 重建 → 真实 HTTPS 请求成功/失效。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;
use wist_auth::signing::{SignatureAlgorithm, VerifierKey, generate_signing_key};
use wist_auth::trust_bundle::{
    AnchorKind, AnchorSource, BUNDLE_ISSUER, BUNDLE_VERSION, BundleAnchor, SignatureEntry,
    TrustBundle, inspect_bundle_pem, sign_bundle,
};
use wist_cred_peer::{Config as PeerConfig, Peer};
use wist_field_api::config::TrustConfig;
use wist_field_api::trust::{ResolvedKeys, TrustRuntime, build_distribution_client};
use wist_pki::CertificateAuthority;
use wist_pki::PeerIdentity;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wist-field-trust-flow-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

struct Issued {
    ca_cert: String,
    server_port: u16,
    task: tokio::task::JoinHandle<()>,
}

/// 生成 CA，并起一个由该 CA 签服务器证书的本地 HTTPS 服务（SAN=localhost）。
async fn start_https_server(tag: &str, dir: &Path) -> Issued {
    let (authority, ca_cert, _ca_key) =
        CertificateAuthority::generate(&format!("Flow CA {tag}")).expect("generate CA");
    let key = rcgen::KeyPair::generate().expect("server key");
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    params.subject_alt_names = vec![rcgen::SanType::DnsName(
        "localhost".try_into().expect("dns san"),
    )];
    let csr = params
        .serialize_request(&key)
        .expect("csr")
        .pem()
        .expect("csr pem");
    let issued = authority
        .issue_server_certificate(&csr, &["localhost".to_string()], 3600)
        .expect("issue server cert");
    let server_cert = dir.join(format!("{tag}.crt"));
    let server_key = dir.join(format!("{tag}.key"));
    std::fs::write(&server_cert, issued.certificate_pem).expect("write cert");
    std::fs::write(&server_key, key.serialize_pem()).expect("write key");

    // 取一个空闲端口再交给 serve_router（它接受固定 SocketAddr）。
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let tls = wist_pki::tls::server_config(&server_cert, &server_key).expect("server tls");
    let app = axum::Router::new().route("/healthz", get(|| async { "ok" }));
    let task = tokio::spawn(async move {
        let _ = wist_cred_peer::serve_router(
            app,
            format!("127.0.0.1:{port}").parse().expect("addr"),
            tls,
        )
        .await;
    });
    // 等端口起来了（最多 ~2s）。
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Issued {
        ca_cert,
        server_port: port,
        task,
    }
}

fn anchor_from_pem(id: &str, service: &str, pem: &str) -> BundleAnchor {
    let (sha256, subject, issuer, not_before, not_after, is_ca) =
        inspect_bundle_pem(pem).expect("inspect anchor");
    BundleAnchor {
        id: id.to_string(),
        kind: if is_ca {
            AnchorKind::Ca
        } else {
            AnchorKind::Leaf
        },
        service: service.to_string(),
        hosts: vec!["localhost".to_string()],
        pem: pem.to_string(),
        sha256,
        subject,
        issuer,
        not_before,
        not_after,
        source: AnchorSource::Manual,
    }
}

fn signed_bundle(pkcs8: &[u8], revision: u64, anchors: Vec<BundleAnchor>) -> TrustBundle {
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
    .expect("sign bundle");
    bundle.signatures.push(SignatureEntry {
        alg: SignatureAlgorithm::EcdsaP384Sha384,
        kid: "trust-bundle-1".to_string(),
        value,
    });
    bundle
}

fn cred_identity() -> PeerIdentity {
    PeerIdentity {
        id: "wist-cred".to_string(),
        uri: None,
        cn: Some("wist-cred".to_string()),
        fingerprint_sha256: "00".repeat(32),
        serial_hex: "01".to_string(),
        not_before: "2026-01-01T00:00:00Z".to_string(),
        not_after: "2027-01-01T00:00:00Z".to_string(),
    }
}

async fn put_bundle(peer: &Arc<Peer>, bundle: &TrustBundle) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("PUT")
        .uri("/api/v1/internal/trust-bundle")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(bundle).expect("json")))
        .expect("request");
    let mut request = request;
    request.extensions_mut().insert(cred_identity());
    let response = peer.router().oneshot(request).await.expect("oneshot");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(json!(null)),
    )
}

#[tokio::test]
async fn bundle_flows_from_peer_watch_to_field_api_client_and_tracks_root_rotation() {
    let dir = temp_dir("flow");
    let (pkcs8, public) =
        generate_signing_key(SignatureAlgorithm::EcdsaP384Sha384).expect("signing key");
    let verifier = VerifierKey::ecdsa_p384(public).expect("verifier key");

    let first_server = start_https_server("primary", &dir).await;
    let second_server = start_https_server("rotated", &dir).await;

    let store = dir.join("trust-bundle.json");
    let peer_config = PeerConfig::new("wist-field-api", dir.join("credentials.json"))
        .allow_issuer("wist-cred")
        .trust_bundle_store(&store)
        .trust_bundle_verifier_key(verifier.clone());
    let peer = Arc::new(Peer::open(peer_config).expect("open peer"));
    let mut rx = peer.subscribe_trust_bundle();

    // ① 推送 rev1（锚 = CA1 的证书）。
    let bundle1 = signed_bundle(
        &pkcs8,
        1,
        vec![anchor_from_pem(
            "center-ca-1",
            "wist-center",
            &first_server.ca_cert,
        )],
    );
    let (status, body) = put_bundle(&peer, &bundle1).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    assert!(store.is_file(), "peer must persist the bundle");
    rx.changed().await.expect("watch notification");
    let watched = rx
        .borrow()
        .clone()
        .expect("watch must carry the applied bundle");
    assert_eq!(watched.revision, 1);

    // ② field-api 从落盘文件加载并构造分发 client，能访问 CA1 签的服务。
    let trust_config = TrustConfig {
        bundle_file: Some(store.clone()),
        trust_bundle_public_key_file: None,
        default_public_key_file: dir.join("unused.pub"),
        services: vec!["wist-center".to_string()],
    };
    let runtime = TrustRuntime::load_with(
        &trust_config,
        Some(ResolvedKeys {
            keys: vec![verifier.clone()],
            source: "test".to_string(),
        }),
    );
    assert_eq!(runtime.status().state, "loaded", "{:?}", runtime.status());
    assert_eq!(runtime.status().revision, Some(1));
    assert_eq!(runtime.anchors().len(), 1);
    // 与 watch 收到的一致（apply 不改变信任根 → false）。
    assert!(
        !runtime
            .apply_bundle((*watched).clone())
            .expect("same roots")
    );

    let client1 = build_distribution_client(5, None, &runtime.anchors()).expect("client 1");
    let ok = client1
        .get(format!(
            "https://localhost:{}/healthz",
            first_server.server_port
        ))
        .send()
        .await
        .expect("GET with CA1 anchor");
    assert_eq!(ok.status(), StatusCode::OK);
    // 第二台（CA2 签）不被信任。
    assert!(
        client1
            .get(format!(
                "https://localhost:{}/healthz",
                second_server.server_port
            ))
            .send()
            .await
            .is_err(),
        "client rooted at CA1 must not trust CA2"
    );

    // ③ 轮换：推送 rev2（锚 = CA2）→ peer 落盘 → watch → field-api 重建 client。
    let bundle2 = signed_bundle(
        &pkcs8,
        2,
        vec![anchor_from_pem(
            "center-ca-2",
            "wist-center",
            &second_server.ca_cert,
        )],
    );
    let (status, body) = put_bundle(&peer, &bundle2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], true);
    rx.changed().await.expect("second watch notification");
    let watched2 = rx.borrow().clone().expect("bundle rev2");
    assert_eq!(watched2.revision, 2);

    let changed = runtime
        .apply_bundle((*watched2).clone())
        .expect("hot reload rev2");
    assert!(changed, "new anchor set must request client rebuild");
    assert_eq!(runtime.status().revision, Some(2));
    let client2 = build_distribution_client(5, None, &runtime.anchors()).expect("client 2");
    let ok = client2
        .get(format!(
            "https://localhost:{}/healthz",
            second_server.server_port
        ))
        .send()
        .await
        .expect("GET with CA2 anchor");
    assert_eq!(ok.status(), StatusCode::OK);
    // 旧 CA1 不再受信。
    assert!(
        client2
            .get(format!(
                "https://localhost:{}/healthz",
                first_server.server_port
            ))
            .send()
            .await
            .is_err(),
        "rotated client must no longer trust CA1"
    );

    first_server.task.abort();
    second_server.task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
