//! 分层配置：主配置 + `${VAR}` 展开（与 center / evidence 同口径，fail-closed）。
//!
//! 这个服务**不持有**证据桶凭据；它持有的只有「到证据服务的身份」——
//! 租户、scope、敏感度上限。这三项决定 BFF 能要到什么，所以它们只出现在配置里，
//! **不接受**浏览器传参。

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};
use serde::Deserialize;

const SEC_FILE_ENV: &str = "WIST_FIELD_SEC_FILE";
const CONFIG_ENV: &str = "WIST_FIELD_CONFIG";
const DIST_CONFIG_ENV: &str = "WIST_FIELD_DISTRIBUTION_CONFIG";

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    /// `auth.mode = "cred"` 时必填；`ingress` 时可有可无。
    pub credentials: Option<CredentialsConfig>,
    pub evidence: EvidenceConfig,
    pub atlas: Option<AtlasConfig>,
    pub metrics: Option<MetricsConfig>,
    pub integration: IntegrationConfig,
    /// 数据分发：把本栈数据按客户推送到中心快照端点。`targets` 空 = 未启用。
    pub distribution: DistributionConfig,
    /// trust bundle 消费：cred 经 peer 推送落盘后用于构建分发信任根。
    pub trust: TrustConfig,
    /// 业务层：主机集合 → 命名的逻辑单元。空 = 还没做归属记账。
    pub business: Vec<BusinessUnit>,
}

/// 一个业务单元（「这条业务线算谁的产出」）。
///
/// 业务单元 **不是** `app`：`app` 表达用途（这台机器上跑什么），业务单元表达归属
/// （这台机器的开销算到哪条业务上）。归属关系只存在于本配置里，**不下沉到数据面**——
/// agentd / wparse 的 label 契约不需要知道记账口径。
#[derive(Debug, Clone)]
pub struct BusinessUnit {
    pub id: String,
    /// 展示名；配置里留空时用 `id`。
    pub name: String,
    /// 归属主机（`agent` label 的值，形如 `agent-host-<hash>`）。
    pub agents: Vec<String>,
}

/// 展示给运维的「数据面接入」信息。
///
/// 这里**只放公开信息**（写端点、允许的 kind）；站点 token 永远不出现在响应里。
#[derive(Debug, Clone)]
pub struct IntegrationConfig {
    /// 数据面能看到的证据写端点（`http://<内网地址>:<端口>/internal/evidence`）。
    /// 没配就不展示 URL，只展示占位符。
    pub sink_url: Option<String>,
    /// **BFF 视角**的写端点探活地址（容器网络里的地址，通常是 `http://evidence:8080/healthz`）。
    /// 它与 `sink_url` 不是一回事：`sink_url` 是给数据面看的，BFF 到不了。
    pub sink_health_url: Option<String>,
    pub allowed_kinds: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_addr: String,
}

/// `cred`：按 `wist-cred` 签发的 token 认证（`Authorization: Bearer wcr_…`），
/// 摘要由 cred 通过 mTLS 推过来；`ingress`：入口（VPN / 堡垒机 / 反代）已认证并注入操作者头。
///
/// **没有「不校验」这一档**：dev 直通曾经存在，但一个计算区界面「默认谁都能进」是不可接受的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Cred,
    Ingress,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub mode: AuthMode,
    pub operator_header: String,
    /// 要求每条凭据都必须声明 `resources.tenants`（默认关 = M1.5 兼容）。
    ///
    /// 打开后，没有 `resources.tenants` 的令牌一律 403。为什么要这个开关：
    /// “漏配 / 旧令牌”在多客户站点上就等于全客户可见，而这件事在页面上看不出来。
    /// 只对 `cred` 模式有意义；`ingress` 没有凭据可收窄，配了就是错配置。
    pub require_tenant_scope: bool,
}

/// 访问凭据（`wist-cred` 的验证方 `X`）。
#[derive(Debug, Clone)]
pub struct CredentialsConfig {
    /// 接入命令落的 `cred.toml`（identity + verify 两段都以它为准）。
    pub file: PathBuf,
    /// cred 推送摘要的 mTLS 监听（宿主/栈内端口由编排决定）。
    pub listen_addr: String,
    /// 摘要表落盘（**只存 sha256**）。
    pub store_path: PathBuf,
    /// 进入 console 需要的角色（cred 页面签发时选的角色组合里至少要命中一个）。
    pub required_roles: Vec<String>,
    /// 向 cred 暴露的信任证书（cred 主动来拉取）：本服务的 web CA / 证书文件。
    pub trust_anchors: Vec<TrustAnchorConfig>,
}

/// `[credentials.trust_anchors]`：一个公开给 cred 拉取的证书文件。
///
/// `file` 相对路径按 `cred.toml` 所在目录解；`hosts` 为空 = 由 cred 回落为
/// 该认证系统登记的 host；`id` 不写时由 cred 按 `peer-<service>-<sha12>` 生成。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchorConfig {
    pub file: PathBuf,
    pub hosts: Vec<String>,
    pub id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EvidenceConfig {
    pub base_url: String,
    /// 单客户站点的兜底租户（也是多客户部署里“没有可选集合”时的值）。
    ///
    /// **不返回给前端**：前端只拿到 `tenants` 集合（见 `/api/session`），
    /// 不允许它猜一个默认值 —— 那类“默认选第一个”正是越权/看错客户的来源。
    pub default_tenant: Option<String>,
    /// 多客户：**本部署服务的**客户集合（白名单 / 上限），不是「调用方能看什么」。
    ///
    /// 调用方的生效集合 = 本集合 ∩ 凭据的 `resources.tenants`（见 `Principal::from_caller`）；
    /// 令牌没有声明 `resources.tenants` 时就是本集合（M1.5 的旧行为），
    /// 声明了但一个都不相交时是「什么都看不到」（fail-closed，不回落到 `default_tenant`）。
    ///
    /// 空 = 单客户站点（由 `default_tenant` 兜底）。
    pub allowed_tenants: Vec<String>,
    pub scopes: Vec<String>,
    pub max_sensitivity: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct AtlasConfig {
    /// 资产拓扑读接口（`/healthz`、`/api/*`）。
    pub base_url: String,
    /// 允许写业务单元的角色。空 = 不做额外角色校验（兼容旧部署）。
    pub write_roles: Vec<String>,
    /// 读接口的令牌（atlas 的 `WIST_ATLAS_TOKEN`）。
    ///
    /// atlas 从 0.3.4 起读接口要 `Authorization: Bearer`；BFF 是唯一会发这个头的调用方
    /// （浏览器只拿 BFF 的令牌）。没配 = 对面没开鉴权（老版本 atlas）。
    pub auth_token: Option<String>,
    /// 数据面能看到的 atlas 写端点（`http://<内网地址>:<端口>/internal/atlas`）。
    /// 与 `integration.sink_url` 同一个意思：给运维 copy，不是 BFF 自己用的地址。
    pub sink_url: Option<String>,
}

/// VictoriaMetrics（或任何兼容的 Prometheus 查询 API）。
#[derive(Debug, Clone)]
pub struct MetricsConfig {
    /// BFF 视角的查询入口（栈内地址，用于探活与指标页）。
    pub base_url: String,
    /// **数据面视角**的写入端点（`http://<内网地址>:<宿主端口>`）。
    ///
    /// 与 `atlas.sink_url` 同一个意思：给数据面看 / copy 的地址，BFF 自己不去写。
    /// 没配就不展示写入样板 —— 不编造一个假地址，那正是这份配置存在的理由。
    pub write_url: Option<String>,
}

/// trust bundle 消费配置（`[trust]`）。
#[derive(Debug, Clone)]
pub struct TrustConfig {
    /// cred 经 peer 推送落盘的 bundle；`None` = 不消费。
    pub bundle_file: Option<PathBuf>,
    /// 显式验签公钥文件；`None` = 按默认位置/兼容路径解析。
    pub trust_bundle_public_key_file: Option<PathBuf>,
    /// `identity/trust/trust-bundle-signing.pub` 解析后的默认路径（相对主配置目录）。
    pub default_public_key_file: PathBuf,
    /// service 白名单；空 = 只按 hosts（不按 service 过滤）。
    pub services: Vec<String>,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            bundle_file: None,
            trust_bundle_public_key_file: None,
            default_public_key_file: PathBuf::from("identity/trust/trust-bundle-signing.pub"),
            services: vec!["wist-center".to_string()],
        }
    }
}

/// 数据分发：定时把本栈数据（如安全访问单元导出）按客户推送到中心。
#[derive(Debug, Clone)]
pub struct DistributionConfig {
    /// 分发周期（秒）；默认 300。
    pub interval_secs: u64,
    /// 分发历史落盘路径；`None` = 只保留在内存。
    pub history_path: Option<PathBuf>,
    /// 中心 HTTPS 信任锚（可选 PEM CA 文件）；`None` = 只信任系统根。
    pub ca_file: Option<PathBuf>,
    pub targets: Vec<DistributionTarget>,
}

impl Default for DistributionConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            history_path: None,
            ca_file: None,
            targets: Vec::new(),
        }
    }
}

/// 一条分发目标：数据源 → 中心快照 kind。
#[derive(Debug, Clone)]
pub struct DistributionTarget {
    pub id: String,
    pub source: DistributionSource,
    /// 中心快照 kind（写入 `/api/v1/open/atlas/snapshots/{kind}`）。
    pub kind: String,
    /// 中心平台服务面基地址（不含 `/api/v1/...`），如 `http://center:3105`。
    pub snapshot_base_url: String,
    /// 中心 admin / api 角色 Bearer 令牌。
    pub token: String,
}

/// 可分发数据源（闭集：避免自由 URL 把 BFF 变成任意代理）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionSource {
    /// atlas 安全访问单元全量导出：`GET /api/secure-access-units/export`。
    SecureAccessUnits,
    /// atlas ZTNA 资产模型快照：`GET /api/export/ztna/asset-model`。
    ZtnaAssetModel,
    /// atlas 客户外部地址快照：`GET /api/export/external-addresses`。
    ExternalAddresses,
}

impl DistributionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecureAccessUnits => "secure-access-units",
            Self::ZtnaAssetModel => "ztna-asset-model",
            Self::ExternalAddresses => "external-addresses",
        }
    }

    /// atlas 上的导出路径（`tenant` 由调用方追加）。
    pub fn atlas_path(self) -> &'static str {
        match self {
            Self::SecureAccessUnits => "/api/secure-access-units/export",
            Self::ZtnaAssetModel => "/api/export/ztna/asset-model",
            Self::ExternalAddresses => "/api/export/external-addresses",
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => match std::env::var_os(CONFIG_ENV).filter(|value| !value.is_empty()) {
                Some(value) => PathBuf::from(value),
                None => PathBuf::from("field-api.toml"),
            },
        };
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read config {}", path.display()))?;
        let raw: RawConfig =
            toml::from_str(&raw).with_context(|| format!("parse config {}", path.display()))?;
        let env = secret_dict()?;
        let mut config = raw.resolve(&env)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new(""));
        config.trust = absolutize_trust(config.trust, base_dir);
        config.distribution = load_distribution_config(
            &path,
            config.atlas.as_ref(),
            config.credentials.as_ref(),
            &env,
        )?;
        Ok(config)
    }
}

/// 相对路径按主配置目录解析（与 distribution.ca_file 一致）。
fn absolutize_trust(mut trust: TrustConfig, base_dir: &Path) -> TrustConfig {
    if let Some(path) = trust.bundle_file.as_ref()
        && path.is_relative()
    {
        trust.bundle_file = Some(base_dir.join(path));
    }
    if let Some(path) = trust.trust_bundle_public_key_file.as_ref()
        && path.is_relative()
    {
        trust.trust_bundle_public_key_file = Some(base_dir.join(path));
    }
    trust.default_public_key_file = base_dir.join(&trust.default_public_key_file);
    trust
}

/// 读取独立的分发配置文件：`WIST_FIELD_DISTRIBUTION_CONFIG` 显式指定，
/// 否则默认取主配置同目录的 `distribution.toml`；文件不存在 = 不启用分发。
fn load_distribution_config(
    main_config_path: &Path,
    atlas: Option<&AtlasConfig>,
    credentials: Option<&CredentialsConfig>,
    env: &EnvDict,
) -> anyhow::Result<DistributionConfig> {
    let (path, explicit) = match std::env::var_os(DIST_CONFIG_ENV).filter(|value| !value.is_empty())
    {
        Some(value) => (PathBuf::from(value), true),
        None => {
            let dir = main_config_path.parent().unwrap_or_else(|| Path::new(""));
            (dir.join("distribution.toml"), false)
        }
    };
    if !path.exists() {
        if explicit {
            bail!(
                "distribution config file not found: {} ({DIST_CONFIG_ENV})",
                path.display()
            );
        }
        return Ok(DistributionConfig {
            history_path: default_history_path(credentials),
            ..DistributionConfig::default()
        });
    }
    let raw = fs_read_to_string(&path)?;
    let raw: RawDistribution = toml::from_str(&raw)
        .with_context(|| format!("parse distribution config {}", path.display()))?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new(""));
    resolve_distribution(raw, atlas, credentials, env, base_dir)
}

fn fs_read_to_string(path: &Path) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))
}

fn default_history_path(credentials: Option<&CredentialsConfig>) -> Option<PathBuf> {
    credentials.and_then(|credentials| {
        credentials
            .store_path
            .parent()
            .map(|parent| parent.join("distribution-history.json"))
    })
}

fn expand(env: &EnvDict, value: &str) -> anyhow::Result<String> {
    let expanded: String = value.to_string().env_eval(env);
    if expanded.needs_env_eval() {
        bail!(
            "unresolved environment variable(s) in {value:?}: {}",
            expanded.list_env_vars().join(", ")
        );
    }
    Ok(expanded)
}

/// 给**不受 `RawConfig` 管的文件**（如 `cred.toml`）用的展开：`${SEC_…}` / `${ENV}`。
/// `cred.toml` 是 cred-peer 的配置格式，不过 BFF 的 `RawConfig`；但里面的秘密
/// （`[init].setup_code`）必须同样走密钥文件，而不是写死在栈模板里。
pub(crate) fn expand_secret(value: &str) -> Result<String, String> {
    let env = secret_dict().map_err(|err| format!("{err}"))?;
    expand(&env, value).map_err(|err| format!("{err}"))
}

fn secret_dict() -> anyhow::Result<EnvDict> {
    let mut dict = match std::env::var_os(SEC_FILE_ENV).filter(|path| !path.is_empty()) {
        Some(path) => load_sec_file(Path::new(&path))?,
        None => load_sec_dict().map_err(|err| anyhow::anyhow!("failed to load secrets: {err}"))?,
    };
    for (key, value) in std::env::vars() {
        dict.insert(key, ValueType::from(value.as_str()));
    }
    Ok(dict)
}

fn load_sec_file(path: &Path) -> anyhow::Result<EnvDict> {
    if !path.exists() {
        bail!(
            "secrets file not found: {} ({SEC_FILE_ENV})",
            path.display()
        );
    }
    let space = load_secfile_by(path.to_path_buf(), SecFileFmt::Yaml)
        .map_err(|err| anyhow::anyhow!("failed to load secrets {}: {err}", path.display()))?;
    let mut dict = EnvDict::new();
    for (key, value) in space.no_sec() {
        dict.insert(key, value);
    }
    Ok(dict)
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(default)]
    server: RawServer,
    #[serde(default)]
    auth: RawAuth,
    #[serde(default)]
    credentials: Option<RawCredentials>,
    evidence: RawEvidence,
    #[serde(default)]
    atlas: Option<RawAtlas>,
    #[serde(default)]
    metrics: Option<RawMetrics>,
    #[serde(default)]
    integration: RawIntegration,
    #[serde(default)]
    trust: RawTrust,
    #[serde(default)]
    business: RawBusiness,
}

#[derive(Debug, Deserialize)]
struct RawTrust {
    #[serde(default)]
    bundle_file: String,
    #[serde(default)]
    trust_bundle_public_key_file: String,
    #[serde(default = "default_trust_services")]
    services: Vec<String>,
}

fn default_trust_services() -> Vec<String> {
    vec!["wist-center".to_string()]
}

impl Default for RawTrust {
    fn default() -> Self {
        Self {
            bundle_file: String::new(),
            trust_bundle_public_key_file: String::new(),
            services: default_trust_services(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawDistribution {
    #[serde(default = "default_distribution_interval")]
    interval_secs: u64,
    #[serde(default)]
    history_path: String,
    /// 中心 HTTPS 信任锚（可选 CA PEM 文件）；空 = 系统根。
    #[serde(default)]
    ca_file: String,
    #[serde(default)]
    targets: Vec<RawDistributionTarget>,
}

impl Default for RawDistribution {
    fn default() -> Self {
        Self {
            interval_secs: default_distribution_interval(),
            history_path: String::new(),
            ca_file: String::new(),
            targets: Vec::new(),
        }
    }
}

fn default_distribution_interval() -> u64 {
    300
}

#[derive(Debug, Deserialize)]
struct RawDistributionTarget {
    id: String,
    source: String,
    kind: String,
    snapshot_base_url: String,
    token: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawBusiness {
    #[serde(default)]
    units: Vec<RawBusinessUnit>,
}

#[derive(Debug, Deserialize)]
struct RawBusinessUnit {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    agents: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawIntegration {
    #[serde(default)]
    sink_url: String,
    #[serde(default)]
    sink_health_url: String,
    #[serde(default = "default_integration_kinds")]
    allowed_kinds: Vec<String>,
}

impl Default for RawIntegration {
    fn default() -> Self {
        Self {
            sink_url: String::new(),
            sink_health_url: String::new(),
            allowed_kinds: default_integration_kinds(),
        }
    }
}

fn default_integration_kinds() -> Vec<String> {
    vec!["investigation_report".to_string()]
}

#[derive(Debug, Deserialize)]
struct RawServer {
    #[serde(default = "default_listen")]
    listen_addr: String,
}

impl Default for RawServer {
    fn default() -> Self {
        Self {
            listen_addr: default_listen(),
        }
    }
}

fn default_listen() -> String {
    "0.0.0.0:8080".to_string()
}

#[derive(Debug, Deserialize)]
struct RawCredentials {
    /// 接入命令落的 `cred.toml`（必填）。
    file: String,
    #[serde(default = "default_credentials_listen")]
    listen_addr: String,
    #[serde(default = "default_credentials_store")]
    store_path: String,
    #[serde(default = "default_required_roles")]
    required_roles: Vec<String>,
    #[serde(default)]
    trust_anchors: Vec<RawCredentialsTrustAnchor>,
}

#[derive(Debug, Deserialize)]
struct RawCredentialsTrustAnchor {
    #[serde(default)]
    file: String,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    id: Option<String>,
}

fn default_credentials_listen() -> String {
    "0.0.0.0:3103".to_string()
}

fn default_credentials_store() -> String {
    "state/credentials.json".to_string()
}

fn default_required_roles() -> Vec<String> {
    vec!["read".to_string()]
}

#[derive(Debug, Deserialize)]
struct RawAuth {
    #[serde(default = "default_auth_mode")]
    mode: String,
    #[serde(default = "default_operator_header")]
    operator_header: String,
    /// 见 `AuthConfig::require_tenant_scope`。
    #[serde(default)]
    require_tenant_scope: bool,
}

impl Default for RawAuth {
    fn default() -> Self {
        Self {
            mode: default_auth_mode(),
            operator_header: default_operator_header(),
            require_tenant_scope: false,
        }
    }
}

fn default_auth_mode() -> String {
    // 默认走凭据：没配 `[credentials]` 就在启动时报错，而不是默默退化成「谁都能进」。
    "cred".to_string()
}

fn default_operator_header() -> String {
    "x-field-operator".to_string()
}

#[derive(Debug, Deserialize)]
struct RawEvidence {
    base_url: String,
    /// 旧名 `tenant` 仍可读（现场老配置不用改）。
    #[serde(default, alias = "tenant")]
    default_tenant: Option<String>,
    #[serde(default)]
    allowed_tenants: Vec<String>,
    #[serde(default = "default_scopes")]
    scopes: Vec<String>,
    #[serde(default = "default_max_sensitivity")]
    max_sensitivity: String,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
}

fn default_scopes() -> Vec<String> {
    vec!["evidence:read".to_string()]
}

fn default_max_sensitivity() -> String {
    "paths".to_string()
}

fn default_timeout() -> u64 {
    10
}

#[derive(Debug, Deserialize)]
struct RawAtlas {
    base_url: String,
    #[serde(default)]
    auth_token: String,
    #[serde(default)]
    sink_url: String,
    #[serde(default)]
    write_roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawMetrics {
    base_url: String,
    #[serde(default)]
    write_url: String,
}

impl RawConfig {
    fn resolve(self, env: &EnvDict) -> anyhow::Result<Config> {
        let mode = match self.auth.mode.trim() {
            "cred" => AuthMode::Cred,
            "ingress" => AuthMode::Ingress,
            other => bail!("auth.mode must be cred|ingress, got {other:?}"),
        };
        if mode == AuthMode::Cred && self.credentials.is_none() {
            // fail-closed：说好了走凭据却没给材料，不能默默降级成
            // 「ingress 但又没有入口」那种 401 满地跑的半吊子状态。
            bail!("auth.mode = cred requires a [credentials] section (file = <cred.toml>)");
        }
        if self.auth.operator_header.trim().is_empty() {
            bail!("auth.operator_header must not be empty");
        }
        if mode == AuthMode::Ingress && self.auth.require_tenant_scope {
            // 一个“看起来开了、其实什么都不拦”的安全开关比没开更危险。
            bail!(
                "auth.require_tenant_scope only applies to auth.mode = cred \
                 (ingress has no credentials to narrow)"
            );
        }
        // 单客户站点：没有可选集合时，必须有一个兜底租户（否则不知道该查谁）。
        if self.evidence.allowed_tenants.is_empty()
            && self
                .evidence
                .default_tenant
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            bail!("evidence.default_tenant (or allowed_tenants) must not be empty");
        }
        if self.evidence.scopes.is_empty() {
            bail!("evidence.scopes must list at least one scope");
        }
        if self.evidence.timeout_secs == 0 {
            bail!("evidence.timeout_secs must be > 0");
        }
        let expires = self.evidence.max_sensitivity.trim().to_ascii_lowercase();
        if !matches!(
            expires.as_str(),
            "metrics"
                | "paths"
                | "commandlines"
                | "identities"
                | "secret_metadata"
                | "security_posture"
        ) {
            bail!(
                "evidence.max_sensitivity must be one of metrics|paths|commandlines|identities|secret_metadata|security_posture, got {:?}",
                self.evidence.max_sensitivity
            );
        }

        let credentials = match self.credentials {
            Some(raw) => {
                if raw.file.trim().is_empty() {
                    bail!("credentials.file must point at the cred.toml from the join command");
                }
                if raw.required_roles.is_empty() {
                    bail!("credentials.required_roles must list at least one role");
                }
                let mut trust_anchors = Vec::with_capacity(raw.trust_anchors.len());
                for (index, anchor) in raw.trust_anchors.into_iter().enumerate() {
                    let file = expand(env, &anchor.file)?;
                    let file = file.trim();
                    if file.is_empty() {
                        bail!("credentials.trust_anchors[{index}].file must not be empty");
                    }
                    let hosts = anchor
                        .hosts
                        .into_iter()
                        .map(|host| host.trim().to_string())
                        .filter(|host| !host.is_empty())
                        .collect();
                    let id = anchor
                        .id
                        .map(|id| id.trim().to_string())
                        .filter(|id| !id.is_empty());
                    trust_anchors.push(TrustAnchorConfig {
                        file: file.into(),
                        hosts,
                        id,
                    });
                }
                Some(CredentialsConfig {
                    file: expand(env, &raw.file)?.into(),
                    listen_addr: expand(env, &raw.listen_addr)?,
                    store_path: expand(env, &raw.store_path)?.into(),
                    required_roles: raw.required_roles,
                    trust_anchors,
                })
            }
            None => None,
        };
        let atlas = match self.atlas {
            Some(atlas) => {
                let mut write_roles = Vec::new();
                for role in &atlas.write_roles {
                    let role = expand(env, role)?.trim().to_string();
                    if !role.is_empty() {
                        write_roles.push(role);
                    }
                }
                Some(AtlasConfig {
                    base_url: expand(env, &atlas.base_url)?,
                    write_roles,
                    auth_token: if atlas.auth_token.trim().is_empty() {
                        None
                    } else {
                        Some(expand(env, &atlas.auth_token)?)
                    },
                    sink_url: if atlas.sink_url.trim().is_empty() {
                        None
                    } else {
                        Some(expand(env, &atlas.sink_url)?)
                    },
                })
            }
            None => None,
        };
        let default_history_path = default_history_path(credentials.as_ref());
        Ok(Config {
            server: ServerConfig {
                listen_addr: self.server.listen_addr,
            },
            auth: AuthConfig {
                mode,
                operator_header: self.auth.operator_header,
                require_tenant_scope: self.auth.require_tenant_scope,
            },
            credentials,
            evidence: EvidenceConfig {
                base_url: expand(env, &self.evidence.base_url)?,
                // 租户要能写 `${EVIDENCE_TENANT}`：以前没走 expand，模板只能写字面量。
                default_tenant: match self.evidence.default_tenant.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => Some(expand(env, raw)?),
                    _ => None,
                },
                allowed_tenants: {
                    let mut tenants = Vec::new();
                    for raw in &self.evidence.allowed_tenants {
                        let tenant = expand(env, raw)?.trim().to_string();
                        if tenant.is_empty() {
                            continue;
                        }
                        if !tenants.contains(&tenant) {
                            tenants.push(tenant);
                        }
                    }
                    tenants
                },
                scopes: self.evidence.scopes,
                max_sensitivity: expires,
                timeout_secs: self.evidence.timeout_secs,
            },
            atlas,
            metrics: match self.metrics {
                Some(metrics) if !metrics.base_url.trim().is_empty() => Some(MetricsConfig {
                    base_url: expand(env, &metrics.base_url)?,
                    write_url: if metrics.write_url.trim().is_empty() {
                        None
                    } else {
                        Some(expand(env, &metrics.write_url)?)
                    },
                }),
                _ => None,
            },
            integration: IntegrationConfig {
                sink_url: if self.integration.sink_url.trim().is_empty() {
                    None
                } else {
                    Some(expand(env, &self.integration.sink_url)?)
                },
                sink_health_url: if self.integration.sink_health_url.trim().is_empty() {
                    None
                } else {
                    Some(expand(env, &self.integration.sink_health_url)?)
                },
                allowed_kinds: self.integration.allowed_kinds,
            },
            distribution: DistributionConfig {
                history_path: default_history_path,
                ..DistributionConfig::default()
            },
            trust: TrustConfig {
                bundle_file: if self.trust.bundle_file.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(expand(env, &self.trust.bundle_file)?))
                },
                trust_bundle_public_key_file: if self
                    .trust
                    .trust_bundle_public_key_file
                    .trim()
                    .is_empty()
                {
                    None
                } else {
                    Some(PathBuf::from(expand(
                        env,
                        &self.trust.trust_bundle_public_key_file,
                    )?))
                },
                default_public_key_file: PathBuf::from("identity/trust/trust-bundle-signing.pub"),
                services: self
                    .trust
                    .services
                    .into_iter()
                    .map(|service| service.trim().to_ascii_lowercase())
                    .filter(|service| !service.is_empty())
                    .collect(),
            },
            business: resolve_business(self.business)?,
        })
    }
}

fn resolve_distribution(
    raw: RawDistribution,
    atlas: Option<&AtlasConfig>,
    credentials: Option<&CredentialsConfig>,
    env: &EnvDict,
    base_dir: &Path,
) -> anyhow::Result<DistributionConfig> {
    if raw.interval_secs == 0 {
        bail!("distribution.interval_secs must be > 0");
    }
    let mut ids: HashSet<String> = HashSet::new();
    let mut targets = Vec::with_capacity(raw.targets.len());
    for target in raw.targets {
        let id = expand(env, &target.id)?.trim().to_string();
        if id.is_empty() {
            bail!("distribution.targets[].id must not be empty");
        }
        if !ids.insert(id.clone()) {
            bail!("duplicate distribution target id {id:?}");
        }
        let source = match expand(env, &target.source)?.trim() {
            "secure-access-units" => DistributionSource::SecureAccessUnits,
            "ztna-asset-model" => DistributionSource::ZtnaAssetModel,
            "external-addresses" => DistributionSource::ExternalAddresses,
            other => bail!(
                "distribution.targets[{id:?}].source must be secure-access-units|ztna-asset-model|external-addresses, got {other:?}"
            ),
        };
        let kind = expand(env, &target.kind)?.trim().to_string();
        if !is_snapshot_kind(&kind) {
            bail!(
                "distribution.targets[{id:?}].kind must be 1..=64 ascii letters/digits/./_/- and must not start with a dot"
            );
        }
        let snapshot_base_url = expand(env, &target.snapshot_base_url)?
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !(snapshot_base_url.starts_with("http://") || snapshot_base_url.starts_with("https://"))
        {
            bail!(
                "distribution.targets[{id:?}].snapshot_base_url must start with http:// or https://"
            );
        }
        let token = expand(env, &target.token)?.trim().to_string();
        if token.is_empty() {
            bail!("distribution.targets[{id:?}].token must not be empty");
        }
        if atlas.is_none_or(|atlas| atlas.base_url.trim().is_empty()) {
            bail!("distribution target {id:?} requires [atlas].base_url");
        }
        targets.push(DistributionTarget {
            id,
            source,
            kind,
            snapshot_base_url,
            token,
        });
    }
    let history_path = if raw.history_path.trim().is_empty() {
        // 默认跟凭据状态表放同一目录（栈里是 /var/lib/wist-field-api）；
        // ingress 模式没有凭据状态时可用 `distribution.toml` 的 `history_path` 显式指定。
        default_history_path(credentials)
    } else {
        Some(PathBuf::from(expand(env, &raw.history_path)?))
    };
    let ca_file = if raw.ca_file.trim().is_empty() {
        None
    } else {
        let expanded = expand(env, &raw.ca_file)?;
        let path = PathBuf::from(expanded.trim());
        Some(if path.is_absolute() {
            path
        } else {
            base_dir.join(path)
        })
    };
    Ok(DistributionConfig {
        interval_secs: raw.interval_secs,
        history_path,
        ca_file,
        targets,
    })
}

fn is_snapshot_kind(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('.')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn resolve_business(raw: RawBusiness) -> anyhow::Result<Vec<BusinessUnit>> {
    let mut ids: HashSet<String> = HashSet::new();
    // 一台主机只能属于一个业务：跨业务共会导致投入（CPU / 内存 / 磁盘）重复计账。
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    let mut units = Vec::with_capacity(raw.units.len());
    for unit in raw.units {
        let id = unit.id.trim().to_string();
        if id.is_empty() {
            bail!("business.units[].id must not be empty");
        }
        if !ids.insert(id.clone()) {
            bail!("duplicate business unit id {id:?}");
        }
        let name = match unit.name.trim() {
            "" => id.clone(),
            name => name.to_string(),
        };
        let mut agents: Vec<String> = Vec::with_capacity(unit.agents.len());
        for agent in unit.agents {
            let agent = agent.trim().to_string();
            if agent.is_empty() || agents.contains(&agent) {
                continue;
            }
            if let Some(owner) = owners.get(&agent) {
                bail!("agent {agent:?} is assigned to both business units {owner:?} and {id:?}");
            }
            owners.insert(agent.clone(), id.clone());
            agents.push(agent);
        }
        units.push(BusinessUnit { id, name, agents });
    }
    Ok(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> anyhow::Result<Config> {
        let raw: RawConfig = toml::from_str(raw)?;
        raw.resolve(&EnvDict::new())
    }

    #[test]
    fn defaults_are_cred_read_only() {
        let config = parse(
            r#"
            [credentials]
            file = "/etc/wist-field-api/cred/cred.toml"

            [evidence]
            base_url = "http://127.0.0.1:8443"
            tenant = "t-001"
            "#,
        )
        .expect("minimal config should parse");
        // 默认走凭据，不是「不校验」：没有 token 就进不来。
        assert_eq!(config.auth.mode, AuthMode::Cred);
        let credentials = config.credentials.as_ref().expect("credentials");
        assert_eq!(credentials.required_roles, vec!["read"]);
        assert_eq!(config.auth.operator_header, "x-field-operator");
        // 默认不强制凭据作用域（老部署 / 老令牌照旧可用）。
        assert!(!config.auth.require_tenant_scope);
        assert_eq!(config.evidence.scopes, vec!["evidence:read"]);
        assert_eq!(config.evidence.max_sensitivity, "paths");
        assert!(config.atlas.is_none());
        assert!(config.integration.sink_url.is_none());
        assert!(config.integration.sink_health_url.is_none());
    }

    #[test]
    fn credentials_trust_anchors_are_parsed() {
        let config = parse(
            r#"
            [credentials]
            file = "/cred/cred.toml"

            [[credentials.trust_anchors]]
            file = "/certs/public/web-ca.crt.pem"
            hosts = ["field.example.com", " field2.example.com "]
            id = "field-web-ca"

            [[credentials.trust_anchors]]
            file = "relative/web-ca.pem"
            id = "  "

            [evidence]
            base_url = "http://127.0.0.1:8443"
            tenant = "t-001"
            "#,
        )
        .expect("config with trust anchors");
        let credentials = config.credentials.as_ref().expect("credentials");
        assert_eq!(credentials.trust_anchors.len(), 2);
        let first = &credentials.trust_anchors[0];
        assert_eq!(first.file, PathBuf::from("/certs/public/web-ca.crt.pem"));
        assert_eq!(first.hosts, vec!["field.example.com", "field2.example.com"]);
        assert_eq!(first.id.as_deref(), Some("field-web-ca"));
        let second = &credentials.trust_anchors[1];
        assert_eq!(second.file, PathBuf::from("relative/web-ca.pem"));
        assert!(second.hosts.is_empty());
        assert_eq!(second.id, None);
    }

    #[test]
    fn empty_trust_anchor_file_is_rejected() {
        let error = parse(
            r#"
            [credentials]
            file = "/cred/cred.toml"

            [[credentials.trust_anchors]]
            file = ""

            [evidence]
            base_url = "http://127.0.0.1:8443"
            tenant = "t-001"
            "#,
        )
        .expect_err("empty trust anchor file must fail");
        assert!(
            error
                .to_string()
                .contains("credentials.trust_anchors[0].file"),
            "{error}"
        );
    }

    #[test]
    fn trust_section_defaults_and_parses_services() {
        let config = parse(
            r#"
            [auth]
            mode = "ingress"

            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            "#,
        )
        .expect("minimal ingress config");
        assert!(config.trust.bundle_file.is_none());
        assert!(config.trust.trust_bundle_public_key_file.is_none());
        assert_eq!(config.trust.services, vec!["wist-center"]);

        let config = parse(
            r#"
            [auth]
            mode = "ingress"

            [evidence]
            base_url = "http://x"
            tenant = "t-001"

            [trust]
            bundle_file = "/var/lib/wist/field-api/state/trust-bundle.json"
            trust_bundle_public_key_file = "identity/trust/trust-bundle-signing.pub"
            services = ["Wist-Center", "other"]
            "#,
        )
        .expect("config with [trust]");
        assert_eq!(
            config.trust.bundle_file,
            Some(PathBuf::from(
                "/var/lib/wist/field-api/state/trust-bundle.json"
            ))
        );
        assert_eq!(
            config.trust.trust_bundle_public_key_file,
            Some(PathBuf::from("identity/trust/trust-bundle-signing.pub"))
        );
        assert_eq!(config.trust.services, vec!["wist-center", "other"]);
    }

    #[test]
    fn cred_mode_without_credentials_is_rejected() {
        let error = parse(
            r#"
            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            "#,
        )
        .expect_err("cred without materials must fail");
        assert!(
            error
                .to_string()
                .contains("requires a [credentials] section"),
            "{error}"
        );
    }

    #[test]
    fn ingress_mode_does_not_need_credentials() {
        let config = parse(
            r#"
            [auth]
            mode = "ingress"

            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            "#,
        )
        .expect("ingress is still supported behind a proxy");
        assert_eq!(config.auth.mode, AuthMode::Ingress);
        assert!(config.credentials.is_none());
    }

    #[test]
    fn require_tenant_scope_is_parsed_in_cred_mode() {
        let config = parse(
            r#"
            [auth]
            require_tenant_scope = true

            [credentials]
            file = "/etc/wist-field-api/cred/cred.toml"

            [evidence]
            base_url = "http://127.0.0.1:8443"
            tenant = "t-001"
            "#,
        )
        .expect("cred mode may require a tenant scope");
        assert!(config.auth.require_tenant_scope);
    }

    #[test]
    fn require_tenant_scope_in_ingress_mode_is_rejected() {
        // ingress 没有凭据可收窄：配了就是个“看起来在拦、其实什么都不拦”的假开关。
        let error = parse(
            r#"
            [auth]
            mode = "ingress"
            require_tenant_scope = true

            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            "#,
        )
        .expect_err("ingress cannot require a credential scope");
        assert!(
            error.to_string().contains("require_tenant_scope"),
            "{error}"
        );
    }

    #[test]
    fn unknown_auth_mode_is_rejected() {
        let error = parse(
            r#"
            [auth]
            mode = "open"
            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            "#,
        )
        .expect_err("unknown auth mode must fail");
        assert!(error.to_string().contains("auth.mode must be cred|ingress"));
    }

    #[test]
    fn unknown_sensitivity_is_rejected() {
        let error = parse(
            r#"
            [auth]
            mode = "ingress"
            [evidence]
            base_url = "http://x"
            tenant = "t-001"
            max_sensitivity = "everything"
            "#,
        )
        .expect_err("unknown sensitivity must fail");
        assert!(error.to_string().contains("max_sensitivity"));
    }

    #[test]
    fn unresolved_placeholder_is_rejected() {
        let error = parse(
            r#"
            [auth]
            mode = "ingress"
            [evidence]
            base_url = "${SEC_EVIDENCE_URL}"
            tenant = "t-001"
            "#,
        )
        .expect_err("unresolved env must fail");
        assert!(
            error
                .to_string()
                .contains("unresolved environment variable")
        );
    }

    fn atlas_for_distribution() -> AtlasConfig {
        AtlasConfig {
            base_url: "http://atlas:8080".to_string(),
            write_roles: Vec::new(),
            auth_token: None,
            sink_url: None,
        }
    }

    fn distribution_config(raw: &str) -> anyhow::Result<DistributionConfig> {
        let raw: RawDistribution = toml::from_str(raw)?;
        let atlas = atlas_for_distribution();
        resolve_distribution(raw, Some(&atlas), None, &EnvDict::new(), Path::new(""))
    }

    #[test]
    fn distribution_file_parses_targets_and_defaults_interval() {
        let config = distribution_config(
            r#"
            [[targets]]
            id = "center"
            source = "secure-access-units"
            kind = "secure-access-units"
            snapshot_base_url = "http://center:3105/"
            token = "center-token"
            "#,
        )
        .expect("distribution target should parse");
        assert_eq!(config.interval_secs, 300);
        let target = &config.targets[0];
        assert_eq!(target.id, "center");
        assert_eq!(target.source, DistributionSource::SecureAccessUnits);
        assert_eq!(target.kind, "secure-access-units");
        assert_eq!(target.snapshot_base_url, "http://center:3105");
        assert_eq!(target.token, "center-token");
        assert!(config.history_path.is_none());
    }

    #[test]
    fn distribution_history_path_defaults_next_to_credentials_store() {
        let raw: RawDistribution = toml::from_str(
            r#"
            interval_secs = 60
            [[targets]]
            id = "center"
            source = "secure-access-units"
            kind = "secure-access-units"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            "#,
        )
        .expect("distribution toml");
        let atlas = atlas_for_distribution();
        let credentials = CredentialsConfig {
            file: "/etc/wist-field-api/cred/cred.toml".into(),
            listen_addr: "0.0.0.0:3103".to_string(),
            store_path: "/var/lib/wist-field-api/credentials.json".into(),
            required_roles: vec!["read".to_string()],
            trust_anchors: Vec::new(),
        };
        let config = resolve_distribution(
            raw,
            Some(&atlas),
            Some(&credentials),
            &EnvDict::new(),
            Path::new(""),
        )
        .expect("distribution should derive history path");
        assert_eq!(config.interval_secs, 60);
        assert_eq!(
            config.history_path,
            Some(PathBuf::from(
                "/var/lib/wist-field-api/distribution-history.json"
            ))
        );
    }

    #[test]
    fn distribution_file_is_optional_and_loaded_next_to_main_config() {
        let dir = std::env::temp_dir().join(format!(
            "wist-field-api-dist-config-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let main_path = dir.join("field-api.toml");
        std::fs::write(
            &main_path,
            "[evidence]\nbase_url = \"http://x\"\ntenant = \"t-001\"\n",
        )
        .expect("main config");
        let atlas = atlas_for_distribution();
        // 缺文件 = 不启用，不报错。
        let absent = load_distribution_config(&main_path, Some(&atlas), None, &EnvDict::new())
            .expect("missing distribution file is optional");
        assert_eq!(absent.interval_secs, 300);
        assert!(absent.targets.is_empty());

        std::fs::write(
            dir.join("distribution.toml"),
            r#"
            interval_secs = 60
            [[targets]]
            id = "center"
            source = "ztna-asset-model"
            kind = "ztna-asset-model"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            "#,
        )
        .expect("distribution config");
        let loaded = load_distribution_config(&main_path, Some(&atlas), None, &EnvDict::new())
            .expect("distribution file should load");
        assert_eq!(loaded.interval_secs, 60);
        assert_eq!(loaded.targets[0].source, DistributionSource::ZtnaAssetModel);

        std::fs::write(
            dir.join("distribution.toml"),
            r#"
            interval_secs = 60
            [[targets]]
            id = "center-external"
            source = "external-addresses"
            kind = "external-addresses"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            "#,
        )
        .expect("external addresses distribution config");
        let loaded = load_distribution_config(&main_path, Some(&atlas), None, &EnvDict::new())
            .expect("external addresses distribution should load");
        assert_eq!(
            loaded.targets[0].source,
            DistributionSource::ExternalAddresses
        );
        assert_eq!(loaded.targets[0].kind, "external-addresses");
        assert_eq!(
            loaded.targets[0].source.atlas_path(),
            "/api/export/external-addresses"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn distribution_target_requires_atlas_and_rejects_illegal_shapes() {
        let raw: RawDistribution = toml::from_str(
            r#"
            [[targets]]
            id = "center"
            source = "secure-access-units"
            kind = "secure-access-units"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            "#,
        )
        .expect("distribution toml");
        let missing_atlas = resolve_distribution(raw, None, None, &EnvDict::new(), Path::new(""))
            .expect_err("distribution needs atlas");
        assert!(
            missing_atlas
                .to_string()
                .contains("requires [atlas].base_url")
        );

        let duplicate = distribution_config(
            r#"
            [[targets]]
            id = "same"
            source = "secure-access-units"
            kind = "secure-access-units"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            [[targets]]
            id = "same"
            source = "ztna-asset-model"
            kind = "ztna-asset-model"
            snapshot_base_url = "http://center:3105"
            token = "tok"
            "#,
        )
        .expect_err("duplicate id must fail");
        assert!(
            duplicate
                .to_string()
                .contains("duplicate distribution target id")
        );

        for (needle, targets) in [
            (
                "source must be",
                r#"
                [[targets]]
                id = "a"
                source = "free-url"
                kind = "x"
                snapshot_base_url = "http://center:3105"
                token = "tok"
                "#,
            ),
            (
                "kind must be",
                r#"
                [[targets]]
                id = "a"
                source = "secure-access-units"
                kind = "../bad"
                snapshot_base_url = "http://center:3105"
                token = "tok"
                "#,
            ),
            (
                "snapshot_base_url must start",
                r#"
                [[targets]]
                id = "a"
                source = "secure-access-units"
                kind = "x"
                snapshot_base_url = "center:3105"
                token = "tok"
                "#,
            ),
            (
                "token must not be empty",
                r#"
                [[targets]]
                id = "a"
                source = "secure-access-units"
                kind = "x"
                snapshot_base_url = "http://center:3105"
                token = " "
                "#,
            ),
        ] {
            let error = distribution_config(targets).expect_err(needle);
            assert!(
                error.to_string().contains(needle),
                "expected {needle:?}: {error}"
            );
        }
    }

    #[test]
    fn business_units_default_to_the_id_and_drop_blank_agents() {
        let config = parse(
            r#"
            [auth]
            mode = "ingress"
            [evidence]
            base_url = "http://x"
            tenant = "t-001"

            [[business.units]]
            id = "billing"
            agents = ["agent-host-a", " ", "agent-host-b"]
            "#,
        )
        .expect("business units are optional");
        assert_eq!(config.business.len(), 1);
        assert_eq!(config.business[0].name, "billing");
        assert_eq!(
            config.business[0].agents,
            vec!["agent-host-a", "agent-host-b"]
        );
    }

    #[test]
    fn one_agent_cannot_belong_to_two_business_units() {
        let error = parse(
            r#"
            [auth]
            mode = "ingress"
            [evidence]
            base_url = "http://x"
            tenant = "t-001"

            [[business.units]]
            id = "billing"
            agents = ["agent-host-a"]

            [[business.units]]
            id = "search"
            agents = ["agent-host-a"]
            "#,
        )
        .expect_err("shared hosts double-count投入, so they are rejected");
        assert!(error.to_string().contains("assigned to both"), "{error}");
    }
}

#[cfg(test)]
mod tenant_config_tests {
    use super::*;

    fn parse_with(raw: &str, env: EnvDict) -> anyhow::Result<Config> {
        let raw: RawConfig = toml::from_str(raw)?;
        raw.resolve(&env)
    }

    fn base() -> &'static str {
        r#"
        [credentials]
        file = "/etc/wist-field-api/cred/cred.toml"

        [evidence]
        base_url = "http://127.0.0.1:8443"
        "#
    }

    #[test]
    fn the_old_field_name_is_still_accepted() {
        // 现场老配置写的是 `tenant = "..."`；改名不能让它变成“静默没有租户”。
        let config = parse_with(
            &format!("{}{}", base(), "tenant = \"t-001\"\n"),
            EnvDict::new(),
        )
        .expect("legacy field should parse");
        assert_eq!(config.evidence.default_tenant.as_deref(), Some("t-001"));
        assert!(config.evidence.allowed_tenants.is_empty());
    }

    #[test]
    fn a_deployment_with_neither_tenant_nor_set_is_rejected() {
        let error = parse_with(base(), EnvDict::new())
            .expect_err("no tenant at all must fail at startup, not at request time");
        assert!(error.to_string().contains("default_tenant"));
    }

    #[test]
    fn tenants_are_expanded_and_deduplicated() {
        let mut env = EnvDict::new();
        env.insert("EVIDENCE_TENANT", ValueType::from("t-001"));
        env.insert("TENANT_B", ValueType::from("t-002"));
        let config = parse_with(
            &format!(
                "{}default_tenant = \"${{EVIDENCE_TENANT}}\"\n\
                 allowed_tenants = [\"${{EVIDENCE_TENANT}}\", \"${{TENANT_B}}\", \"t-002\"]\n",
                base()
            ),
            env,
        )
        .expect("expanded tenants");
        assert_eq!(config.evidence.default_tenant.as_deref(), Some("t-001"));
        // 去重保留首次出现的顺序。
        assert_eq!(config.evidence.allowed_tenants, vec!["t-001", "t-002"]);
    }

    #[test]
    fn empty_tenant_entries_are_dropped() {
        let config = parse_with(
            &format!("{}allowed_tenants = [\"  \", \"t-001\"]\n", base()),
            EnvDict::new(),
        )
        .expect("empty entries are ignored, not fatal");
        assert_eq!(config.evidence.allowed_tenants, vec!["t-001"]);
    }
}
