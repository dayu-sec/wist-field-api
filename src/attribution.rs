//! 流量聚合边的对端地址归因（BFF 读模型）。
//!
//! 只读取证据服务的 Top-N 聚合边，再按地址查 atlas 的云网络资源精确过滤接口：
//! `GET /api/v2/public-addresses?address=...` 与
//! `GET /api/v2/network-interfaces?private_ip=...`。
//!
//! 归因是消费侧的展示口径，不是 atlas 的资产事实：命中多个（例如不同 VPC 的私网地址
//! 重复）时保留全部候选并标 `ambiguous`，不猜；无命中也明确给出 `unresolved`。
//! 不向 atlas 写任何东西，也不把归因结果沉淀成资产。

use std::collections::{BTreeMap, BTreeSet};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::AtlasConfig;

/// 一次 atlas 查询携带的地址上限（与 atlas 侧 `MAX_IP_FILTER_ITEMS` 对齐）。
pub(crate) const IP_BATCH_SIZE: usize = 200;
const ATLAS_PAGE_LIMIT: u32 = 500;
const MAX_ATLAS_PAGES: usize = 100;

#[derive(Debug)]
pub enum AttributionError {
    Upstream(String),
}

/// 给聚合响应补上 `attributions`。
pub async fn attribute_aggregate(
    http: &reqwest::Client,
    atlas: &AtlasConfig,
    tenant: &str,
    aggregate: Value,
) -> Result<Value, AttributionError> {
    let Value::Object(mut map) = aggregate else {
        return Err(AttributionError::Upstream(
            "evidence aggregate response is not a JSON object".to_string(),
        ));
    };

    let peers = peer_addresses(&map)?;
    let queryable_peers: Vec<String> = peers
        .iter()
        .filter(|address| address.parse::<std::net::IpAddr>().is_ok())
        .cloned()
        .collect();

    let mut public_addresses = Vec::new();
    for chunk in queryable_peers.chunks(IP_BATCH_SIZE) {
        let mut page = fetch_pages::<AtlasPublicAddress>(
            http,
            atlas,
            tenant,
            "/api/v2/public-addresses",
            "address",
            chunk,
        )
        .await?;
        public_addresses.append(&mut page);
    }

    // 公网地址绑定的私网地址也要查一次 ENI，才能把公网对端归到 VPC / 子网 / 主机。
    let mut private_ip_set: BTreeSet<String> = queryable_peers.iter().cloned().collect();
    for item in &public_addresses {
        if let Some(binding) = item.binding.as_ref()
            && let Some(private_ip) = binding.target_private_address.as_deref()
            && private_ip.parse::<std::net::IpAddr>().is_ok()
        {
            private_ip_set.insert(private_ip.to_string());
        }
    }
    let private_ips: Vec<String> = private_ip_set.into_iter().collect();
    let mut network_interfaces = Vec::new();
    for chunk in private_ips.chunks(IP_BATCH_SIZE) {
        let mut page = fetch_pages::<AtlasNetworkInterface>(
            http,
            atlas,
            tenant,
            "/api/v2/network-interfaces",
            "private_ip",
            chunk,
        )
        .await?;
        network_interfaces.append(&mut page);
    }

    let attributions = build_attributions(&peers, &public_addresses, &network_interfaces);
    map.insert(
        "attributions".to_string(),
        serde_json::to_value(attributions)
            .map_err(|err| AttributionError::Upstream(format!("serialize attributions: {err}")))?,
    );
    Ok(Value::Object(map))
}

fn peer_addresses(
    aggregate: &serde_json::Map<String, Value>,
) -> Result<Vec<String>, AttributionError> {
    let edges = aggregate
        .get("edges")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AttributionError::Upstream("evidence aggregate response has no edges array".to_string())
        })?;
    let mut addresses = BTreeSet::new();
    for edge in edges {
        if let Some(address) = edge.get("peer_addr").and_then(Value::as_str)
            && !address.is_empty()
        {
            addresses.insert(address.to_string());
        }
    }
    Ok(addresses.into_iter().collect())
}

async fn fetch_pages<T: DeserializeOwned>(
    http: &reqwest::Client,
    atlas: &AtlasConfig,
    tenant: &str,
    path: &str,
    filter_name: &str,
    values: &[String],
) -> Result<Vec<T>, AttributionError> {
    let mut out = Vec::new();
    let url = format!("{}{}", atlas.base_url.trim_end_matches('/'), path);
    let filter_value = values.join(",");
    let limit = ATLAS_PAGE_LIMIT.to_string();
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_ATLAS_PAGES {
        let mut query: Vec<(&str, &str)> = vec![
            ("tenant", tenant),
            (filter_name, filter_value.as_str()),
            ("limit", limit.as_str()),
        ];
        if let Some(value) = cursor.as_deref() {
            query.push(("cursor", value));
        }
        let mut request = http.get(&url).query(&query);
        if let Some(token) = atlas.auth_token.as_deref() {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|err| {
            log::warn!("event=AtlasAttributionQueryFailed path={path} error={err}");
            AttributionError::Upstream(format!("atlas {path} request failed"))
        })?;
        let status = response.status();
        let body = response.bytes().await.map_err(|err| {
            log::warn!("event=AtlasAttributionReadFailed path={path} error={err}");
            AttributionError::Upstream(format!("atlas {path} response could not be read"))
        })?;
        if !status.is_success() {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(512)]);
            log::warn!(
                "event=AtlasAttributionStatus path={path} status={} body={snippet}",
                status.as_u16()
            );
            return Err(AttributionError::Upstream(format!(
                "atlas {path} returned HTTP {}",
                status.as_u16()
            )));
        }
        let envelope: V2Envelope<T> = serde_json::from_slice(&body).map_err(|err| {
            log::warn!("event=AtlasAttributionDecodeFailed path={path} error={err}");
            AttributionError::Upstream(format!("atlas {path} response could not be decoded"))
        })?;
        out.extend(envelope.data.items);
        match envelope.data.next_cursor {
            Some(next) if Some(next.as_str()) != cursor.as_deref() => cursor = Some(next),
            _ => return Ok(out),
        }
    }

    Err(AttributionError::Upstream(format!(
        "atlas {path} pagination did not converge"
    )))
}

#[derive(Debug, Deserialize)]
struct V2Envelope<T> {
    data: V2Page<T>,
}

#[derive(Debug, Deserialize)]
struct V2Page<T> {
    #[serde(default = "Vec::new")]
    items: Vec<T>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AtlasPrivateIp {
    address: String,
    #[serde(default)]
    is_primary: Option<bool>,
    #[serde(default)]
    public_ip_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AtlasNetworkInterface {
    resource_id: String,
    resource_name: String,
    external_ref: String,
    #[serde(default)]
    cloud_account: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    vpc_external_ref: Option<String>,
    #[serde(default)]
    network_domain_id: Option<String>,
    #[serde(default)]
    subnet_external_ref: Option<String>,
    #[serde(default)]
    network_segment_id: Option<String>,
    #[serde(default)]
    network_segment_name: Option<String>,
    #[serde(default)]
    attached_instance_external_ref: Option<String>,
    #[serde(default)]
    attached_host_id: Option<String>,
    #[serde(default)]
    attached_host_name: Option<String>,
    #[serde(default)]
    private_ips: Vec<AtlasPrivateIp>,
    #[serde(default)]
    security_group_ids: Vec<String>,
    #[serde(default)]
    security_group_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AtlasPublicAddressBinding {
    target_resource_type: String,
    #[serde(default)]
    target_resource_id: Option<String>,
    target_external_ref: String,
    #[serde(default)]
    target_private_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AtlasPublicAddress {
    resource_id: String,
    resource_name: String,
    address: String,
    address_kind: String,
    address_family: String,
    #[serde(default)]
    cloud_account: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    reported_status: Option<String>,
    #[serde(default)]
    binding: Option<AtlasPublicAddressBinding>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "match_kind", rename_all = "snake_case")]
enum AddressAttribution {
    Exact {
        address: String,
        candidate: Box<AttributionCandidate>,
    },
    Ambiguous {
        address: String,
        candidates: Vec<AttributionCandidate>,
    },
    Unresolved {
        address: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AttributionCandidate {
    NetworkInterface(Box<NetworkInterfaceCandidate>),
    PublicAddress(Box<PublicAddressCandidate>),
}

#[derive(Debug, Clone, Serialize)]
struct CandidatePrivateIp {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_primary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_ip_address: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct NetworkInterfaceCandidate {
    resource_id: String,
    resource_name: String,
    external_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpc_external_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_domain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subnet_external_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_segment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_segment_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attached_instance_external_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attached_host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attached_host_name: Option<String>,
    private_ips: Vec<CandidatePrivateIp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    security_group_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    security_group_names: Vec<String>,
}

impl From<&AtlasNetworkInterface> for NetworkInterfaceCandidate {
    fn from(eni: &AtlasNetworkInterface) -> Self {
        Self {
            resource_id: eni.resource_id.clone(),
            resource_name: eni.resource_name.clone(),
            external_ref: eni.external_ref.clone(),
            cloud_account: eni.cloud_account.clone(),
            region: eni.region.clone(),
            status: eni.status.clone(),
            vpc_external_ref: eni.vpc_external_ref.clone(),
            network_domain_id: eni.network_domain_id.clone(),
            subnet_external_ref: eni.subnet_external_ref.clone(),
            network_segment_id: eni.network_segment_id.clone(),
            network_segment_name: eni.network_segment_name.clone(),
            attached_instance_external_ref: eni.attached_instance_external_ref.clone(),
            attached_host_id: eni.attached_host_id.clone(),
            attached_host_name: eni.attached_host_name.clone(),
            private_ips: eni
                .private_ips
                .iter()
                .map(|ip| CandidatePrivateIp {
                    address: ip.address.clone(),
                    is_primary: ip.is_primary,
                    public_ip_address: ip.public_ip_address.clone(),
                })
                .collect(),
            security_group_ids: eni.security_group_ids.clone(),
            security_group_names: eni.security_group_names.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct PublicAddressBindingCandidate {
    target_resource_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_resource_id: Option<String>,
    target_external_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_private_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_interface: Option<NetworkInterfaceCandidate>,
}

#[derive(Debug, Clone, Serialize)]
struct PublicAddressCandidate {
    resource_id: String,
    resource_name: String,
    address: String,
    address_kind: String,
    address_family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reported_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding: Option<PublicAddressBindingCandidate>,
}

fn build_attributions(
    peers: &[String],
    public_addresses: &[AtlasPublicAddress],
    network_interfaces: &[AtlasNetworkInterface],
) -> Vec<AddressAttribution> {
    // 同一资源可能因多个私网 IP 命中同一批查询而重复出现：按 resource_id 去重。
    let mut public_by_id: BTreeMap<&str, &AtlasPublicAddress> = BTreeMap::new();
    for item in public_addresses {
        public_by_id.insert(item.resource_id.as_str(), item);
    }
    let mut interface_by_id: BTreeMap<&str, &AtlasNetworkInterface> = BTreeMap::new();
    for item in network_interfaces {
        interface_by_id.insert(item.resource_id.as_str(), item);
    }

    let mut public_by_address: BTreeMap<&str, Vec<&AtlasPublicAddress>> = BTreeMap::new();
    for item in public_by_id.values() {
        public_by_address
            .entry(item.address.as_str())
            .or_default()
            .push(*item);
    }

    let mut interfaces_by_ip: BTreeMap<&str, Vec<NetworkInterfaceCandidate>> = BTreeMap::new();
    for item in interface_by_id.values() {
        let candidate = NetworkInterfaceCandidate::from(*item);
        for ip in &item.private_ips {
            interfaces_by_ip
                .entry(ip.address.as_str())
                .or_default()
                .push(candidate.clone());
        }
    }

    let mut result = Vec::with_capacity(peers.len());
    for address in peers {
        let mut candidates = Vec::new();
        if let Some(rows) = public_by_address.get(address.as_str()) {
            for item in rows {
                let binding = item.binding.as_ref().map(|binding| {
                    let network_interface = resolve_bound_interface(binding, &interface_by_id);
                    PublicAddressBindingCandidate {
                        target_resource_type: binding.target_resource_type.clone(),
                        target_resource_id: binding.target_resource_id.clone(),
                        target_external_ref: binding.target_external_ref.clone(),
                        target_private_address: binding.target_private_address.clone(),
                        network_interface,
                    }
                });
                candidates.push(AttributionCandidate::PublicAddress(Box::new(
                    PublicAddressCandidate {
                        resource_id: item.resource_id.clone(),
                        resource_name: item.resource_name.clone(),
                        address: item.address.clone(),
                        address_kind: item.address_kind.clone(),
                        address_family: item.address_family.clone(),
                        cloud_account: item.cloud_account.clone(),
                        region: item.region.clone(),
                        provider: item.provider.clone(),
                        reported_status: item.reported_status.clone(),
                        binding,
                    },
                )));
            }
        }
        if let Some(list) = interfaces_by_ip.get(address.as_str()) {
            for candidate in list {
                candidates.push(AttributionCandidate::NetworkInterface(Box::new(
                    candidate.clone(),
                )));
            }
        }

        let attribution = match candidates.len() {
            0 => AddressAttribution::Unresolved {
                address: address.clone(),
            },
            1 => AddressAttribution::Exact {
                address: address.clone(),
                candidate: Box::new(candidates.remove(0)),
            },
            _ => AddressAttribution::Ambiguous {
                address: address.clone(),
                candidates,
            },
        };
        result.push(attribution);
    }
    result
}

fn resolve_bound_interface(
    binding: &AtlasPublicAddressBinding,
    interface_by_id: &BTreeMap<&str, &AtlasNetworkInterface>,
) -> Option<NetworkInterfaceCandidate> {
    if binding.target_resource_type != "network_interface" {
        return None;
    }
    if let Some(id) = binding.target_resource_id.as_deref()
        && let Some(eni) = interface_by_id.get(id)
    {
        return Some(NetworkInterfaceCandidate::from(*eni));
    }
    let mut matches: Vec<&AtlasNetworkInterface> = interface_by_id
        .values()
        .copied()
        .filter(|eni| eni.external_ref == binding.target_external_ref)
        .filter(|eni| {
            binding
                .target_private_address
                .as_deref()
                .is_none_or(|private_ip| {
                    eni.private_ips
                        .iter()
                        .any(|item| item.address == private_ip)
                })
        })
        .collect();
    if matches.len() == 1 {
        Some(NetworkInterfaceCandidate::from(matches.remove(0)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eni(id: &str, ip: &str) -> AtlasNetworkInterface {
        serde_json::from_value(json!({
            "resource_id": id,
            "resource_name": id,
            "external_ref": id,
            "vpc_external_ref": "vpc-1",
            "private_ips": [{ "address": ip, "is_primary": true }],
        }))
        .expect("eni fixture")
    }

    #[test]
    fn candidates_are_classified_as_exact_ambiguous_or_unresolved() {
        let peers = vec![
            "10.0.0.1".to_string(),
            "10.0.0.2".to_string(),
            "10.9.9.9".to_string(),
        ];
        let interfaces = vec![
            eni("eni-1", "10.0.0.1"),
            {
                let mut second = eni("eni-2", "10.0.0.2");
                second.vpc_external_ref = Some("vpc-2".to_string());
                second
            },
            eni("eni-3", "10.0.0.2"),
        ];
        let value =
            serde_json::to_value(build_attributions(&peers, &[], &interfaces)).expect("serialize");
        let items = value.as_array().expect("array");
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["address"], "10.0.0.1");
        assert_eq!(items[0]["match_kind"], "exact");
        assert_eq!(items[0]["candidate"]["kind"], "network_interface");
        assert_eq!(items[0]["candidate"]["external_ref"], "eni-1");
        assert_eq!(items[1]["match_kind"], "ambiguous");
        assert_eq!(items[1]["candidates"].as_array().unwrap().len(), 2);
        assert_eq!(items[2]["match_kind"], "unresolved");
        assert!(items[2].get("candidate").is_none());
        assert!(items[2].get("candidates").is_none());
    }

    #[test]
    fn public_address_binding_is_enriched_from_network_interfaces() {
        let peers = vec!["203.0.113.5".to_string()];
        let public = vec![
            serde_json::from_value::<AtlasPublicAddress>(json!({
                "resource_id": "pa-1",
                "resource_name": "203.0.113.5",
                "address": "203.0.113.5",
                "address_kind": "eip",
                "address_family": "ipv4",
                "binding": {
                    "target_resource_type": "network_interface",
                    "target_external_ref": "eni-1",
                    "target_private_address": "10.0.0.1"
                }
            }))
            .expect("public address fixture"),
        ];
        let interfaces = vec![eni("eni-1", "10.0.0.1")];
        let value = serde_json::to_value(build_attributions(&peers, &public, &interfaces))
            .expect("serialize");
        let first = &value[0];
        assert_eq!(first["match_kind"], "exact");
        assert_eq!(first["candidate"]["kind"], "public_address");
        assert_eq!(
            first["candidate"]["binding"]["network_interface"]["external_ref"],
            "eni-1"
        );
    }
}
