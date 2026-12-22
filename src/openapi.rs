//! 证据读取 API 的自述（OpenAPI 3.1）。
//!
//! 浏览器能调的"证据读接口"就是 BFF 这几个：证据服务的 `/internal/*` 不在浏览器可达
//! 范围内（身份头由 BFF 从配置里带），所以清单写的是 **BFF 自己的路径** —— 页面上的
//! curl 示例可以照抄执行，只需要一把数据场令牌（`wcr_…`）。
//!
//! 与 atlas 的 `/api/openapi.json` 同一个用途：「接口可用性」页拿它渲染接口列表，
//! 页面不维护第二份清单。区别只在归属 —— atlas 的 spec 由 atlas 出，证据读接口的
//! 对外面就是 BFF，所以由 BFF 出。
//!
//! 这里只覆盖**读**：写端点属于数据面（`POST /internal/evidence`），浏览器不该碰。

use serde_json::{Value, json};

fn json_response(description: &str, schema: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{schema}") }
            }
        }
    })
}

fn error_response(description: &str) -> Value {
    json_response(description, "Error")
}

fn id_parameter() -> Value {
    json!({
        "name": "cmd_id",
        "in": "path",
        "required": true,
        "description": "调查命令 id（发起调查时拿到的那一个）。也接受列表行里的证据 id（`art_…`）——两套 id 指向同一行，证据服务先按证据 id 再按命令 id 找。",
        "schema": { "type": "string" }
    })
}

/// 证据读接口的完整 spec。
///
/// `base_url` 是浏览器 / 第三方实际访问的源（由反代头推导）；没给时用相对地址 `/`，
/// 让文档在本地直跑、反向代理、多域名部署下都能用。
pub fn evidence(base_url: Option<&str>) -> Value {
    json!({
        "openapi": "3.1.0",
        "servers": [{ "url": base_url.unwrap_or("/") }],
        "info": {
            "title": "数据场 · 证据读取 API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "浏览器只跟 BFF 说话：令牌（`Authorization: Bearer wcr_…`）在这里验，\
                            到证据服务的身份（租户 / scope / 敏感度）由 BFF 从配置里带，\
                            页面不需要知道证据服务的地址。跨租户 / 无权限 / 过期一律是 404 —— \
                            BFF 不区分「不存在」和「不能看」。"
        },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "wcr_…"
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["error"],
                    "properties": {
                        "error": {
                            "type": "object",
                            "required": ["code", "message"],
                            "properties": {
                                "code": {
                                    "type": "string",
                                    "description": "稳定错误码，页面按它分支。",
                                    "enum": [
                                        "field_credential_missing",
                                        "field_credential_invalid",
                                        "field_role_required",
                                        "field_tenant_scope_required",
                                        "field_credential_store_unavailable",
                                        "tenant_required",
                                        "tenant_not_allowed",
                                        "credential_tenant_scope_empty",
                                        "evidence_not_found",
                                        "evidence_presign_unsupported",
                                        "flow_query_invalid",
                                        "atlas_not_configured",
                                        "field_upstream_failed",
                                        "peer_not_initialized"
                                    ]
                                },
                                "message": { "type": "string", "description": "一句人话；上游细节只进服务日志。" }
                            }
                        }
                    }
                },
                "EvidenceArtifact": {
                    "type": "object",
                    "description": "证据索引行（与证据服务的索引契约一致）。",
                    "properties": {
                        "artifact_id": { "type": "string" },
                        "tenant_id": { "type": "string", "description": "租户 = 客户：一个维度。" },
                        "customer_id": { "type": "string" },
                        "kind": { "type": "string" },
                        "subtype": { "type": ["string", "null"] },
                        "subject_type": { "type": "string" },
                        "subject_id": { "type": "string" },
                        "gateway_id": { "type": ["string", "null"] },
                        "agent_id": { "type": ["string", "null"] },
                        "command_id": { "type": ["string", "null"] },
                        "dedupe_key": { "type": "string" },
                        "schema_id": { "type": "string" },
                        "sensitivity": { "type": "string" },
                        "retention_class": { "type": "string" },
                        "bucket": { "type": "string" },
                        "object_key": { "type": "string" },
                        "size_bytes": { "type": "integer", "format": "int64" },
                        "sha256": { "type": "string" },
                        "verdict": { "type": "string" },
                        "marker_ids": { "type": "array", "items": { "type": "string" } },
                        "source_ref": { "type": ["string", "null"] },
                        "source_sha256": { "type": ["string", "null"] },
                        "durability": { "type": "string" },
                        "reported_at": { "type": "string", "format": "date-time" },
                        "stored_at": { "type": "string", "format": "date-time" },
                        "retention_until": { "type": "string", "format": "date-time" },
                        "legal_hold": { "type": "boolean" },
                        "state": { "type": "string" }
                    }
                },
                "EvidenceListPage": {
                    "type": "object",
                    "properties": {
                        "artifacts": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/EvidenceArtifact" }
                        },
                        "next_cursor": {
                            "type": ["string", "null"],
                            "description": "下一页游标；`null` = 到底了。原样回传给 `cursor`。"
                        }
                    }
                },
                "PresignResult": {
                    "type": "object",
                    "description": "单对象、短有效期的签名 URL。`objects.kind = file` 的部署没有这一条（501）。",
                    "properties": {
                        "artifact_id": { "type": "string" },
                        "url": { "type": "string", "format": "uri" },
                        "expires_in_seconds": { "type": "integer" },
                        "expires_at": { "type": "string", "format": "date-time" }
                    }
                },
                "EvidenceCapabilities": {
                    "type": "object",
                    "description": "证据服务的部署自述：页面据此选「打开正文」的通路。",
                    "properties": {
                        "objects_kind": {
                            "type": ["string", "null"],
                            "description": "对象后端：`file` / `s3`；探测不到（老服务不报）时为 `null`。"
                        },
                        "presign_supported": {
                            "type": "boolean",
                            "description": "`false`（本地文件存储）时正文只能走 BFF 代理读。"
                        }
                    }
                },
                "FlowRow": {
                    "type": "object",
                    "description": "一个五元组窗口的聚合值（`wist.host_flow/v1` 或 `v2`）。方向是相对主机的。",
                    "properties": {
                        "host_id": { "type": "string" },
                        "host_name": { "type": ["string", "null"] },
                        "ifname": { "type": "string", "description": "观测到这条流的网卡（唯一键的一部分）。" },
                        "direction": { "type": "string", "enum": ["in", "out"] },
                        "protocol": { "type": "string", "enum": ["1", "6", "17", "58"] },
                        "srcaddr": { "type": "string" },
                        "srcport": { "type": "string", "description": "ICMP / ICMPv6 固定是 `0`（没有端口）。" },
                        "dstaddr": { "type": "string" },
                        "dstport": { "type": "string", "description": "ICMP / ICMPv6 固定是 `0`（没有端口）。" },
                        "icmp_type": { "type": ["string", "null"], "description": "仅 ICMP / ICMPv6。" },
                        "icmp_code": { "type": ["string", "null"], "description": "仅 ICMP / ICMPv6。" },
                        "window_start": { "type": "string", "format": "date-time" },
                        "window_seconds": { "type": "integer" },
                        "packets": { "type": "integer" },
                        "bytes": { "type": "integer" },
                        "truncated": { "type": "boolean", "description": "采集侧窗口被截断，计数偏低。" },
                        "partial": { "type": "boolean", "description": "本窗口只覆盖了一部分。" },
                        "partial_reason": { "type": ["string", "null"] },
                        "traffic_role": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"], "description": "连接来源（v2）：本机是端点还是转发者；v1 历史行恒为 unknown。" },
                        "instigated_by": { "type": "string", "enum": ["local", "remote", "unknown"], "description": "发起方（v2）：仅 endpoint 可为 local/remote；v1 历史行恒为 unknown。" },
                        "initiated_direction": { "type": "string", "enum": ["in", "out", "unknown"], "description": "发起握手包方向（v2）；v1 历史行恒为 unknown。" },
                        "tcp_flags": { "type": ["string", "null"], "enum": ["syn", "syn+ack", null], "description": "握手证据包的规范标志串（v2，仅证据存在时）；v1 为 null。" }
                    }
                },
                "FlowListPage": {
                    "type": "object",
                    "properties": {
                        "rows": { "type": "array", "items": { "$ref": "#/components/schemas/FlowRow" } },
                        "next_cursor": { "type": ["string", "null"] }
                    }
                },
                "FlowPeerRow": {
                    "type": "object",
                    "description": "一台主机与某个对端地址的汇总：入站看 `srcaddr`、出站看 `dstaddr`。",
                    "properties": {
                        "host_id": { "type": "string" },
                        "host_name": { "type": ["string", "null"] },
                        "flows_in": { "type": "integer" },
                        "bytes_in": { "type": "integer" },
                        "flows_out": { "type": "integer" },
                        "bytes_out": { "type": "integer" }
                    }
                },
                "FlowEdgeRow": {
                    "type": "object",
                    "description": "一条聚合边：主机 ↔ 对端（协议 + 对端端口）。`in`/`out` 是相对被观测网卡的方向，不是发起方。",
                    "properties": {
                        "host_id": { "type": "string" },
                        "host_name": { "type": ["string", "null"] },
                        "peer_addr": { "type": "string" },
                        "protocol": { "type": "string", "enum": ["1", "6", "17", "58"] },
                        "peer_port": { "type": "string", "description": "出站看 dstport、入站看 srcport；ICMP 固定 `0`。" },
                        "bytes_in": { "type": "integer" },
                        "bytes_out": { "type": "integer" },
                        "packets_in": { "type": "integer" },
                        "packets_out": { "type": "integer" },
                        "windows_in": { "type": "integer" },
                        "windows_out": { "type": "integer" },
                        "first_seen": { "type": "string", "format": "date-time" },
                        "last_seen": { "type": "string", "format": "date-time" },
                        "initiator": { "type": "string", "enum": ["local", "remote", "unknown"], "description": "边级发起方：聚合自记录 `instigated_by`；只出现同一侧才给出该侧，冲突或全 unknown（含 v1 历史行）时为 unknown。" }
                    }
                },
                "FlowBucketRow": {
                    "type": "object",
                    "properties": {
                        "start": { "type": "string", "format": "date-time" },
                        "bytes_in": { "type": "integer" },
                        "bytes_out": { "type": "integer" },
                        "packets_in": { "type": "integer" },
                        "packets_out": { "type": "integer" },
                        "windows": { "type": "integer" },
                        "peers": { "type": "integer", "description": "桶内不同对端地址数。" }
                    }
                },
                "FlowCoverage": {
                    "type": "object",
                    "properties": {
                        "truncated_windows": { "type": "integer" },
                        "partial_windows": { "type": "integer" }
                    }
                },
                "FlowAggregatePage": {
                    "type": "object",
                    "description": "流量拓扑聚合：Top-N 边 + 时间桶。单平面，不做跨面合并。",
                    "properties": {
                        "plane": { "type": "string", "enum": ["internet", "full"] },
                        "total_edges": { "type": "integer", "description": "满足筛选的分组总数（阈值与 Top-N 之前）。" },
                        "hidden_edges": { "type": "integer", "description": "因 min_bytes 被隐藏的边数。" },
                        "truncated": { "type": "boolean", "description": "达到阈值的边超过 limit。" },
                        "edges": { "type": "array", "items": { "$ref": "#/components/schemas/FlowEdgeRow" } },
                        "buckets": { "type": "array", "items": { "$ref": "#/components/schemas/FlowBucketRow" } },
                        "coverage": { "$ref": "#/components/schemas/FlowCoverage" }
                    }
                },
                "AttributionPrivateIp": {
                    "type": "object",
                    "description": "归因候选网卡上的一个私网地址。",
                    "required": ["address"],
                    "properties": {
                        "address": { "type": "string" },
                        "is_primary": { "type": "boolean" },
                        "public_ip_address": { "type": "string" }
                    },
                    "additionalProperties": false
                },
                "AttributionNetworkInterface": {
                    "type": "object",
                    "description": "命中私网地址的 ENI 候选。",
                    "required": ["kind", "resource_id", "resource_name", "external_ref", "private_ips"],
                    "properties": {
                        "kind": { "type": "string", "enum": ["network_interface"] },
                        "resource_id": { "type": "string" },
                        "resource_name": { "type": "string" },
                        "external_ref": { "type": "string" },
                        "cloud_account": { "type": "string" },
                        "region": { "type": "string" },
                        "status": { "type": "string" },
                        "vpc_external_ref": { "type": "string" },
                        "network_domain_id": { "type": "string" },
                        "subnet_external_ref": { "type": "string" },
                        "network_segment_id": { "type": "string" },
                        "network_segment_name": { "type": "string" },
                        "attached_instance_external_ref": { "type": "string" },
                        "attached_host_id": { "type": "string" },
                        "attached_host_name": { "type": "string" },
                        "private_ips": { "type": "array", "items": { "$ref": "#/components/schemas/AttributionPrivateIp" } },
                        "security_group_ids": { "type": "array", "items": { "type": "string" } },
                        "security_group_names": { "type": "array", "items": { "type": "string" } }
                    },
                    "additionalProperties": false
                },
                "AttributionPublicAddressBinding": {
                    "type": "object",
                    "description": "公网地址当前绑定；绑定到 ENI 时附带解析出的网卡信息。",
                    "required": ["target_resource_type", "target_external_ref"],
                    "properties": {
                        "target_resource_type": { "type": "string", "description": "绑定目标资源类型（如 network_interface / nat_gateway / host）。" },
                        "target_resource_id": { "type": "string" },
                        "target_external_ref": { "type": "string" },
                        "target_private_address": { "type": "string" },
                        "network_interface": { "$ref": "#/components/schemas/AttributionNetworkInterface" }
                    },
                    "additionalProperties": false
                },
                "AttributionPublicAddress": {
                    "type": "object",
                    "description": "命中公网地址的资源候选。",
                    "required": ["kind", "resource_id", "resource_name", "address", "address_kind", "address_family"],
                    "properties": {
                        "kind": { "type": "string", "enum": ["public_address"] },
                        "resource_id": { "type": "string" },
                        "resource_name": { "type": "string" },
                        "address": { "type": "string" },
                        "address_kind": { "type": "string" },
                        "address_family": { "type": "string", "enum": ["ipv4", "ipv6"] },
                        "cloud_account": { "type": "string" },
                        "region": { "type": "string" },
                        "provider": { "type": "string" },
                        "reported_status": { "type": "string" },
                        "binding": { "$ref": "#/components/schemas/AttributionPublicAddressBinding" }
                    },
                    "additionalProperties": false
                },
                "AttributionCandidate": {
                    "oneOf": [
                        { "$ref": "#/components/schemas/AttributionNetworkInterface" },
                        { "$ref": "#/components/schemas/AttributionPublicAddress" }
                    ],
                    "discriminator": {
                        "propertyName": "kind",
                        "mapping": {
                            "network_interface": "#/components/schemas/AttributionNetworkInterface",
                            "public_address": "#/components/schemas/AttributionPublicAddress"
                        }
                    }
                },
                "FlowAddressAttributionExact": {
                    "type": "object",
                    "required": ["address", "match_kind", "candidate"],
                    "properties": {
                        "address": { "type": "string" },
                        "match_kind": { "type": "string", "enum": ["exact"] },
                        "candidate": { "$ref": "#/components/schemas/AttributionCandidate" }
                    },
                    "additionalProperties": false
                },
                "FlowAddressAttributionAmbiguous": {
                    "type": "object",
                    "required": ["address", "match_kind", "candidates"],
                    "properties": {
                        "address": { "type": "string" },
                        "match_kind": { "type": "string", "enum": ["ambiguous"] },
                        "candidates": { "type": "array", "minItems": 2, "items": { "$ref": "#/components/schemas/AttributionCandidate" } }
                    },
                    "additionalProperties": false
                },
                "FlowAddressAttributionUnresolved": {
                    "type": "object",
                    "required": ["address", "match_kind"],
                    "properties": {
                        "address": { "type": "string" },
                        "match_kind": { "type": "string", "enum": ["unresolved"] }
                    },
                    "additionalProperties": false
                },
                "FlowAddressAttribution": {
                    "oneOf": [
                        { "$ref": "#/components/schemas/FlowAddressAttributionExact" },
                        { "$ref": "#/components/schemas/FlowAddressAttributionAmbiguous" },
                        { "$ref": "#/components/schemas/FlowAddressAttributionUnresolved" }
                    ],
                    "discriminator": {
                        "propertyName": "match_kind",
                        "mapping": {
                            "exact": "#/components/schemas/FlowAddressAttributionExact",
                            "ambiguous": "#/components/schemas/FlowAddressAttributionAmbiguous",
                            "unresolved": "#/components/schemas/FlowAddressAttributionUnresolved"
                        }
                    }
                },
                "FlowAttributedAggregatePage": {
                    "type": "object",
                    "description": "流量拓扑聚合 + 每个对端地址的云网络归因。聚合字段与 FlowAggregatePage 同口径。",
                    "required": ["plane", "total_edges", "hidden_edges", "truncated", "edges", "buckets", "coverage", "attributions"],
                    "properties": {
                        "plane": { "type": "string", "enum": ["internet", "full"] },
                        "total_edges": { "type": "integer" },
                        "hidden_edges": { "type": "integer" },
                        "truncated": { "type": "boolean" },
                        "edges": { "type": "array", "items": { "$ref": "#/components/schemas/FlowEdgeRow" } },
                        "buckets": { "type": "array", "items": { "$ref": "#/components/schemas/FlowBucketRow" } },
                        "coverage": { "$ref": "#/components/schemas/FlowCoverage" },
                        "attributions": {
                            "type": "array",
                            "description": "按对端地址去重的归因结果（顺序稳定）；无命中为 unresolved，多候选为 ambiguous。",
                            "items": { "$ref": "#/components/schemas/FlowAddressAttribution" }
                        }
                    }
                },
                "InternalFlowRow": {
                    "type": "object",
                    "description": "一条内网关注会话记录的一个方向（`wist.internal_flow/v1`，独立表，非 60s 窗口）。",
                    "properties": {
                        "host_id": { "type": "string" },
                        "host_name": { "type": ["string", "null"] },
                        "ifname": { "type": "string" },
                        "rule_id": { "type": "string", "description": "命中的内网关注规则标识。" },
                        "direction": { "type": "string", "enum": ["in", "out"] },
                        "protocol": { "type": "string", "enum": ["1", "6", "17", "58"] },
                        "srcaddr": { "type": "string" },
                        "srcport": { "type": "string" },
                        "dstaddr": { "type": "string" },
                        "dstport": { "type": "string" },
                        "icmp_type": { "type": ["string", "null"] },
                        "icmp_code": { "type": ["string", "null"] },
                        "traffic_role": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"] },
                        "instigated_by": { "type": "string", "enum": ["local", "remote", "unknown"] },
                        "initiated_direction": { "type": "string", "enum": ["in", "out", "unknown"] },
                        "tcp_flags": { "type": ["string", "null"], "description": "握手证据串：`syn` / `syn+ack`。" },
                        "first_seen": { "type": "string", "format": "date-time" },
                        "last_seen": { "type": "string", "format": "date-time" },
                        "packets": { "type": "integer" },
                        "bytes": { "type": "integer" },
                        "truncated": { "type": "boolean" },
                        "dropped": { "type": "integer" },
                        "partial": { "type": "boolean" },
                        "partial_reason": { "type": ["string", "null"] }
                    }
                },
                "InternalFlowPage": {
                    "type": "object",
                    "properties": {
                        "rows": { "type": "array", "items": { "$ref": "#/components/schemas/InternalFlowRow" } },
                        "next_cursor": { "type": ["string", "null"] }
                    }
                }
            }
        },
        "paths": {
            "/api/flows": {
                "get": {
                    "summary": "主机流记录（按时间倒序）",
                    "description": "透传证据读口的 `/internal/flows`。方向相对主机（`out` = 主机外发）。\
                                    默认看公网面（只采一端是公网的连接），所以「持续零记录」是正常结果，不是采集故障；\
                                    `plane=full` 看平台指定网卡的全流量面，两族字节不得相加。",
                    "tags": ["主机流量"],
                    "parameters": [
                        { "name": "host_id", "in": "query", "required": false, "description": "只看这台主机；留空为全部。", "schema": { "type": "string" } },
                        { "name": "peer", "in": "query", "required": false, "description": "对端地址：源 / 宿任一侧命中（必须是 IP）。", "schema": { "type": "string" } },
                        { "name": "direction", "in": "query", "required": false, "schema": { "type": "string", "enum": ["in", "out"] } },
                        { "name": "protocol", "in": "query", "required": false, "schema": { "type": "string", "enum": ["1", "6", "17", "58"] } },
                        { "name": "port", "in": "query", "required": false, "description": "端口：源或宿任一侧命中（0..65535）。", "schema": { "type": "string" } },
                        { "name": "peer_port", "in": "query", "required": false, "description": "对端端口：出站看 dstport、入站看 srcport（0..65535）。", "schema": { "type": "string" } },
                        { "name": "exclude", "in": "query", "required": false, "description": "逗号分隔的排除地址：源 / 宿任一侧命中就不返回。逐项校验，非法 IP 回 400。", "schema": { "type": "string" } },
                        { "name": "bytes_gt", "in": "query", "required": false, "description": "字节下限：只返回 bytes 严格大于该值的行。非负整数，非法值回 400。", "schema": { "type": "integer", "minimum": 0 } },
                        { "name": "plane", "in": "query", "required": false, "description": "观测面：`internet`（默认，只留一端是公网）/ `full`（网卡全流量，不做地址过滤，不得与前者相加）/ `all`（两个面都回，仅列表）。", "schema": { "type": "string", "enum": ["internet", "full", "all"], "default": "internet" } },
                        { "name": "traffic_role", "in": "query", "required": false, "description": "连接来源（v2 筛选）：`endpoint` / `forwarded` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"] } },
                        { "name": "instigated_by", "in": "query", "required": false, "description": "发起方（v2 筛选）：`local` / `remote` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["local", "remote", "unknown"] } },
                        { "name": "initiated_direction", "in": "query", "required": false, "description": "发起握手包方向（v2 筛选）：`in` / `out` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["in", "out", "unknown"] } },
                        { "name": "since", "in": "query", "required": false, "description": "RFC 3339；缺省 `until - 1h`。", "schema": { "type": "string", "format": "date-time" } },
                        { "name": "until", "in": "query", "required": false, "description": "RFC 3339，半开区间上界；缺省现在。窗最长 31 天。", "schema": { "type": "string", "format": "date-time" } },
                        { "name": "limit", "in": "query", "required": false, "description": "每页条数，缺省 500，最大 5000。", "schema": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 500 } },
                        { "name": "cursor", "in": "query", "required": false, "description": "上一页返回的 `next_cursor`。", "schema": { "type": "string" } }
                    ],
                    "responses": {
                        "200": json_response("窗口记录页", "FlowListPage"),
                        "400": error_response("参数不对（`flow_query_invalid`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("该客户没有流数据或调用方无流量读权限"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/flows/peers": {
                "get": {
                    "summary": "谁连过这个地址",
                    "description": "按对端 IP 汇总：对端是源算入站、是宿算出站，按字节总和倒序。",
                    "tags": ["主机流量"],
                    "parameters": [
                        { "name": "addr", "in": "query", "required": true, "description": "对端 IP（必须是合法地址）。", "schema": { "type": "string" } },
                        { "name": "plane", "in": "query", "required": false, "description": "只看一个观测面：`internet`（默认）/ `full`。不支持 `all` —— 两个面在同一个对端上会有逐字相同的窗口，混在一起会把同一批字节算两遍。", "schema": { "type": "string", "enum": ["internet", "full"], "default": "internet" } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "until", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "limit", "in": "query", "required": false, "description": "最多多少台主机，缺省 / 上限 200。", "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 200 } }
                    ],
                    "responses": {
                        "200": { "description": "按主机汇总", "content": { "application/json": { "schema": { "type": "object", "properties": { "hosts": { "type": "array", "items": { "$ref": "#/components/schemas/FlowPeerRow" } } } } } } },
                        "400": error_response("缺少 / 非法的 `addr`（`flow_query_invalid`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/flows/aggregate": {
                "get": {
                    "summary": "流量拓扑聚合（Top-N 边 + 时间桶）",
                    "description": "透传证据读口的 `/internal/flows/aggregate`。按 `(host_id, peer_addr, protocol, peer_port)` 聚合 \
                                    `in`/`out` 字节 / 包 / 窗口数，供拓扑图使用。必须指定单个平面（`internet` / `full`，不支持 `all`，\
                                    两个面不得相加）。`min_bytes` 只隐藏低阈值边，不丢数据（`hidden_edges` 回显数量）。",
                    "tags": ["主机流量"],
                    "parameters": [
                        { "name": "host_id", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "peer", "in": "query", "required": false, "description": "对端地址：源 / 宿任一侧命中（必须是 IP）。", "schema": { "type": "string" } },
                        { "name": "direction", "in": "query", "required": false, "schema": { "type": "string", "enum": ["in", "out"] } },
                        { "name": "protocol", "in": "query", "required": false, "schema": { "type": "string", "enum": ["1", "6", "17", "58"] } },
                        { "name": "port", "in": "query", "required": false, "description": "端口：源或宿任一侧命中（0..65535）。", "schema": { "type": "string" } },
                        { "name": "peer_port", "in": "query", "required": false, "description": "对端端口：出站看 dstport、入站看 srcport（0..65535）。", "schema": { "type": "string" } },
                        { "name": "exclude", "in": "query", "required": false, "description": "逗号分隔的排除地址。", "schema": { "type": "string" } },
                        { "name": "plane", "in": "query", "required": false, "description": "观测面：`internet`（默认）/ `full`。不支持 `all`。", "schema": { "type": "string", "enum": ["internet", "full"], "default": "internet" } },
                        { "name": "traffic_role", "in": "query", "required": false, "description": "连接来源（v2 筛选）：`endpoint` / `forwarded` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"] } },
                        { "name": "instigated_by", "in": "query", "required": false, "description": "发起方（v2 筛选）：`local` / `remote` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["local", "remote", "unknown"] } },
                        { "name": "initiated_direction", "in": "query", "required": false, "description": "发起握手包方向（v2 筛选）：`in` / `out` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["in", "out", "unknown"] } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "until", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "min_bytes", "in": "query", "required": false, "description": "边总字节（in+out）下限；低于它的边只计入 hidden_edges。", "schema": { "type": "integer", "minimum": 0, "default": 0 } },
                        { "name": "limit", "in": "query", "required": false, "description": "Top-N 边数，缺省 200，最大 500。", "schema": { "type": "integer", "minimum": 1, "maximum": 500, "default": 200 } },
                        { "name": "bucket_seconds", "in": "query", "required": false, "description": "时间桶宽度（秒），缺省 300，范围 60..86400，桶数上限 1000。", "schema": { "type": "integer", "minimum": 60, "maximum": 86400, "default": 300 } }
                    ],
                    "responses": {
                        "200": json_response("聚合边与时间桶", "FlowAggregatePage"),
                        "400": error_response("参数不对（`flow_query_invalid`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("该客户没有流数据或调用方无流量读权限"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/flows/aggregate/attributed": {
                "get": {
                    "summary": "流量拓扑聚合 + 对端地址云网络归因",
                    "description": "参数与 `/api/flows/aggregate` 完全一致（原样交给证据服务校验）；\
                                   响应在聚合同口径基础上增加 `attributions`：按对端地址查 atlas 的\
                                   `public-addresses?address=` 与 `network-interfaces?private_ip=`，\
                                   命中唯一为 `exact`、多个为 `ambiguous`、无命中为 `unresolved`。\
                                   归因是读侧展示口径，不写回 atlas。",
                    "tags": ["主机流量"],
                    "parameters": [
                        { "name": "host_id", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "peer", "in": "query", "required": false, "description": "对端地址：源 / 宿任一侧命中（必须是 IP）。", "schema": { "type": "string" } },
                        { "name": "direction", "in": "query", "required": false, "schema": { "type": "string", "enum": ["in", "out"] } },
                        { "name": "protocol", "in": "query", "required": false, "schema": { "type": "string", "enum": ["1", "6", "17", "58"] } },
                        { "name": "port", "in": "query", "required": false, "description": "端口：源或宿任一侧命中（0..65535）。", "schema": { "type": "string" } },
                        { "name": "peer_port", "in": "query", "required": false, "description": "对端端口：出站看 dstport、入站看 srcport（0..65535）。", "schema": { "type": "string" } },
                        { "name": "exclude", "in": "query", "required": false, "description": "逗号分隔的排除地址。", "schema": { "type": "string" } },
                        { "name": "plane", "in": "query", "required": false, "description": "观测面：`internet`（默认）/ `full`。不支持 `all`。", "schema": { "type": "string", "enum": ["internet", "full"], "default": "internet" } },
                        { "name": "traffic_role", "in": "query", "required": false, "description": "连接来源（v2 筛选）：`endpoint` / `forwarded` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"] } },
                        { "name": "instigated_by", "in": "query", "required": false, "description": "发起方（v2 筛选）：`local` / `remote` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["local", "remote", "unknown"] } },
                        { "name": "initiated_direction", "in": "query", "required": false, "description": "发起握手包方向（v2 筛选）：`in` / `out` / `unknown`；v1 历史行归 unknown。", "schema": { "type": "string", "enum": ["in", "out", "unknown"] } },
                        { "name": "since", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "until", "in": "query", "required": false, "schema": { "type": "string", "format": "date-time" } },
                        { "name": "min_bytes", "in": "query", "required": false, "description": "边总字节（in+out）下限；低于它的边只计入 hidden_edges。", "schema": { "type": "integer", "minimum": 0, "default": 0 } },
                        { "name": "limit", "in": "query", "required": false, "description": "Top-N 边数，缺省 200，最大 500。", "schema": { "type": "integer", "minimum": 1, "maximum": 500, "default": 200 } },
                        { "name": "bucket_seconds", "in": "query", "required": false, "description": "时间桶宽度（秒），缺省 300，范围 60..86400，桶数上限 1000。", "schema": { "type": "integer", "minimum": 60, "maximum": 86400, "default": 300 } }
                    ],
                    "responses": {
                        "200": json_response("带归因的聚合边与时间桶", "FlowAttributedAggregatePage"),
                        "400": error_response("参数不对（`flow_query_invalid`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("该客户没有流数据、调用方无流量读权限，或未配置 atlas（`atlas_not_configured`）"),
                        "502": error_response("证据服务或 atlas 不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/flows/internal": {
                "get": {
                    "summary": "内网关注会话（按时间倒序）",
                    "description": "透传证据读口的 `/internal/flows/internal`（`wist.internal_flow/v1`，独立会话表）。\
                                   时间窗按会话重叠判定（`last_seen >= since && first_seen < until`），没有 `plane` 参数；\
                                   与公网/全流量窗口记录不得相加。",
                    "tags": ["主机流量"],
                    "parameters": [
                        { "name": "host_id", "in": "query", "required": false, "schema": { "type": "string" } },
                        { "name": "rule_id", "in": "query", "required": false, "description": "命中的内网关注规则标识。", "schema": { "type": "string" } },
                        { "name": "peer", "in": "query", "required": false, "description": "对端地址：源 / 宿任一侧命中（必须是 IP）。", "schema": { "type": "string" } },
                        { "name": "direction", "in": "query", "required": false, "schema": { "type": "string", "enum": ["in", "out"] } },
                        { "name": "protocol", "in": "query", "required": false, "schema": { "type": "string", "enum": ["1", "6", "17", "58"] } },
                        { "name": "port", "in": "query", "required": false, "description": "端口：源或宿任一侧命中（0..65535）。", "schema": { "type": "string" } },
                        { "name": "peer_port", "in": "query", "required": false, "description": "对端端口：出站看 dstport、入站看 srcport（0..65535）。", "schema": { "type": "string" } },
                        { "name": "exclude", "in": "query", "required": false, "description": "逗号分隔的排除地址。", "schema": { "type": "string" } },
                        { "name": "traffic_role", "in": "query", "required": false, "schema": { "type": "string", "enum": ["endpoint", "forwarded", "unknown"] } },
                        { "name": "instigated_by", "in": "query", "required": false, "schema": { "type": "string", "enum": ["local", "remote", "unknown"] } },
                        { "name": "initiated_direction", "in": "query", "required": false, "schema": { "type": "string", "enum": ["in", "out", "unknown"] } },
                        { "name": "since", "in": "query", "required": false, "description": "RFC 3339；缺省 `until - 1h`。", "schema": { "type": "string", "format": "date-time" } },
                        { "name": "until", "in": "query", "required": false, "description": "RFC 3339，半开区间上界；缺省现在。窗最长 31 天。", "schema": { "type": "string", "format": "date-time" } },
                        { "name": "limit", "in": "query", "required": false, "description": "每页条数，缺省 500，最大 5000。", "schema": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 500 } },
                        { "name": "cursor", "in": "query", "required": false, "description": "上一页返回的 `next_cursor`。", "schema": { "type": "string" } }
                    ],
                    "responses": {
                        "200": json_response("内网关注会话页", "InternalFlowPage"),
                        "400": error_response("参数不对（`flow_query_invalid`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("该客户没有流数据或调用方无流量读权限"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/evidence": {
                "get": {
                    "summary": "列出可见的证据（按时间倒序）",
                    "description": "透传证据服务的索引查询。最常用的筛选是 `cmd_id`：发起调查的人手里只有命令 id。\
                                    租户由 BFF 的配置决定：URL 里带 `tenant` 会被丢掉。",
                    "tags": ["证据"],
                    "parameters": [
                        {
                            "name": "cmd_id",
                            "in": "query",
                            "required": false,
                            "description": "只看这次调查的产物（发起调查时拿到的命令 id）。",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "kind",
                            "in": "query",
                            "required": false,
                            "description": "证据类型（如 `investigation_report`）；不认识的值回 400。",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "subject_id",
                            "in": "query",
                            "required": false,
                            "description": "只看这个主体的证据（客户 / 资产）。",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "since",
                            "in": "query",
                            "required": false,
                            "description": "只看该时间之后（RFC 3339）。",
                            "schema": { "type": "string", "format": "date-time" }
                        },
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "description": "每页条数，缺省 50，超出范围按 1–200 夹紧。",
                            "schema": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                        },
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": false,
                            "description": "上一页返回的 `next_cursor`。",
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": json_response("证据索引页", "EvidenceListPage"),
                        "400": error_response("参数不对（如未知 `kind`）"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/evidence/capabilities": {
                "get": {
                    "summary": "证据服务自述：正文怎么读",
                    "description": "让后端自己说清楚对象后端是 `file` 还是 `s3`，页面不再先发一个必然 501 的签名请求。",
                    "tags": ["证据"],
                    "responses": {
                        "200": json_response("能力自述", "EvidenceCapabilities"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/evidence/{cmd_id}": {
                "get": {
                    "summary": "读一条证据的索引行",
                    "description": "发起调查的人手里只有命令 id（`cmd_id`）：把它直接放路径里就能定位这次调查的产物。\
                                    内部的证据 id（`art_…`，列表行里给）同样可用。未知 / 跨租户 / 敏感度过高 / 已过期一律 404。",
                    "tags": ["证据"],
                    "parameters": [id_parameter()],
                    "responses": {
                        "200": json_response("证据索引行", "EvidenceArtifact"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("不存在或不可见（`evidence_not_found`）"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/evidence/{cmd_id}:presign": {
                "post": {
                    "summary": "换一个 60 秒、单对象的签名 URL",
                    "description": "路径里的 id 与详情读一致：调查命令 id（`cmd_id`）或内部的证据 id。\
                                    仅 `objects.kind = s3` 的部署支持；本地文件存储回 501，正文改走 `/content`。\
                                    请求体留空（有效期由服务端夹到 60s）。",
                    "tags": ["证据"],
                    "parameters": [id_parameter()],
                    "responses": {
                        "200": json_response("签名 URL", "PresignResult"),
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("不存在或不可见（`evidence_not_found`）"),
                        "501": error_response("这个部署不签发签名 URL（`evidence_presign_unsupported`）"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            },
            "/api/evidence/{cmd_id}/content": {
                "get": {
                    "summary": "代理读正文",
                    "description": "路径里的 id 与详情读一致（命令 id 或证据 id）。\
                                    本地文件存储（`objects.kind = file`）没有签名 URL，这是唯一的读正文通路：\
                                    BFF 带自己的身份去证据服务取原文。响应带 `no-store` 与 `nosniff`。",
                    "tags": ["证据"],
                    "parameters": [id_parameter()],
                    "responses": {
                        "200": {
                            "description": "证据原文（JSON 文件）",
                            "content": {
                                "application/json": {
                                    "schema": { "type": "object", "additionalProperties": true }
                                }
                            }
                        },
                        "401": error_response("令牌缺失 / 过期 / 被撤销"),
                        "404": error_response("不存在或不可见（`evidence_not_found`）"),
                        "502": error_response("证据服务不可用（`field_upstream_failed`）")
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_uses_the_request_base_url() {
        let document = evidence(Some("https://field.example.com"));
        assert_eq!(document["servers"][0]["url"], "https://field.example.com");
        let document = evidence(None);
        assert_eq!(document["servers"][0]["url"], "/");
    }

    #[test]
    fn error_codes_are_enumerated() {
        let document = evidence(None);
        let codes = document["components"]["schemas"]["Error"]["properties"]["error"]["properties"]
            ["code"]["enum"]
            .as_array()
            .expect("enum");
        for expected in [
            "field_credential_missing",
            "evidence_not_found",
            "flow_query_invalid",
            "field_upstream_failed",
        ] {
            assert!(
                codes.iter().any(|code| code == expected),
                "missing {expected}: {codes:?}"
            );
        }
    }
}
