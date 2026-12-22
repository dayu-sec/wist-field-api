// OpenAPI 文档是一个较大的 `json!` 字面量；错误码 enum 展开会超过默认递归上限。
#![recursion_limit = "256"]

pub mod api;
pub mod attribution;
pub mod config;
pub mod credentials;
pub mod distribution;
pub mod metrics;
pub mod openapi;
pub mod trust;
pub mod upstream;
