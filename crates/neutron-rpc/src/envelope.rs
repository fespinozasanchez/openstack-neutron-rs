//! Pure-Rust `oslo.messaging` v2.0 envelope parsing, reply building, and
//! multi-host RabbitMQ transport URL normalization.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("malformed oslo.messaging envelope: {0}")]
    MalformedEnvelope(String),
    #[error("unknown RPC method: {0}")]
    UnknownMethod(String),
    #[error("invalid RPC arguments: {0}")]
    InvalidArgs(String),
    #[error("RPC handler failed: {0}")]
    Handler(String),
    #[error("AMQP transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedOsloEnvelope {
    pub method: String,
    pub args: Value,
    pub version: Option<String>,
    pub namespace: Option<String>,
    pub msg_id: Option<String>,
    pub reply_q: Option<String>,
    pub context_user_id: String,
    pub context_project_id: String,
    pub context_request_id: String,
    pub context_is_admin: bool,
}

/// Parses an `oslo.version: "2.0"` envelope delivered by RabbitMQ.
pub fn parse_oslo_v2_envelope(raw: &[u8]) -> Result<DecodedOsloEnvelope, RpcError> {
    let outer: Value = serde_json::from_slice(raw)
        .map_err(|e| RpcError::MalformedEnvelope(format!("invalid outer JSON: {e}")))?;

    let inner = match outer.get("oslo.message") {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .map_err(|e| RpcError::MalformedEnvelope(format!("invalid oslo.message JSON: {e}")))?,
        Some(Value::Object(_)) => outer["oslo.message"].clone(),
        Some(_) => {
            return Err(RpcError::MalformedEnvelope(
                "oslo.message must be a JSON string or object".into(),
            ));
        }
        None => {
            // Reject envelopes lacking both oslo.message and method.
            if outer.get("method").is_none() {
                return Err(RpcError::MalformedEnvelope(
                    "missing oslo.message and method".into(),
                ));
            }
            outer
        }
    };

    let method = inner
        .get("method")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::MalformedEnvelope("missing method".into()))?
        .to_string();

    let args = inner.get("args").cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return Err(RpcError::MalformedEnvelope("args must be an object".into()));
    }

    let version = inner
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let namespace = inner
        .get("namespace")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let msg_id = inner
        .get("_msg_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let reply_q = inner
        .get("_reply_q")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    let context_user_id = inner
        .get("_context_user_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let context_project_id = inner
        .get("_context_project_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let context_request_id = inner
        .get("_context_request_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("req-{}", Uuid::new_v4()));
    let context_is_admin = inner
        .get("_context_is_admin")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Ok(DecodedOsloEnvelope {
        method,
        args,
        version,
        namespace,
        msg_id,
        reply_q,
        context_user_id,
        context_project_id,
        context_request_id,
        context_is_admin,
    })
}

/// Builds an `oslo.version: "2.0"` reply payload carrying either `result` or `failure`.
pub fn build_oslo_v2_reply_envelope(
    msg_id: Option<&str>,
    result: Result<Value, String>,
) -> Value {
    let mut inner = serde_json::Map::new();
    match result {
        Ok(val) => {
            inner.insert("result".into(), val);
            inner.insert("failure".into(), Value::Null);
        }
        Err(err_msg) => {
            inner.insert("result".into(), Value::Null);
            inner.insert(
                "failure".into(),
                json!({
                    "class": "Exception",
                    "module": "builtins",
                    "message": err_msg,
                    "tb": []
                }),
            );
        }
    }
    inner.insert("ending".into(), json!(true));
    if let Some(id) = msg_id {
        inner.insert("_msg_id".into(), json!(id));
    }
    json!({
        "oslo.version": "2.0",
        "oslo.message": Value::Object(inner).to_string()
    })
}

/// Builds an `oslo.version: "2.0"` RPC cast payload (fire-and-forget, no `_reply_q`),
/// matching `oslo_messaging` `cctxt.cast(context, method, **kwargs)`.
pub fn build_oslo_v2_cast_envelope(
    method: &str,
    version: &str,
    args: &Value,
    context_user_id: &str,
    context_project_id: &str,
    context_is_admin: bool,
) -> Value {
    let unique_id = Uuid::new_v4().simple().to_string();
    let request_id = format!("req-{}", Uuid::new_v4());
    let inner = json!({
        "method": method,
        "args": args,
        "version": version,
        "_unique_id": unique_id,
        "_context_user_id": context_user_id,
        "_context_project_id": context_project_id,
        "_context_tenant": context_project_id,
        "_context_request_id": request_id,
        "_context_is_admin": context_is_admin,
        "_context_roles": if context_is_admin { json!(["admin"]) } else { json!([]) },
        "_context_show_deleted": false,
        "_context_overwrite": true,
    });
    json!({
        "oslo.version": "2.0",
        "oslo.message": inner.to_string(),
    })
}

/// Converts OpenStack multi-host `rabbit://u:p@h1:5672,u:p@h2:5672//` URLs into
/// `amqp://` URLs consumable by `lapin`.
pub fn parse_transport_urls(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("rabbit://") {
        ("amqp", r)
    } else if let Some(r) = trimmed.strip_prefix("rabbits://") {
        ("amqps", r)
    } else if let Some(r) = trimmed.strip_prefix("amqp://") {
        ("amqp", r)
    } else if let Some(r) = trimmed.strip_prefix("amqps://") {
        ("amqps", r)
    } else {
        return vec![trimmed.to_string()];
    };

    // Strip trailing query string if present.
    let no_query = rest.split('?').next().unwrap_or(rest);
    let (hosts_part, vhost) = match no_query.split_once('/') {
        Some((h, v)) => {
            let clean_v = v.trim_start_matches('/');
            (h, if clean_v.is_empty() { "%2f" } else { clean_v })
        }
        None => (no_query, "%2f"),
    };

    hosts_part
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(|hp| format!("{scheme}://{hp}/{vhost}"))
        .collect()
}
