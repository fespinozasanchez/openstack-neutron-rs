//! Lightweight `oslo.messaging` v2.0 RPC cast publisher over RabbitMQ (`lapin`)
//! used by `neutron-api` to notify agents (e.g. `ipsec_agent.<host>` `vpnservice_updated`,
//! 1:1 with `neutron_vpnaas/services/vpn/service_drivers/__init__.py`).

use crate::envelope::{RpcError, build_oslo_v2_cast_envelope, parse_transport_urls};
use crate::server::DEFAULT_CONTROL_EXCHANGE;
use async_trait::async_trait;
use lapin::{
    BasicProperties, Connection, ConnectionProperties, options::BasicPublishOptions,
};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::warn;

#[async_trait]
pub trait RpcNotifier: Send + Sync {
    async fn cast(
        &self,
        routing_key: &str,
        method: &str,
        version: &str,
        args: Value,
    ) -> Result<(), RpcError>;
}

pub struct NoopRpcNotifier;

#[async_trait]
impl RpcNotifier for NoopRpcNotifier {
    async fn cast(
        &self,
        _routing_key: &str,
        _method: &str,
        _version: &str,
        _args: Value,
    ) -> Result<(), RpcError> {
        Ok(())
    }
}

pub struct RabbitMqRpcNotifier {
    urls: Vec<String>,
    exchange: String,
    conn: Mutex<Option<Arc<Connection>>>,
}

impl RabbitMqRpcNotifier {
    pub fn from_transport_url(raw: &str, exchange: Option<&str>) -> Option<Self> {
        let urls = parse_transport_urls(raw);
        if urls.is_empty() {
            return None;
        }
        Some(Self {
            urls,
            exchange: exchange
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_CONTROL_EXCHANGE)
                .to_string(),
            conn: Mutex::new(None),
        })
    }

    async fn get_connection(&self) -> Result<Arc<Connection>, RpcError> {
        let mut guard = self.conn.lock().await;
        if let Some(ref c) = *guard
            && c.status().connected()
        {
            return Ok(Arc::clone(c));
        }
        let mut last_err = String::new();
        for url in &self.urls {
            match Connection::connect(url, ConnectionProperties::default()).await {
                Ok(c) => {
                    let arc = Arc::new(c);
                    *guard = Some(Arc::clone(&arc));
                    return Ok(arc);
                }
                Err(e) => {
                    last_err = e.to_string();
                    warn!(url = %url, error = %e, "Failed connecting RabbitMQ RPC notifier");
                }
            }
        }
        Err(RpcError::Transport(format!(
            "Could not connect to any RabbitMQ broker for RPC cast: {last_err}"
        )))
    }
}

#[async_trait]
impl RpcNotifier for RabbitMqRpcNotifier {
    async fn cast(
        &self,
        routing_key: &str,
        method: &str,
        version: &str,
        args: Value,
    ) -> Result<(), RpcError> {
        let conn = self.get_connection().await?;
        let chan = conn
            .create_channel()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;
        let env = build_oslo_v2_cast_envelope(method, version, &args, "", "", true);
        let payload = serde_json::to_vec(&env)
            .map_err(|e| RpcError::Transport(format!("serialize envelope: {e}")))?;
        let props = BasicProperties::default()
            .with_content_type("application/json".into())
            .with_content_encoding("utf-8".into());
        chan.basic_publish(
            &self.exchange,
            routing_key,
            BasicPublishOptions::default(),
            &payload,
            props,
        )
        .await
        .map_err(|e| RpcError::Transport(e.to_string()))?;
        let _ = chan.close(200, "OK").await;
        Ok(())
    }
}
