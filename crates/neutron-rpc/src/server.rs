//! Multi-topic RabbitMQ RPC consumer server matching live Neutron queue
//! declarations (`quorum` queues + `stream` fanout queues).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_lite::StreamExt;
use lapin::options::{
    BasicAckOptions, BasicConsumeOptions, BasicPublishOptions, BasicQosOptions,
    ExchangeDeclareOptions, QueueBindOptions, QueueDeclareOptions,
};
use lapin::types::{AMQPValue, FieldTable, LongString};
use lapin::{BasicProperties, Connection, ConnectionProperties, ExchangeKind};
use serde_json::Value;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::envelope::{
    DecodedOsloEnvelope, RpcError, build_oslo_v2_reply_envelope, parse_oslo_v2_envelope,
    parse_transport_urls,
};

pub const DEFAULT_CONTROL_EXCHANGE: &str = "neutron";
const STREAM_MAX_AGE: &str = "1800s";

#[async_trait]
pub trait RpcDispatcher: Send + Sync {
    async fn dispatch(&self, topic: &str, env: &DecodedOsloEnvelope) -> Result<Value, RpcError>;
}

#[derive(Debug, Clone)]
pub struct QueueBinding {
    pub queue_name: String,
    pub exchange: String,
    pub routing_key: String,
    pub is_fanout: bool,
}

#[derive(Debug, Clone)]
pub struct RpcServerConfig {
    pub transport_url: String,
    pub exchange: String,
    pub bindings: Vec<QueueBinding>,
    pub quorum_queues: bool,
    pub stream_fanout: bool,
    pub qos_prefetch: u16,
    pub consumer_tag_prefix: String,
}

pub fn build_queue_arguments(
    is_fanout: bool,
    quorum_queues: bool,
    stream_fanout: bool,
) -> FieldTable {
    let mut args = FieldTable::default();
    if is_fanout && stream_fanout {
        args.insert(
            "x-queue-type".into(),
            AMQPValue::LongString(LongString::from("stream")),
        );
        args.insert(
            "x-max-age".into(),
            AMQPValue::LongString(LongString::from(STREAM_MAX_AGE)),
        );
    } else if !is_fanout && quorum_queues {
        args.insert(
            "x-queue-type".into(),
            AMQPValue::LongString(LongString::from("quorum")),
        );
    }
    args
}

pub struct NeutronRpcServer {
    cfg: RpcServerConfig,
    dispatcher: Arc<dyn RpcDispatcher>,
}

impl NeutronRpcServer {
    pub fn new(cfg: RpcServerConfig, dispatcher: Arc<dyn RpcDispatcher>) -> Self {
        Self { cfg, dispatcher }
    }

    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), RpcError> {
        let urls = parse_transport_urls(&self.cfg.transport_url);
        if urls.is_empty() {
            return Err(RpcError::Transport("No RabbitMQ transport URLs configured".into()));
        }

        while !*shutdown_rx.borrow() {
            let conn = match connect_any(&urls).await {
                Ok(c) => c,
                Err(e) => {
                    warn!(error = %e, "RabbitMQ connection failed; retrying in 3s");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(3)) => continue,
                        _ = shutdown_rx.changed() => break,
                    }
                }
            };

            if let Err(e) = self.serve_connection(conn, &mut shutdown_rx).await {
                if *shutdown_rx.borrow() {
                    break;
                }
                error!(error = %e, "RabbitMQ RPC loop ended unexpectedly; reconnecting in 2s");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = shutdown_rx.changed() => break,
                }
            }
        }
        Ok(())
    }

    async fn serve_connection(
        &self,
        conn: Connection,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), RpcError> {
        let ch = conn
            .create_channel()
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;

        ch.basic_qos(self.cfg.qos_prefetch, BasicQosOptions::default())
            .await
            .map_err(|e| RpcError::Transport(e.to_string()))?;

        let mut handles = Vec::with_capacity(self.cfg.bindings.len());
        for (idx, binding) in self.cfg.bindings.iter().enumerate() {
            let ex_kind = if binding.is_fanout {
                ExchangeKind::Fanout
            } else {
                ExchangeKind::Topic
            };
            let _ = ch
                .exchange_declare(
                    &binding.exchange,
                    ex_kind,
                    ExchangeDeclareOptions {
                        durable: true,
                        auto_delete: binding.is_fanout,
                        ..Default::default()
                    },
                    FieldTable::default(),
                )
                .await;

            let q_args = build_queue_arguments(
                binding.is_fanout,
                self.cfg.quorum_queues,
                self.cfg.stream_fanout,
            );
            let durable = (binding.is_fanout && self.cfg.stream_fanout)
                || (!binding.is_fanout && self.cfg.quorum_queues);

            ch.queue_declare(
                &binding.queue_name,
                QueueDeclareOptions {
                    durable,
                    auto_delete: false,
                    ..Default::default()
                },
                q_args,
            )
            .await
            .map_err(|e| {
                RpcError::Transport(format!("queue_declare {} failed: {e}", binding.queue_name))
            })?;

            ch.queue_bind(
                &binding.queue_name,
                &binding.exchange,
                &binding.routing_key,
                QueueBindOptions::default(),
                FieldTable::default(),
            )
            .await
            .map_err(|e| {
                RpcError::Transport(format!("queue_bind {} failed: {e}", binding.queue_name))
            })?;

            let consumer_tag = format!("{}-{}-{}", self.cfg.consumer_tag_prefix, binding.queue_name, idx);
            let mut consumer = ch
                .basic_consume(
                    &binding.queue_name,
                    &consumer_tag,
                    BasicConsumeOptions::default(),
                    FieldTable::default(),
                )
                .await
                .map_err(|e| {
                    RpcError::Transport(format!("basic_consume {} failed: {e}", binding.queue_name))
                })?;

            info!(
                queue = %binding.queue_name,
                exchange = %binding.exchange,
                routing_key = %binding.routing_key,
                "Subscribed to Neutron RPC queue"
            );

            let dispatcher = Arc::clone(&self.dispatcher);
            let reply_ch = ch.clone();
            let topic = binding.routing_key.clone();
            let mut local_shutdown = shutdown_rx.clone();

            handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = local_shutdown.changed() => {
                            if *local_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_del = consumer.next() => {
                            let Some(del_res) = maybe_del else {
                                break;
                            };
                            let Ok(delivery) = del_res else {
                                break;
                            };
                            let reply_payload = match parse_oslo_v2_envelope(&delivery.data) {
                                Ok(env) => {
                                    let res = dispatcher.dispatch(&topic, &env).await;
                                    env.reply_q.as_deref().map(|rq| {
                                        let body = match res {
                                            Ok(v) => build_oslo_v2_reply_envelope(env.msg_id.as_deref(), Ok(v)),
                                            Err(e) => build_oslo_v2_reply_envelope(env.msg_id.as_deref(), Err(e.to_string())),
                                        };
                                        (rq.to_string(), body)
                                    })
                                }
                                Err(e) => {
                                    warn!(queue = %topic, error = %e, "Skipping malformed RPC envelope");
                                    None
                                }
                            };

                            if let Some((rq, body)) = reply_payload {
                                if let Ok(bytes) = serde_json::to_vec(&body) {
                                    let _ = reply_ch
                                        .basic_publish(
                                            "",
                                            &rq,
                                            BasicPublishOptions::default(),
                                            &bytes,
                                            BasicProperties::default()
                                                .with_content_type("application/json".into()),
                                        )
                                        .await;
                                }
                            }
                            let _ = delivery.ack(BasicAckOptions::default()).await;
                        }
                    }
                }
            }));
        }

        let _ = shutdown_rx.wait_for(|v| *v).await;
        for h in handles {
            let _ = h.await;
        }
        let _ = conn.close(0, "shutdown").await;
        Ok(())
    }
}

async fn connect_any(urls: &[String]) -> Result<Connection, String> {
    let mut last_err = String::from("no RabbitMQ URLs configured");
    for u in urls {
        match Connection::connect(u, ConnectionProperties::default()).await {
            Ok(c) => return Ok(c),
            Err(e) => {
                warn!(error = %e, "RabbitMQ connect failed; trying next host");
                last_err = e.to_string();
            }
        }
    }
    Err(last_err)
}
