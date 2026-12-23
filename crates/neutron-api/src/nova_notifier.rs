use crate::state::SharedState;
use reqwest::Client;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tracing::{info, warn};

/// Watches OVN Southbound for a newly bound compute port and notifies Nova
/// (`POST /v2.1/os-server-external-events` with `network-vif-plugged`)
/// so `nova-compute` unblocks VM spawn immediately.
pub fn spawn_vif_plugged_notifier(st: SharedState, port_id: String, server_uuid: String) {
    if !st.cfg.notify_nova_on_port_status_changes {
        return;
    }
    let Some(username) = st.cfg.nova_auth_username.clone() else {
        return;
    };
    let Some(password) = st.cfg.nova_auth_password.clone() else {
        return;
    };
    let project_name = st
        .cfg
        .nova_auth_project_name
        .clone()
        .unwrap_or_else(|| "service".to_string());
    let auth_url = st
        .cfg
        .nova_endpoint
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| st.cfg.keystone_auth_url.clone());
    if auth_url.is_empty() {
        return;
    }

    tokio::spawn(async move {
        // Poll OVN SB Port_Binding up to 60s (every 250ms) until ovn-controller binds the VIF.
        let mut bound = false;
        for _ in 0..240 {
            if let Ok(up_map) = st.ovn.list_sb_port_up_map().await {
                if up_map.get(&port_id).copied().unwrap_or(false) {
                    bound = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if !bound {
            warn!(
                %port_id,
                %server_uuid,
                "OVN SB did not report port bound within 60s; sending network-vif-plugged anyway"
            );
        }

        if let Err(e) = send_nova_event(
            &auth_url,
            &username,
            &password,
            &project_name,
            &st.cfg.nova_auth_user_domain_name,
            &st.cfg.nova_auth_project_domain_name,
            st.cfg.keystone_ssl_ca.as_deref(),
            &server_uuid,
            &port_id,
        )
        .await
        {
            warn!(%port_id, %server_uuid, error = %e, "Failed to send network-vif-plugged to Nova");
        } else {
            info!(%port_id, %server_uuid, "Sent network-vif-plugged event to Nova");
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn send_nova_event(
    auth_url: &str,
    username: &str,
    password: &str,
    project_name: &str,
    user_domain: &str,
    project_domain: &str,
    ssl_ca: Option<&str>,
    server_uuid: &str,
    port_id: &str,
) -> Result<(), String> {
    let mut builder = Client::builder().timeout(Duration::from_secs(15));
    if let Some(ca_path) = ssl_ca {
        if Path::new(ca_path).exists() {
            let pem = std::fs::read(ca_path).map_err(|e| format!("read CA {ca_path}: {e}"))?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| format!("parse CA {ca_path}: {e}"))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
    }
    let http = builder.build().map_err(|e| format!("http client: {e}"))?;

    let token_url = if auth_url.trim_end_matches('/').ends_with("/v3") {
        format!("{}/auth/tokens", auth_url.trim_end_matches('/'))
    } else {
        format!("{}/v3/auth/tokens", auth_url.trim_end_matches('/'))
    };

    let auth_body = json!({
        "auth": {
            "identity": {
                "methods": ["password"],
                "password": {
                    "user": {
                        "name": username,
                        "domain": { "name": user_domain },
                        "password": password
                    }
                }
            },
            "scope": {
                "project": {
                    "name": project_name,
                    "domain": { "name": project_domain }
                }
            }
        }
    });

    let resp = http
        .post(&token_url)
        .json(&auth_body)
        .send()
        .await
        .map_err(|e| format!("keystone auth request: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("keystone auth status {}", resp.status()));
    }
    let token = resp
        .headers()
        .get("X-Subject-Token")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .ok_or_else(|| "missing X-Subject-Token from Keystone".to_string())?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("parse keystone response: {e}"))?;

    let compute_url = find_compute_endpoint(&body)
        .ok_or_else(|| "compute endpoint not found in Keystone service catalog".to_string())?;
    let events_url = format!("{}/os-server-external-events", compute_url.trim_end_matches('/'));

    let ev_resp = http
        .post(&events_url)
        .header("X-Auth-Token", &token)
        .json(&json!({
            "events": [{
                "name": "network-vif-plugged",
                "status": "completed",
                "server_uuid": server_uuid,
                "tag": port_id
            }]
        }))
        .send()
        .await
        .map_err(|e| format!("nova external-events request: {e}"))?;

    if !ev_resp.status().is_success() {
        let st = ev_resp.status();
        let txt = ev_resp.text().await.unwrap_or_default();
        return Err(format!("nova external-events status {st}: {txt}"));
    }
    Ok(())
}

/// Watches OVN Southbound continuously for compute port `up: false -> true` transitions
/// (e.g., during `revert_resize` or `rebuild` on the same host where Nova does not call
/// `update_port` or `activate_port_binding`) and emits `network-vif-plugged` to Nova.
pub fn spawn_sb_port_status_watcher(st: SharedState) {
    if !st.cfg.notify_nova_on_port_status_changes {
        return;
    }
    let Some(username) = st.cfg.nova_auth_username.clone() else {
        return;
    };
    let Some(password) = st.cfg.nova_auth_password.clone() else {
        return;
    };
    let project_name = st
        .cfg
        .nova_auth_project_name
        .clone()
        .unwrap_or_else(|| "service".to_string());
    let auth_url = st
        .cfg
        .nova_endpoint
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| st.cfg.keystone_auth_url.clone());
    if auth_url.is_empty() {
        return;
    }

    tokio::spawn(async move {
        let mut prev: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        let mut initialized = false;
        info!("Started continuous OVN SB port-status watcher for Nova external events");

        loop {
            if let Ok(cur) = st.ovn.list_sb_port_up_map().await {
                if initialized {
                    for (port_id, is_up) in &cur {
                        if *is_up && prev.get(port_id).copied() == Some(false) {
                            if let Ok(db) = st.db() {
                                if let Ok(p) = db.get_port(port_id).await {
                                    if !p.device_id.is_empty()
                                        && p.device_owner.starts_with("compute:")
                                    {
                                        let auth_url = auth_url.clone();
                                        let username = username.clone();
                                        let password = password.clone();
                                        let project_name = project_name.clone();
                                        let user_domain = st.cfg.nova_auth_user_domain_name.clone();
                                        let project_domain =
                                            st.cfg.nova_auth_project_domain_name.clone();
                                        let ssl_ca = st.cfg.keystone_ssl_ca.clone();
                                        let server_uuid = p.device_id.clone();
                                        let port_id = p.id.clone();
                                        tokio::spawn(async move {
                                            match send_nova_event(
                                                &auth_url,
                                                &username,
                                                &password,
                                                &project_name,
                                                &user_domain,
                                                &project_domain,
                                                ssl_ca.as_deref(),
                                                &server_uuid,
                                                &port_id,
                                            )
                                            .await
                                            {
                                                Ok(()) => info!(
                                                    %port_id,
                                                    %server_uuid,
                                                    "OVN SB watcher sent network-vif-plugged to Nova"
                                                ),
                                                Err(e) => warn!(
                                                    %port_id,
                                                    %server_uuid,
                                                    error = %e,
                                                    "OVN SB watcher failed to notify Nova"
                                                ),
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                prev = cur;
                initialized = true;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

fn find_compute_endpoint(token_body: &Value) -> Option<String> {
    let catalog = token_body.get("token")?.get("catalog")?.as_array()?;
    for svc in catalog {
        if svc.get("type").and_then(|v| v.as_str()) == Some("compute") {
            let eps = svc.get("endpoints")?.as_array()?;
            for iface in ["internal", "public", "admin"] {
                if let Some(url) = eps.iter().find_map(|ep| {
                    (ep.get("interface").and_then(|v| v.as_str()) == Some(iface))
                        .then(|| ep.get("url").and_then(|v| v.as_str()).map(String::from))
                        .flatten()
                }) {
                    return Some(url);
                }
            }
        }
    }
    None
}
