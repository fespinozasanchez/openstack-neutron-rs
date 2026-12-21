use crate::{
    authz::{authenticate_and_enforce, resolve_public_endpoint, standard_headers},
    error::ApiError,
    extensions::all_extensions,
    state::SharedState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use neutron_policy::PolicyTarget;
use serde_json::json;

pub async fn healthcheck(State(st): State<SharedState>) -> impl IntoResponse {
    if let Some(db) = &st.db {
        if db.health_check().await.is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, "DB UNAVAILABLE");
        }
    }
    (StatusCode::OK, "OK")
}

pub async fn versions(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_public_endpoint(&st.cfg, &headers);
    (
        StatusCode::OK,
        standard_headers(),
        Json(json!({
            "versions": [{
                "status": "CURRENT",
                "id": "v2.0",
                "links": [{
                    "href": format!("{base}/v2.0/"),
                    "rel": "self"
                }]
            }]
        })),
    )
}

pub async fn v2_root(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_public_endpoint(&st.cfg, &headers);
    let resources: Vec<_> = [
        ("subnet", "subnets"),
        ("network", "networks"),
        ("port", "ports"),
        ("router", "routers"),
        ("floatingip", "floatingips"),
        ("security_group", "security-groups"),
        ("security_group_rule", "security-group-rules"),
        ("quota", "quotas"),
        ("extension", "extensions"),
        ("agent", "agents"),
        ("policy", "policies"),
        ("trunk", "trunks"),
        ("qos_policy", "qos/policies"),
    ]
    .iter()
    .map(|(name, col)| {
        json!({
            "links": [{ "href": format!("{base}/v2.0/{col}"), "rel": "self" }],
            "name": name,
            "collection": col
        })
    })
    .collect();
    (
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "resources": resources })),
    )
}

pub async fn list_extensions(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_extension", &PolicyTarget::default()).await?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "extensions": all_extensions() })),
    ))
}

pub async fn get_extension(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Path(alias): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let _ = authenticate_and_enforce(&st, &headers, "get_extension", &PolicyTarget::default()).await?;
    let ext = all_extensions()
        .into_iter()
        .find(|e| e["alias"].as_str() == Some(alias.as_str()))
        .ok_or_else(|| ApiError::not_found(format!("Extension {alias}")))?;
    Ok((
        StatusCode::OK,
        standard_headers(),
        Json(json!({ "extension": ext })),
    ))
}
