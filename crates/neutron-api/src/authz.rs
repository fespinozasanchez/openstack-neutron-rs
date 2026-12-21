use crate::error::ApiError;
use crate::state::AppState;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use neutron_auth::AuthenticatedIdentity;
use neutron_config::NeutronConfig;
use neutron_policy::{PolicyContext, PolicyTarget};
use uuid::Uuid;

pub struct RequestAuth {
    pub identity: AuthenticatedIdentity,
    pub is_admin: bool,
}

impl RequestAuth {
    pub fn project_id(&self) -> Result<&str, ApiError> {
        self.identity
            .project_id
            .as_deref()
            .ok_or_else(|| ApiError::unauthorized("Token is not project-scoped"))
    }

    pub fn is_owner(&self, owner_project_id: &str) -> bool {
        self.is_admin || Some(owner_project_id) == self.identity.project_id.as_deref()
    }
}

pub fn standard_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    let req_id = format!("req-{}", Uuid::new_v4());
    if let Ok(v) = HeaderValue::from_str(&req_id) {
        h.insert(HeaderName::from_static("x-openstack-request-id"), v);
    }
    h
}

pub fn resolve_public_endpoint(cfg: &NeutronConfig, headers: &HeaderMap) -> String {
    if let Some(ep) = &cfg.public_endpoint {
        return ep.trim_end_matches('/').to_string();
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or(cfg.bind_addr.as_str());
    format!("{proto}://{host}")
}

pub async fn authenticate_and_enforce(
    st: &AppState,
    headers: &HeaderMap,
    action: &str,
    target: &PolicyTarget,
) -> Result<RequestAuth, ApiError> {
    st.metrics.inc_req();
    let token = headers
        .get("x-auth-token")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            st.metrics.inc_auth_failure();
            ApiError::unauthorized("Missing X-Auth-Token header")
        })?;

    let identity = st.validator.validate(token).await.map_err(|e| {
        st.metrics.inc_auth_failure();
        ApiError::from(e)
    })?;

    let ctx = PolicyContext {
        user_id: identity.user_id.clone(),
        project_id: identity.project_id.clone(),
        domain_id: identity.domain_id.clone(),
        roles: identity.roles.clone(),
        system_scope: identity.system_scope.clone(),
    };
    let is_admin = ctx.is_admin() || ctx.is_service();

    let mut effective_target = target.clone();
    if effective_target.get("project_id").is_none() {
        if let Some(pid) = &identity.project_id {
            effective_target = effective_target.with("project_id", pid);
        }
    }
    st.policy.enforce(action, &ctx, &effective_target).map_err(|e| {
        st.metrics.inc_auth_failure();
        ApiError::from(e)
    })?;

    Ok(RequestAuth { identity, is_admin })
}
