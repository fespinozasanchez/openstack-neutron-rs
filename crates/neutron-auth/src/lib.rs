use async_trait::async_trait;
use moka::future::Cache;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Unauthorized: {0}")]
    Unauthorized(String),
    #[error("Auth backend error: {0}")]
    Backend(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedIdentity {
    pub user_id: String,
    pub user_name: String,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub domain_id: Option<String>,
    pub roles: Vec<String>,
    pub system_scope: Option<String>,
    #[serde(default)]
    pub service_endpoints: HashMap<String, String>,
}

#[async_trait]
pub trait TokenValidator: Send + Sync {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError>;
}

pub struct KeystoneHttpValidator {
    auth_url: String,
    http: Client,
    cache: Cache<String, AuthenticatedIdentity>,
}

impl KeystoneHttpValidator {
    pub fn new(auth_url: String, ssl_ca: Option<&str>, cache_ttl_secs: u64) -> Result<Self, AuthError> {
        let mut builder = Client::builder().timeout(Duration::from_secs(10));
        if let Some(ca_path) = ssl_ca {
            if Path::new(ca_path).exists() {
                let pem = std::fs::read(ca_path)
                    .map_err(|e| AuthError::Backend(format!("Failed to read CA {ca_path}: {e}")))?;
                for cert in reqwest::Certificate::from_pem_bundle(&pem)
                    .map_err(|e| AuthError::Backend(format!("Invalid CA bundle {ca_path}: {e}")))?
                {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
        let http = builder
            .build()
            .map_err(|e| AuthError::Backend(format!("HTTP client init error: {e}")))?;
        let cache = Cache::builder()
            .time_to_live(Duration::from_secs(cache_ttl_secs))
            .max_capacity(50_000)
            .build();
        Ok(Self {
            auth_url: auth_url.trim_end_matches('/').to_string(),
            http,
            cache,
        })
    }
}

#[async_trait]
impl TokenValidator for KeystoneHttpValidator {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError> {
        if token.trim().is_empty() {
            return Err(AuthError::Unauthorized("Empty X-Auth-Token".into()));
        }
        if let Some(cached) = self.cache.get(token).await {
            return Ok(cached);
        }

        let url = if self.auth_url.ends_with("/v3") {
            format!("{}/auth/tokens", self.auth_url)
        } else {
            format!("{}/v3/auth/tokens", self.auth_url)
        };

        let resp = self
            .http
            .get(&url)
            .header("X-Auth-Token", token)
            .header("X-Subject-Token", token)
            .send()
            .await
            .map_err(|e| AuthError::Backend(format!("Keystone request failed: {e}")))?;

        if resp.status().as_u16() == 401 || resp.status().as_u16() == 404 {
            return Err(AuthError::Unauthorized("Invalid or expired token".into()));
        }
        if !resp.status().is_success() {
            return Err(AuthError::Backend(format!(
                "Keystone returned HTTP {}",
                resp.status()
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| AuthError::Backend(format!("Invalid Keystone JSON: {e}")))?;
        let tok = body
            .get("token")
            .ok_or_else(|| AuthError::Backend("Missing token field".into()))?;

        let user_id = tok["user"]["id"]
            .as_str()
            .ok_or_else(|| AuthError::Unauthorized("Token missing user.id".into()))?
            .to_string();
        let user_name = tok["user"]["name"].as_str().unwrap_or_default().to_string();
        let project_id = tok["project"]["id"].as_str().map(ToString::to_string);
        let project_name = tok["project"]["name"].as_str().map(ToString::to_string);
        let domain_id = tok["user"]["domain"]["id"]
            .as_str()
            .or_else(|| tok["domain"]["id"].as_str())
            .map(ToString::to_string);
        let roles = tok["roles"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| r["name"].as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let system_scope = if tok["system"]["all"].as_bool() == Some(true) {
            Some("all".to_string())
        } else {
            None
        };

        let mut service_endpoints = HashMap::new();
        if let Some(catalog) = tok["catalog"].as_array() {
            for svc in catalog {
                let stype = svc["type"].as_str().unwrap_or_default();
                if let Some(eps) = svc["endpoints"].as_array() {
                    let picked = eps
                        .iter()
                        .find(|e| e["interface"].as_str() == Some("internal"))
                        .or_else(|| eps.iter().find(|e| e["interface"].as_str() == Some("public")))
                        .or_else(|| eps.first());
                    if let Some(u) = picked.and_then(|e| e["url"].as_str()) {
                        service_endpoints
                            .insert(stype.to_string(), u.trim_end_matches('/').to_string());
                    }
                }
            }
        }

        let ident = AuthenticatedIdentity {
            user_id,
            user_name,
            project_id,
            project_name,
            domain_id,
            roles,
            system_scope,
            service_endpoints,
        };
        self.cache.insert(token.to_string(), ident.clone()).await;
        Ok(ident)
    }
}

#[derive(Default)]
pub struct StaticTokenValidator {
    tokens: HashMap<String, AuthenticatedIdentity>,
}

impl StaticTokenValidator {
    pub fn with_token(mut self, token: impl Into<String>, ident: AuthenticatedIdentity) -> Self {
        self.tokens.insert(token.into(), ident);
        self
    }
}

#[async_trait]
impl TokenValidator for StaticTokenValidator {
    async fn validate(&self, token: &str) -> Result<AuthenticatedIdentity, AuthError> {
        self.tokens
            .get(token)
            .cloned()
            .ok_or_else(|| AuthError::Unauthorized("Unknown token".into()))
    }
}
