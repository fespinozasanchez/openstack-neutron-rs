use neutron_auth::{
    AuthError, AuthenticatedIdentity, KeystoneHttpValidator, StaticTokenValidator, TokenValidator,
};
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_keystone() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits_conn = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path_ok = first_line.contains("GET /v3/auth/tokens ");
                let token = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("x-subject-token") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();

                hits_conn.fetch_add(1, Ordering::SeqCst);

                let (status, body) = if !path_ok {
                    ("404 Not Found", "{}".to_string())
                } else {
                    match token.as_str() {
                        "tok-valid" => (
                            "200 OK",
                            json!({
                                "token": {
                                    "user": {
                                        "id": "u-1",
                                        "name": "alice",
                                        "domain": { "id": "dom-1" }
                                    },
                                    "project": {
                                        "id": "p-1",
                                        "name": "demo"
                                    },
                                    "roles": [
                                        { "name": "member" },
                                        { "name": "reader" }
                                    ],
                                    "system": { "all": true },
                                    "catalog": [
                                        {
                                            "type": "network",
                                            "endpoints": [
                                                { "interface": "public", "url": "https://pub.example.test:9696/" },
                                                { "interface": "internal", "url": "https://int.example.test:9696/" },
                                                { "interface": "admin", "url": "https://adm.example.test:9696/" }
                                            ]
                                        },
                                        {
                                            "type": "compute",
                                            "endpoints": [
                                                { "interface": "admin", "url": "https://adm-nova.example.test:8774/" },
                                                { "interface": "public", "url": "https://pub-nova.example.test:8774/" }
                                            ]
                                        },
                                        {
                                            "type": "image",
                                            "endpoints": [
                                                { "interface": "admin", "url": "https://adm-glance.example.test:9292/" }
                                            ]
                                        }
                                    ]
                                }
                            })
                            .to_string(),
                        ),
                        "tok-non-system" => (
                            "200 OK",
                            json!({
                                "token": {
                                    "user": { "id": "u-2", "name": "bob" },
                                    "domain": { "id": "dom-fallback" },
                                    "roles": [{ "name": "reader" }],
                                    "system": { "all": false }
                                }
                            })
                            .to_string(),
                        ),
                        "tok-401" => ("401 Unauthorized", "{}".to_string()),
                        "tok-404" => ("404 Not Found", "{}".to_string()),
                        _ => ("500 Internal Server Error", "{}".to_string()),
                    }
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), hits)
}

#[tokio::test]
async fn static_validator_accepts_known_token_and_rejects_unknown() {
    let v = StaticTokenValidator::default().with_token(
        "tok-ok",
        AuthenticatedIdentity {
            user_id: "u1".into(),
            user_name: "admin".into(),
            project_id: Some("p1".into()),
            project_name: Some("admin".into()),
            domain_id: Some("default".into()),
            roles: vec!["admin".into()],
            system_scope: None,
            service_endpoints: Default::default(),
        },
    );
    assert_eq!(v.validate("tok-ok").await.unwrap().user_id, "u1");
    assert!(v.validate("tok-bad").await.is_err());
}

#[tokio::test]
async fn keystone_validator_parses_identity_catalog_scope_and_caches() {
    let (base_url, hits) = spawn_mock_keystone().await;
    let v = KeystoneHttpValidator::new(format!("{base_url}/"), None, 60).unwrap();

    // Empty token rejected before network call
    assert!(matches!(
        v.validate("   ").await,
        Err(AuthError::Unauthorized(_))
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Valid token parsed with system scope + endpoint preference (internal > public > first)
    let id = v.validate("tok-valid").await.unwrap();
    assert_eq!(id.user_id, "u-1");
    assert_eq!(id.user_name, "alice");
    assert_eq!(id.project_id.as_deref(), Some("p-1"));
    assert_eq!(id.project_name.as_deref(), Some("demo"));
    assert_eq!(id.domain_id.as_deref(), Some("dom-1"));
    assert_eq!(id.roles, vec!["member", "reader"]);
    assert_eq!(id.system_scope.as_deref(), Some("all"));
    assert_eq!(
        id.service_endpoints.get("network").map(String::as_str),
        Some("https://int.example.test:9696")
    );
    assert_eq!(
        id.service_endpoints.get("compute").map(String::as_str),
        Some("https://pub-nova.example.test:8774")
    );
    assert_eq!(
        id.service_endpoints.get("image").map(String::as_str),
        Some("https://adm-glance.example.test:9292")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Second lookup served from cache
    let id_cached = v.validate("tok-valid").await.unwrap();
    assert_eq!(id_cached.user_id, "u-1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Non-system token and /v3 auth_url suffix
    let v3 = KeystoneHttpValidator::new(format!("{base_url}/v3/"), None, 60).unwrap();
    let id2 = v3.validate("tok-non-system").await.unwrap();
    assert_eq!(id2.user_id, "u-2");
    assert_eq!(id2.domain_id.as_deref(), Some("dom-fallback"));
    assert_eq!(id2.system_scope, None);
}

#[tokio::test]
async fn keystone_validator_maps_http_error_statuses() {
    let (base_url, _hits) = spawn_mock_keystone().await;
    let v = KeystoneHttpValidator::new(base_url, None, 60).unwrap();

    assert!(matches!(
        v.validate("tok-401").await,
        Err(AuthError::Unauthorized(_))
    ));
    assert!(matches!(
        v.validate("tok-404").await,
        Err(AuthError::Unauthorized(_))
    ));
    assert!(matches!(
        v.validate("tok-500").await,
        Err(AuthError::Backend(_))
    ));
}
