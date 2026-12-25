use async_trait::async_trait;
use neutron_metadata_agent::{
    MetadataError, MetadataForwarder, MetadataPortLookup, ParsedMetadataRequest, UpstreamResponse,
    format_http_response, handle_unix_connection, is_safe_network_id, namespace_name,
    parse_raw_http_request, process_metadata_request, render_haproxy_config, sign_instance_id,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

struct MockLookup {
    result: Result<(String, String), &'static str>,
}

#[async_trait]
impl MetadataPortLookup for MockLookup {
    async fn lookup_instance(
        &self,
        network_id: &str,
        remote_ip: &str,
    ) -> Result<(String, String), MetadataError> {
        match &self.result {
            Ok(pair) => Ok(pair.clone()),
            Err("not_found") => Err(MetadataError::PortNotFound {
                network_id: network_id.into(),
                ip: remote_ip.into(),
            }),
            Err("ambiguous") => Err(MetadataError::AmbiguousPort {
                network_id: network_id.into(),
                ip: remote_ip.into(),
                count: 2,
            }),
            Err(_) => Err(MetadataError::UpstreamUnavailable("sb down".into())),
        }
    }
}

struct MockForwarder {
    expected_sig: Option<String>,
    resp_body: Vec<u8>,
    resp_status: u16,
    fail: Option<&'static str>,
}

#[async_trait]
impl MetadataForwarder for MockForwarder {
    async fn forward(
        &self,
        _req: &ParsedMetadataRequest,
        instance_id: &str,
        project_id: &str,
        remote_ip: &str,
        signature: &str,
    ) -> Result<UpstreamResponse, MetadataError> {
        if let Some(ref want) = self.expected_sig {
            assert_eq!(signature, want);
        }
        assert_eq!(instance_id, "inst-123");
        assert_eq!(project_id, "proj-456");
        assert_eq!(remote_ip, "10.0.0.5");

        if let Some(f) = self.fail {
            return if f == "unavailable" {
                Err(MetadataError::UpstreamUnavailable("conn refused".into()))
            } else {
                Err(MetadataError::Upstream("unexpected 302".into()))
            };
        }

        Ok(UpstreamResponse {
            status_code: self.resp_status,
            reason: "OK".into(),
            headers: vec![("Content-Type".into(), "application/octet-stream".into())],
            body: self.resp_body.clone(),
        })
    }
}

#[test]
fn hmac_sha256_signature_matches_python_reference() {
    // Verified against Python: hmac.new(b"secret", b"inst-123", hashlib.sha256).hexdigest()
    assert_eq!(
        sign_instance_id("secret", "inst-123"),
        "d249def5805dc58fb21ce647664222aff9c1ee65c8e3953094db075e32379f39"
    );
}

#[test]
fn parse_and_format_http_handles_binary_and_empty_200_without_crashing() {
    let raw = b"POST /latest/user-data HTTP/1.1\r\nHost: 169.254.169.254\r\nX-Forwarded-For: 10.0.0.5\r\nX-Forwarded-For: 10.0.0.9\r\nX-OVN-Network-ID: net-1\r\n\r\npayload";
    let req = parse_raw_http_request(raw).unwrap();
    assert_eq!(req.method, "POST");
    assert_eq!(req.path_and_query, "/latest/user-data");
    assert_eq!(req.client_ip(), Some("10.0.0.5"));
    assert_eq!(req.header("x-ovn-network-id"), Some("net-1"));
    assert_eq!(req.body, b"payload");

    assert!(parse_raw_http_request(b"GET / HTTP/1.1\r\n").is_err());
    assert!(parse_raw_http_request(b"GET no-slash HTTP/1.1\r\n\r\n").is_err());
    assert!(parse_raw_http_request(b"GET / HTTP/2.0\r\n\r\n").is_err());
    assert!(parse_raw_http_request(b"GET / HTTP/1.1\r\nbadheader\r\n\r\n").is_err());

    // Non-UTF-8 gzip binary body must round-trip intact (fixes Python TypeError crash).
    let bin = vec![0x1fu8, 0x8b, 0x08, 0x00, 0xff, 0xfe, 0x00, 0x42];
    let formatted = format_http_response(
        "HTTP/1.1",
        200,
        "OK",
        &[
            ("Content-Type".into(), "application/octet-stream".into()),
            ("Content-Length".into(), "9999".into()),
            ("Transfer-Encoding".into(), "chunked".into()),
            ("Connection".into(), "keep-alive".into()),
            ("X-Safe".into(), "ok\r\nInjected: evil".into()),
        ],
        &bin,
    );
    let split = formatted.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&formatted[..split]);
    assert!(head.contains("Content-Length: 8\r\n"));
    assert!(!head.contains("Content-Length: 9999"));
    assert!(!head.to_ascii_lowercase().contains("transfer-encoding"));
    assert!(!head.to_ascii_lowercase().contains("connection: keep-alive"));
    assert_eq!(head.to_ascii_lowercase().matches("content-type:").count(), 1);
    assert!(!head.contains("\r\nInjected: evil"));
    assert_eq!(&formatted[split + 4..], bin.as_slice());

    // Empty 200 carries trailing CRLFCRLF for HAProxy and defaults Content-Type when omitted.
    let empty_ok = format_http_response("HTTP/1.1", 200, "OK", &[("X-Only".into(), "1".into())], b"");
    assert!(String::from_utf8_lossy(&empty_ok).contains("Content-Type: text/plain; charset=utf-8\r\n"));
    assert!(empty_ok.ends_with(b"\r\n\r\n\r\n\r\n"));
}

#[tokio::test]
async fn process_metadata_request_covers_all_security_and_error_paths() {
    let ok_lookup = MockLookup {
        result: Ok(("inst-123".into(), "proj-456".into())),
    };
    let expected_sig = sign_instance_id("secret", "inst-123");
    let bin_body = vec![0x1fu8, 0x8b, 0xff, 0x00, 0xaa];
    let ok_fwd = MockForwarder {
        expected_sig: Some(expected_sig),
        resp_body: bin_body.clone(),
        resp_status: 200,
        fail: None,
    };

    // Missing X-OVN-Network-ID -> 400
    let r = process_metadata_request(
        b"GET /latest/meta-data/ HTTP/1.1\r\nX-Forwarded-For: 10.0.0.5\r\n\r\n",
        "secret",
        &ok_lookup,
        &ok_fwd,
    )
    .await;
    assert!(r.starts_with(b"HTTP/1.1 400"));

    // Missing X-Forwarded-For -> 400
    let r = process_metadata_request(
        b"GET /latest/meta-data/ HTTP/1.1\r\nX-OVN-Network-ID: net-1\r\n\r\n",
        "secret",
        &ok_lookup,
        &ok_fwd,
    )
    .await;
    assert!(r.starts_with(b"HTTP/1.1 400"));

    // Valid request with binary response
    let good_req = b"GET /latest/user-data HTTP/1.1\r\nX-OVN-Network-ID: net-1\r\nX-Forwarded-For: 10.0.0.5\r\n\r\n";
    let r = process_metadata_request(good_req, "secret", &ok_lookup, &ok_fwd).await;
    assert!(r.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let split = r.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert_eq!(&r[split + 4..], bin_body.as_slice());

    // Port not found -> 404
    let nf = MockLookup { result: Err("not_found") };
    assert!(process_metadata_request(good_req, "secret", &nf, &ok_fwd).await.starts_with(b"HTTP/1.1 404"));

    // Ambiguous port (>1) -> 500
    let amb = MockLookup { result: Err("ambiguous") };
    assert!(process_metadata_request(good_req, "secret", &amb, &ok_fwd).await.starts_with(b"HTTP/1.1 500"));

    // SB lookup unavailable -> 503
    let down = MockLookup { result: Err("down") };
    assert!(process_metadata_request(good_req, "secret", &down, &ok_fwd).await.starts_with(b"HTTP/1.1 503"));

    // Upstream unavailable -> 503
    let fwd_down = MockForwarder {
        expected_sig: None,
        resp_body: Vec::new(),
        resp_status: 200,
        fail: Some("unavailable"),
    };
    assert!(process_metadata_request(good_req, "secret", &ok_lookup, &fwd_down).await.starts_with(b"HTTP/1.1 503"));

    // Unexpected upstream error -> 502
    let fwd_err = MockForwarder {
        expected_sig: None,
        resp_body: Vec::new(),
        resp_status: 200,
        fail: Some("other"),
    };
    assert!(process_metadata_request(good_req, "secret", &ok_lookup, &fwd_err).await.starts_with(b"HTTP/1.1 502"));
}

#[tokio::test]
async fn unix_socket_e2e_handles_post_and_binary_response() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("meta.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let lookup = MockLookup {
            result: Ok(("inst-123".into(), "proj-456".into())),
        };
        let fwd = MockForwarder {
            expected_sig: Some(sign_instance_id("secret", "inst-123")),
            resp_body: b"instance-ok".to_vec(),
            resp_status: 200,
            fail: None,
        };
        handle_unix_connection(stream, "secret", &lookup, &fwd).await;
    });

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let req = b"GET /latest/meta-data/instance-id HTTP/1.1\r\nX-OVN-Network-ID: net-1\r\nX-Forwarded-For: 10.0.0.5\r\n\r\n";
    client.write_all(req).await.unwrap();
    client.flush().await.unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();

    assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(resp.ends_with(b"instance-ok"));
}

#[test]
fn haproxy_config_renderer_matches_template_and_blocks_injection() {
    assert_eq!(namespace_name("net-1"), "ovnmeta-net-1");
    assert!(is_safe_network_id("b323904b-3555-45a5-a53e-67c4f4d6096d"));
    assert!(!is_safe_network_id("net-1\ninjected"));
    assert!(!is_safe_network_id("../etc/passwd"));
    assert!(!is_safe_network_id(""));

    let cfg = render_haproxy_config(
        "b323904b-3555-45a5-a53e-67c4f4d6096d",
        "/var/lib/neutron/kolla/metadata_proxy",
        "/var/lib/neutron/kolla/external/pids",
        0,
    )
    .unwrap();
    assert!(cfg.contains("nbthread    1\n"));
    assert!(cfg.contains("bind 169.254.169.254:80"));
    assert!(cfg.contains("server metadata /var/lib/neutron/kolla/metadata_proxy"));
    assert!(cfg.contains("http-request add-header X-OVN-Network-ID b323904b-3555-45a5-a53e-67c4f4d6096d"));
    assert!(render_haproxy_config("bad\nid", "/sock", "/pids", 2).is_none());
    assert!(render_haproxy_config("good-id", "/sock\nevil", "/pids", 2).is_none());
}
