use neutron_rpc::{
    build_oslo_v2_reply_envelope, build_queue_arguments, parse_oslo_v2_envelope,
    parse_transport_urls,
};
use serde_json::{Value, json};

#[test]
fn parses_stringified_oslo_v2_envelope_completely() {
    let inner = json!({
        "method": "report_state",
        "args": { "agent_state": { "host": "h1" } },
        "version": "1.1",
        "namespace": "reports",
        "_msg_id": "msg-42",
        "_reply_q": "reply_abc",
        "_context_user_id": "u1",
        "_context_project_id": "p1",
        "_context_request_id": "req-99",
        "_context_is_admin": true
    })
    .to_string();
    let outer = serde_json::to_vec(&json!({
        "oslo.version": "2.0",
        "oslo.message": inner
    }))
    .unwrap();

    let env = parse_oslo_v2_envelope(&outer).unwrap();
    assert_eq!(env.method, "report_state");
    assert_eq!(env.version.as_deref(), Some("1.1"));
    assert_eq!(env.namespace.as_deref(), Some("reports"));
    assert_eq!(env.msg_id.as_deref(), Some("msg-42"));
    assert_eq!(env.reply_q.as_deref(), Some("reply_abc"));
    assert_eq!(env.context_user_id, "u1");
    assert_eq!(env.context_project_id, "p1");
    assert_eq!(env.context_request_id, "req-99");
    assert!(env.context_is_admin);
    assert_eq!(env.args["agent_state"]["host"], "h1");
}

#[test]
fn parses_object_oslo_message_and_rejects_malformed_envelopes() {
    let obj_env = serde_json::to_vec(&json!({
        "oslo.version": "2.0",
        "oslo.message": {
            "method": "has_alive_neutron_server",
            "_reply_q": "   "
        }
    }))
    .unwrap();
    let parsed = parse_oslo_v2_envelope(&obj_env).unwrap();
    assert_eq!(parsed.method, "has_alive_neutron_server");
    assert_eq!(parsed.reply_q, None);
    assert!(!parsed.context_is_admin);

    // Raw fallback with method
    let raw = serde_json::to_vec(&json!({ "method": "ping" })).unwrap();
    assert_eq!(parse_oslo_v2_envelope(&raw).unwrap().method, "ping");

    // Reject invalid cases
    assert!(parse_oslo_v2_envelope(b"not-json").is_err());
    assert!(parse_oslo_v2_envelope(br#"{"oslo.message": 123}"#).is_err());
    assert!(parse_oslo_v2_envelope(br#"{"oslo.message": "bad{"}"#).is_err());
    assert!(parse_oslo_v2_envelope(br#"{"foo": "bar"}"#).is_err());
    assert!(parse_oslo_v2_envelope(br#"{"oslo.message": {"method": "  "}}"#).is_err());
    assert!(parse_oslo_v2_envelope(br#"{"oslo.message": {"method": "x", "args": []}}"#).is_err());
}

#[test]
fn builds_ok_and_error_reply_envelopes() {
    let ok = build_oslo_v2_reply_envelope(Some("m1"), Ok(json!(true)));
    assert_eq!(ok["oslo.version"], "2.0");
    let inner_ok: Value = serde_json::from_str(ok["oslo.message"].as_str().unwrap()).unwrap();
    assert_eq!(inner_ok["result"], true);
    assert!(inner_ok["failure"].is_null());
    assert_eq!(inner_ok["ending"], true);
    assert_eq!(inner_ok["_msg_id"], "m1");

    let err = build_oslo_v2_reply_envelope(None, Err("boom".into()));
    let inner_err: Value = serde_json::from_str(err["oslo.message"].as_str().unwrap()).unwrap();
    assert!(inner_err["result"].is_null());
    assert_eq!(inner_err["failure"]["message"], "boom");
    assert_eq!(inner_err["ending"], true);
    assert!(inner_err.get("_msg_id").is_none());
}

#[test]
fn parses_multi_host_transport_urls() {
    assert_eq!(
        parse_transport_urls("rabbit://u:p@h1:5672,u:p@h2:5672//"),
        vec!["amqp://u:p@h1:5672/%2f", "amqp://u:p@h2:5672/%2f"]
    );
    assert_eq!(
        parse_transport_urls("rabbits://u:p@h1:5671/myvhost?heartbeat=60"),
        vec!["amqps://u:p@h1:5671/myvhost"]
    );
    assert_eq!(parse_transport_urls("amqp://h1:5672/"), vec!["amqp://h1:5672/%2f"]);
    assert_eq!(parse_transport_urls("amqps://h1:5671"), vec!["amqps://h1:5671/%2f"]);
    assert!(parse_transport_urls("   ").is_empty());
}

#[test]
fn builds_exact_quorum_and_stream_queue_arguments() {
    let quorum = build_queue_arguments(false, true, true);
    assert_eq!(
        quorum.inner().get("x-queue-type").unwrap().as_long_string().unwrap().to_string(),
        "quorum"
    );
    assert!(quorum.inner().get("x-max-age").is_none());

    let stream = build_queue_arguments(true, true, true);
    assert!(stream.inner().contains_key("x-queue-type"));
    assert!(stream.inner().contains_key("x-max-age"));
    assert_eq!(
        stream.inner().get("x-max-age").unwrap().as_long_string().unwrap().to_string(),
        "1800s"
    );

    let classic = build_queue_arguments(false, false, false);
    assert!(classic.inner().is_empty());
    let classic_fanout = build_queue_arguments(true, true, false);
    assert!(classic_fanout.inner().is_empty());
}
