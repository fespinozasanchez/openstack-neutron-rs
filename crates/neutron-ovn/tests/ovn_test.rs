use neutron_ovn::ovsdb::{ovsdb_map, ovsdb_map_get, ovsdb_set};
use neutron_ovn::{LiveOvnClient, NoopOvnBackend, OvnBackend};
use serde_json::json;

#[test]
fn ovsdb_map_and_naming_helpers_match_neutron_ovn_conventions() {
    let m = ovsdb_map(&[("neutron:network_name", "net1"), ("k2", "v2")]);
    assert_eq!(ovsdb_map_get(&m, "neutron:network_name"), Some("net1"));
    assert_eq!(ovsdb_map_get(&m, "k2"), Some("v2"));
    assert_eq!(ovsdb_map_get(&m, "missing"), None);

    let s = ovsdb_set(vec![json!("a"), json!("b")]);
    assert_eq!(s, json!(["set", ["a", "b"]]));

    assert_eq!(LiveOvnClient::ovn_ls_name("abc"), "neutron-abc");
    assert_eq!(LiveOvnClient::ovn_lr_name("r1"), "neutron-r1");
    assert_eq!(LiveOvnClient::ovn_pg_name("a-b-c"), "pg_a_b_c");
    assert_eq!(LiveOvnClient::ovn_as_name("g-1"), "as_v4_g_1");
}

#[tokio::test]
async fn noop_ovn_backend_succeeds() {
    let ovn = NoopOvnBackend;
    assert!(ovn.health_check().await.is_ok());
    assert!(ovn.list_sb_agents().await.unwrap().is_empty());
}
