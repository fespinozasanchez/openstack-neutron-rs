use neutron_api::views::filter_json_list;
use serde_json::json;

#[test]
fn multi_value_device_id_filter_returns_all_matching_vms_for_nova_cache_heal() {
    let ports = vec![
        json!({"id": "p1", "device_id": "vm-1", "fixed_ips": [{"ip_address": "10.0.0.1"}], "tags": ["prod", "web"]}),
        json!({"id": "p2", "device_id": "vm-2", "fixed_ips": [{"ip_address": "10.0.0.2"}], "tags": ["prod"]}),
        json!({"id": "p3", "device_id": "vm-3", "fixed_ips": [{"ip_address": "10.0.0.3"}], "tags": ["dev"]}),
        json!({"id": "p4", "device_id": "vm-4", "fixed_ips": [{"ip_address": "10.0.0.4"}], "tags": []}),
    ];

    let params = vec![
        ("device_id".into(), "vm-1".into()),
        ("device_id".into(), "vm-2".into()),
        ("device_id".into(), "vm-4".into()),
    ];
    let res = filter_json_list(ports, &params);
    assert_eq!(res.len(), 3, "repeated device_id params must OR-match all requested VMs");
    let ids: Vec<&str> = res.iter().filter_map(|p| p["id"].as_str()).collect();
    assert_eq!(ids, vec!["p1", "p2", "p4"]);
}

#[test]
fn supports_tags_fields_sorting_and_pagination() {
    let items = vec![
        json!({"id": "3", "name": "charlie", "tags": ["prod", "db"]}),
        json!({"id": "1", "name": "alpha", "tags": ["prod", "web"]}),
        json!({"id": "2", "name": "bravo", "tags": ["dev"]}),
    ];

    // tags + fields + sort_key/sort_dir
    let params = vec![
        ("tags".into(), "prod".into()),
        ("sort_key".into(), "name".into()),
        ("sort_dir".into(), "asc".into()),
        ("fields".into(), "id".into()),
        ("fields".into(), "name".into()),
    ];
    let res = filter_json_list(items.clone(), &params);
    assert_eq!(res.len(), 2);
    assert_eq!(res[0], json!({"id": "1", "name": "alpha"}));
    assert_eq!(res[1], json!({"id": "3", "name": "charlie"}));

    // not-tags-any
    let res2 = filter_json_list(items, &[("not-tags-any".into(), "prod".into())]);
    assert_eq!(res2.len(), 1);
    assert_eq!(res2[0]["id"], "2");
}
