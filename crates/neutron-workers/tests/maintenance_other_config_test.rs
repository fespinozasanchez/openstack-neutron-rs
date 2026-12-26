use neutron_workers::maintenance::{MaintenanceSnapshot, compute_maintenance_diff};
use serde_json::json;

#[test]
fn maintenance_prefers_other_config_bridge_mappings_with_external_ids_fallback() {
    let snap = MaintenanceSnapshot {
        db_segments: vec![
            ("seg-oc".into(), "net-1".into(), Some("physnet-oc".into())),
            ("seg-legacy".into(), "net-2".into(), Some("physnet-legacy".into())),
        ],
        ovn_sb_chassis: vec![
            json!({
                "hostname": "hv-other-config",
                "other_config": ["map", [["ovn-bridge-mappings", "physnet-oc:br-ex"]]],
                "external_ids": ["map", [["ovn-bridge-mappings", "physnet-legacy:br-old"]]]
            }),
            json!({
                "hostname": "hv-legacy-only",
                "external_ids": ["map", [["ovn-bridge-mappings", "physnet-legacy:br-old"]]]
            }),
        ],
        ..Default::default()
    };

    let report = compute_maintenance_diff(&snap);
    assert_eq!(
        report.chassis_missing_segment_mappings,
        vec![
            ("seg-oc".into(), "hv-other-config".into()),
            ("seg-legacy".into(), "hv-legacy-only".into()),
        ]
    );
}

#[test]
fn maintenance_handles_multi_malformed_empty_and_absent_bridge_mappings() {
    let snap = MaintenanceSnapshot {
        db_segments: vec![
            ("seg-1".into(), "net-1".into(), Some("phys-a".into())),
            ("seg-2".into(), "net-2".into(), Some("phys-b".into())),
            ("seg-none".into(), "net-3".into(), None),
        ],
        db_segment_host_mappings: vec![("seg-1".into(), "hv-existing".into())],
        ovn_sb_chassis: vec![
            // Empty hostname skipped
            json!({
                "hostname": "",
                "other_config": ["map", [["ovn-bridge-mappings", "phys-a:br-a"]]]
            }),
            // Empty string in other_config falls back to non-empty legacy external_ids
            json!({
                "hostname": "hv-empty-oc",
                "other_config": ["map", [["ovn-bridge-mappings", ""]]],
                "external_ids": ["map", [["ovn-bridge-mappings", "phys-a:br-old"]]]
            }),
            // Whitespace-only other_config falls back to non-empty legacy external_ids
            json!({
                "hostname": "hv-ws-oc",
                "other_config": ["map", [["ovn-bridge-mappings", "   "]]],
                "external_ids": ["map", [["ovn-bridge-mappings", "phys-b:br-old"]]]
            }),
            // Empty string in both maps yields no mapping
            json!({
                "hostname": "hv-both-empty",
                "other_config": ["map", [["ovn-bridge-mappings", ""]]],
                "external_ids": ["map", [["ovn-bridge-mappings", ""]]]
            }),
            // Absent from both maps
            json!({
                "hostname": "hv-no-map",
                "other_config": ["map", []],
                "external_ids": ["map", []]
            }),
            // Multi-mapping with whitespace, empty entry, and missing colon
            json!({
                "hostname": "hv-multi",
                "other_config": ["map", [["ovn-bridge-mappings", " , phys-a : br-a , :br-bad , phys-b:br-b "]]]
            }),
            // Partially mapped host only reports missing segment
            json!({
                "hostname": "hv-existing",
                "other_config": ["map", [["ovn-bridge-mappings", "phys-a:br-a,phys-b:br-b"]]]
            }),
        ],
        ..Default::default()
    };

    let report = compute_maintenance_diff(&snap);
    assert_eq!(
        report.chassis_missing_segment_mappings,
        vec![
            ("seg-1".into(), "hv-empty-oc".into()),
            ("seg-2".into(), "hv-ws-oc".into()),
            ("seg-1".into(), "hv-multi".into()),
            ("seg-2".into(), "hv-multi".into()),
            ("seg-2".into(), "hv-existing".into()),
        ]
    );
}
