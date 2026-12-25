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
