use std::sync::Mutex;

use async_trait::async_trait;
use neutron_workers::maintenance::{
    MaintenanceBackend, MaintenanceSnapshot, compute_maintenance_diff, run_maintenance_cycle,
};
use neutron_workers::periodic::{PeriodicBackend, run_periodic_cycle};
use serde_json::json;

struct FakeMaintBackend {
    snap: MaintenanceSnapshot,
    shm_calls: Mutex<Vec<(String, String)>>,
    port_calls: Mutex<Vec<(String, String)>>,
    stale_removed: u64,
}

#[async_trait]
impl MaintenanceBackend for FakeMaintBackend {
    async fn load_snapshot(&self) -> Result<MaintenanceSnapshot, String> {
        Ok(self.snap.clone())
    }

    async fn ensure_segment_host_mapping(&self, segment_id: &str, host: &str) -> Result<bool, String> {
        self.shm_calls
            .lock()
            .unwrap()
            .push((segment_id.to_string(), host.to_string()));
        Ok(true)
    }

    async fn update_port_status(&self, port_id: &str, status: &str) -> Result<bool, String> {
        self.port_calls
            .lock()
            .unwrap()
            .push((port_id.to_string(), status.to_string()));
        Ok(true)
    }

    async fn cleanup_old_hash_ring(&self, _cache_timeout_secs: i64) -> Result<u64, String> {
        Ok(self.stale_removed)
    }
}

struct FakePeriodicBackend {
    stale: Vec<String>,
    expired_res: u64,
    routers: Vec<(String, String)>,
    fips: Vec<(String, String)>,
}

#[async_trait]
impl PeriodicBackend for FakePeriodicBackend {
    async fn list_stale_agent_hosts(&self, _down_time_secs: i64) -> Result<Vec<String>, String> {
        Ok(self.stale.clone())
    }

    async fn cleanup_expired_reservations(&self) -> Result<u64, String> {
        Ok(self.expired_res)
    }

    async fn list_router_statuses(&self) -> Result<Vec<(String, String)>, String> {
        Ok(self.routers.clone())
    }

    async fn list_floatingip_statuses(&self) -> Result<Vec<(String, String)>, String> {
        Ok(self.fips.clone())
    }
}

fn sample_snapshot() -> MaintenanceSnapshot {
    MaintenanceSnapshot {
        db_network_ids: vec!["net-ok".into(), "net-missing".into()],
        db_ports: vec![
            ("p-up-ok".into(), "net-ok".into(), "ACTIVE".into()),
            ("p-down-should-be-up".into(), "net-ok".into(), "DOWN".into()),
            ("p-active-should-be-down".into(), "net-ok".into(), "ACTIVE".into()),
            ("p-down-ok".into(), "net-ok".into(), "DOWN".into()),
            ("p-error-ignored".into(), "net-ok".into(), "ERROR".into()),
            ("p-localport-ignored".into(), "net-ok".into(), "ACTIVE".into()),
            ("p-missing".into(), "net-ok".into(), "ACTIVE".into()),
        ],
        db_routers: vec![
            ("r-ok".into(), "ACTIVE".into()),
            ("r-missing".into(), "ACTIVE".into()),
        ],
        db_segments: vec![
            ("seg-1".into(), "net-ok".into(), Some("physnet1".into())),
            ("seg-2".into(), "net-ok".into(), Some("physnet2".into())),
        ],
        db_segment_host_mappings: vec![("seg-1".into(), "node-a".into())],
        db_qos_ports: vec![
            ("p-qos-ok".into(), "net-ok".into()),
            ("p-qos-lsp-ok".into(), "net-ok".into()),
            ("p-qos-missing".into(), "net-ok".into()),
        ],
        db_subports: vec![
            ("sub-ok".into(), "p-up-ok".into(), 100),
            ("sub-bad-tag".into(), "p-up-ok".into(), 200),
            ("sub-missing".into(), "p-up-ok".into(), 300),
        ],
        db_port_forwardings: vec![
            ("pf-ok".into(), "fip-1".into(), "tcp".into(), 8080, 8080),
            ("pf-missing".into(), "fip-2".into(), "udp".into(), 9000, 9002),
        ],
        ovn_nb_switches: vec![json!({ "name": "neutron-net-ok" })],
        ovn_nb_ports: vec![
            json!({ "name": "p-up-ok", "up": true }),
            json!({ "name": "p-down-should-be-up", "up": true }),
            json!({ "name": "p-active-should-be-down", "up": false }),
            json!({ "name": "p-down-ok", "up": false }),
            json!({ "name": "p-error-ignored", "up": true }),
            json!({ "name": "p-localport-ignored", "type": "localport", "up": false }),
            json!({
                "name": "p-qos-lsp-ok",
                "options": ["map", [["qos_max_rate", "1000000"]]]
            }),
            json!({ "name": "sub-ok", "parent_name": "p-up-ok", "tag_request": 100 }),
            json!({ "name": "sub-bad-tag", "parent_name": "p-up-ok", "tag_request": 999 }),
        ],
        ovn_nb_routers: vec![json!({ "name": "neutron-r-ok" })],
        ovn_nb_qos_rows: vec![json!({
            "external_ids": ["map", [["neutron:port_id", "p-qos-ok"]]]
        })],
        ovn_nb_load_balancers: vec![json!({ "name": "pf-floatingip-fip-1-tcp" })],
        ovn_sb_chassis: vec![
            json!({
                "hostname": "node-a",
                "external_ids": ["map", [["ovn-bridge-mappings", "physnet1:br-ex"]]]
            }),
            json!({
                "hostname": "node-b",
                "external_ids": ["map", [["ovn-bridge-mappings", "physnet1:br-ex"]]]
            }),
        ],
    }
}

#[test]
fn compute_maintenance_diff_detects_exact_drift() {
    let diff = compute_maintenance_diff(&sample_snapshot());
    assert_eq!(diff.missing_switches, vec!["net-missing"]);
    assert_eq!(diff.missing_ports, vec!["p-missing"]);
    assert_eq!(diff.missing_routers, vec!["r-missing"]);
    assert_eq!(
        diff.status_mismatches,
        vec![
            ("p-down-should-be-up".into(), "DOWN".into(), "ACTIVE".into()),
            ("p-active-should-be-down".into(), "ACTIVE".into(), "DOWN".into()),
        ]
    );
    assert_eq!(
        diff.chassis_missing_segment_mappings,
        vec![("seg-1".into(), "node-b".into())]
    );
    assert_eq!(diff.missing_qos_ports, vec!["p-qos-missing"]);
    assert_eq!(
        diff.missing_trunk_subports,
        vec![
            ("sub-bad-tag".into(), "p-up-ok".into(), 200),
            ("sub-missing".into(), "p-up-ok".into(), 300),
        ]
    );
    assert_eq!(diff.missing_port_forwardings, vec!["pf-missing"]);
}

#[tokio::test]
async fn run_maintenance_cycle_respects_reconcile_flag() {
    let audit_backend = FakeMaintBackend {
        snap: sample_snapshot(),
        shm_calls: Mutex::new(Vec::new()),
        port_calls: Mutex::new(Vec::new()),
        stale_removed: 3,
    };
    let audit_rep = run_maintenance_cycle(&audit_backend, false, 90).await.unwrap();
    assert_eq!(audit_rep.segment_host_mappings_updated, 0);
    assert_eq!(audit_rep.port_statuses_updated, 0);
    assert_eq!(audit_rep.stale_hash_ring_removed, 3);
    assert!(audit_backend.shm_calls.lock().unwrap().is_empty());
    assert!(audit_backend.port_calls.lock().unwrap().is_empty());

    let fix_backend = FakeMaintBackend {
        snap: sample_snapshot(),
        shm_calls: Mutex::new(Vec::new()),
        port_calls: Mutex::new(Vec::new()),
        stale_removed: 2,
    };
    let fix_rep = run_maintenance_cycle(&fix_backend, true, 90).await.unwrap();
    assert_eq!(fix_rep.segment_host_mappings_updated, 1);
    assert_eq!(fix_rep.port_statuses_updated, 2);
    assert_eq!(fix_rep.stale_hash_ring_removed, 2);
    assert_eq!(
        *fix_backend.shm_calls.lock().unwrap(),
        vec![("seg-1".into(), "node-b".into())]
    );
}

#[tokio::test]
async fn run_periodic_cycle_reports_stale_agents_reservations_and_l3_errors() {
    let backend = FakePeriodicBackend {
        stale: vec!["OVN Metadata agent:node-x".into()],
        expired_res: 4,
        routers: vec![
            ("r1".into(), "ACTIVE".into()),
            ("r2".into(), "error".into()),
        ],
        fips: vec![
            ("f1".into(), "DOWN".into()),
            ("f2".into(), "ERROR".into()),
        ],
    };
    let rep = run_periodic_cycle(&backend, 75).await.unwrap();
    assert_eq!(rep.stale_agents_count, 1);
    assert_eq!(rep.expired_reservations_removed, 4);
    assert_eq!(rep.routers_checked, 2);
    assert_eq!(rep.error_routers, vec!["r2"]);
    assert_eq!(rep.floatingips_checked, 2);
    assert_eq!(rep.error_floatingips, vec!["f2"]);
}
