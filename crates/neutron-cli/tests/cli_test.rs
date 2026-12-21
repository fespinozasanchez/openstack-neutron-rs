use std::process::Command;

#[test]
fn cli_help_lists_management_subcommands() {
    let bin = env!("CARGO_BIN_EXE_neutron-rs-manage");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("failed to execute neutron-rs-manage --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("db-check"));
    assert!(stdout.contains("ovn-check"));
    assert!(stdout.contains("doctor"));
}

#[test]
fn cli_doctor_loads_temp_config_cleanly() {
    let bin = env!("CARGO_BIN_EXE_neutron-rs-manage");
    let tmp = std::env::temp_dir().join(format!("neutron-cli-test-{}.conf", std::process::id()));
    std::fs::write(
        &tmp,
        "[DEFAULT]\nbind_host = 127.0.0.1\nbind_port = 9696\ncore_plugin = ml2\n",
    )
    .expect("write temp config");

    let out = Command::new(bin)
        .args(["--config", tmp.to_str().unwrap(), "doctor"])
        .output()
        .expect("failed to execute neutron-rs-manage doctor");
    let _ = std::fs::remove_file(&tmp);

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Config loaded: bind=127.0.0.1:9696 core_plugin=ml2 tls=false"));
}
