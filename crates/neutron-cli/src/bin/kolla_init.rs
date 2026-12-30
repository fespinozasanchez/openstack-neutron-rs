//! Universal static `FROM scratch` Kolla container runtime shim (`kolla-init`).
//!
//! Provides drop-in compatibility with unmodified Kolla-Ansible (`COPY_ALWAYS`,
//! `/var/lib/kolla/config_files/config.json`, `KOLLA_BOOTSTRAP`, `KOLLA_UPGRADE`,
//! `kolla_set_configs --check`, `kolla_copy_cacerts`, `healthcheck_curl`,
//! `healthcheck_port`, `healthcheck_listen`, `sudo`, and `sh`/`bash -c`) while
//! remaining 100% backwards-compatible with direct `podman run` / `docker run`
//! invocations without `/var/lib/kolla/config_files/config.json`.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};
use std::time::Duration;

use serde::Deserialize;

const DEFAULT_CONFIG_JSON: &str = "/var/lib/kolla/config_files/config.json";
const SYSTEM_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Debug, Default, Deserialize)]
struct KollaConfigJson {
    #[serde(default)]
    command: String,
    #[serde(default)]
    config_files: Vec<KollaConfigFile>,
    #[serde(default)]
    directories: Vec<KollaDirEntry>,
    #[serde(default)]
    files: Vec<KollaFileEntry>,
    #[serde(default)]
    permissions: Vec<KollaPermEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct KollaConfigFile {
    source: String,
    dest: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    perm: Option<String>,
    #[serde(default)]
    optional: bool,
}

#[derive(Debug, Default, Deserialize)]
struct KollaDirEntry {
    path: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    perm: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct KollaFileEntry {
    path: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    perm: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct KollaPermEntry {
    path: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    perm: Option<String>,
    #[serde(default)]
    recurse: bool,
}

fn parse_passwd_map() -> (HashMap<String, (u32, u32)>, HashMap<String, u32>) {
    let mut users = HashMap::new();
    users.insert("root".to_string(), (0, 0));
    if let Ok(raw) = fs::read_to_string("/etc/passwd") {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4
                && let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>())
            {
                users.insert(parts[0].trim().to_string(), (uid, gid));
            }
        }
    }
    let mut groups = HashMap::new();
    groups.insert("root".to_string(), 0);
    if let Ok(raw) = fs::read_to_string("/etc/group") {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3
                && let Ok(gid) = parts[2].parse::<u32>()
            {
                groups.insert(parts[0].trim().to_string(), gid);
            }
        }
    }
    (users, groups)
}

fn resolve_owner(
    owner: Option<&str>,
    users: &HashMap<String, (u32, u32)>,
    groups: &HashMap<String, u32>,
) -> Option<(u32, u32)> {
    let raw = owner?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some((u, g)) = raw.split_once(':') {
        let uid = u
            .parse::<u32>()
            .ok()
            .or_else(|| users.get(u).map(|x| x.0))
            .unwrap_or(0);
        let gid = g
            .parse::<u32>()
            .ok()
            .or_else(|| groups.get(g).copied())
            .or_else(|| users.get(u).map(|x| x.1))
            .unwrap_or(uid);
        Some((uid, gid))
    } else if let Ok(uid) = raw.parse::<u32>() {
        Some((uid, uid))
    } else {
        users.get(raw).copied()
    }
}

fn apply_owner_and_perm(
    path: &Path,
    owner: Option<&str>,
    perm: Option<&str>,
    users: &HashMap<String, (u32, u32)>,
    groups: &HashMap<String, u32>,
) {
    if unsafe { libc::geteuid() } == 0
        && let Some((uid, gid)) = resolve_owner(owner, users, groups)
        && let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes())
    {
        unsafe {
            let _ = libc::chown(c_path.as_ptr(), uid, gid);
        }
    }
    if let Some(p) = perm.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(mode) = u32::from_str_radix(p, 8)
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}

fn apply_recursive(
    path: &Path,
    owner: Option<&str>,
    perm: Option<&str>,
    users: &HashMap<String, (u32, u32)>,
    groups: &HashMap<String, u32>,
) {
    apply_owner_and_perm(path, owner, perm, users, groups);
    if path.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            apply_recursive(&entry.path(), owner, perm, users, groups);
        }
    }
}

fn copy_entry(
    src: &Path,
    dst: &Path,
    owner: Option<&str>,
    perm: Option<&str>,
    users: &HashMap<String, (u32, u32)>,
    groups: &HashMap<String, u32>,
) -> Result<(), String> {
    if src.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        apply_owner_and_perm(dst, owner, Some("0755"), users, groups);
        let entries = fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))?;
        for entry in entries.flatten() {
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_entry(&child_src, &child_dst, owner, perm, users, groups)?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(src, dst)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
        apply_owner_and_perm(dst, owner, perm, users, groups);
    }
    Ok(())
}

fn compare_entry(src: &Path, dst: &Path) -> bool {
    if src.is_dir() {
        if !dst.is_dir() {
            return false;
        }
        let Ok(entries) = fs::read_dir(src) else {
            return false;
        };
        for entry in entries.flatten() {
            if !compare_entry(&entry.path(), &dst.join(entry.file_name())) {
                return false;
            }
        }
        true
    } else {
        match (fs::read(src), fs::read(dst)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

fn run_copy_cacerts() {
    let ca_dirs = [
        "/var/lib/kolla/share/ca-certificates",
        "/etc/pki/ca-trust/source/anchors",
        "/usr/local/share/ca-certificates",
    ];
    let mut existing = fs::read_to_string(SYSTEM_CA_BUNDLE).unwrap_or_default();
    let mut changed = false;

    fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    collect_files(&p, out);
                } else if p.is_file() {
                    out.push(p);
                }
            }
        }
    }

    let mut files = Vec::new();
    for d in ca_dirs {
        collect_files(Path::new(d), &mut files);
    }
    for f in files {
        if let Ok(pem) = fs::read_to_string(&f) {
            let trimmed = pem.trim();
            if trimmed.contains("BEGIN CERTIFICATE") && !existing.contains(trimmed) {
                if !existing.ends_with('\n') && !existing.is_empty() {
                    existing.push('\n');
                }
                existing.push_str(trimmed);
                existing.push('\n');
                changed = true;
            }
        }
    }
    if changed {
        if let Some(parent) = Path::new(SYSTEM_CA_BUNDLE).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(SYSTEM_CA_BUNDLE, existing);
    }
}

fn config_json_path() -> PathBuf {
    std::env::var("KOLLA_CONFIG_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_CONFIG_JSON))
}

fn run_set_configs(check_only: bool) -> i32 {
    let cfg_path = config_json_path();
    if !cfg_path.exists() {
        return 0;
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        eprintln!("kolla_set_configs: failed to read {}", cfg_path.display());
        return 1;
    };
    let Ok(cfg) = serde_json::from_str::<KollaConfigJson>(&raw) else {
        eprintln!("kolla_set_configs: invalid JSON in {}", cfg_path.display());
        return 1;
    };

    if check_only {
        for cf in &cfg.config_files {
            let src = Path::new(&cf.source);
            let dst = Path::new(&cf.dest);
            if !src.exists() {
                if cf.optional {
                    continue;
                }
                return 1;
            }
            if !compare_entry(src, dst) {
                return 1;
            }
        }
        return 0;
    }

    let (users, groups) = parse_passwd_map();

    for d in &cfg.directories {
        let p = Path::new(&d.path);
        let _ = fs::create_dir_all(p);
        apply_owner_and_perm(p, d.owner.as_deref(), d.perm.as_deref(), &users, &groups);
    }

    for cf in &cfg.config_files {
        let src = Path::new(&cf.source);
        let dst = Path::new(&cf.dest);
        if !src.exists() {
            if cf.optional {
                continue;
            }
            eprintln!("kolla_set_configs: missing required source {}", cf.source);
            return 1;
        }
        if let Err(err) = copy_entry(
            src,
            dst,
            cf.owner.as_deref(),
            cf.perm.as_deref(),
            &users,
            &groups,
        ) {
            eprintln!("kolla_set_configs: {err}");
            return 1;
        }
    }

    for f in &cfg.files {
        let p = Path::new(&f.path);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if !p.exists() {
            let _ = fs::write(p, b"");
        }
        apply_owner_and_perm(p, f.owner.as_deref(), f.perm.as_deref(), &users, &groups);
    }

    for pm in &cfg.permissions {
        if let Some((dir_str, pat)) = pm.path.rsplit_once('/')
            && pat.contains('*')
        {
            let dir = Path::new(if dir_str.is_empty() { "/" } else { dir_str });
            let suffix = pat.trim_start_matches('*');
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if suffix.is_empty() || name.ends_with(suffix) {
                        if pm.recurse {
                            apply_recursive(
                                &ep,
                                pm.owner.as_deref(),
                                pm.perm.as_deref(),
                                &users,
                                &groups,
                            );
                        } else {
                            apply_owner_and_perm(
                                &ep,
                                pm.owner.as_deref(),
                                pm.perm.as_deref(),
                                &users,
                                &groups,
                            );
                        }
                    }
                }
            }
        } else {
            let p = Path::new(&pm.path);
            if p.exists() {
                if pm.recurse {
                    apply_recursive(p, pm.owner.as_deref(), pm.perm.as_deref(), &users, &groups);
                } else {
                    apply_owner_and_perm(
                        p,
                        pm.owner.as_deref(),
                        pm.perm.as_deref(),
                        &users,
                        &groups,
                    );
                }
            }
        }
    }

    run_copy_cacerts();
    0
}

fn run_healthcheck_curl(args: &[String]) -> i32 {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut insecure = false;
    let mut basic_auth: Option<(String, Option<String>)> = None;
    let mut url = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-k" || a == "--insecure" {
            insecure = true;
            i += 1;
        } else if (a == "-u" || a == "--user") && i + 1 < args.len() {
            let cred = &args[i + 1];
            if let Some((u, p)) = cred.split_once(':') {
                basic_auth = Some((u.to_string(), Some(p.to_string())));
            } else {
                basic_auth = Some((cred.clone(), None));
            }
            i += 2;
        } else if a.starts_with("http://") || a.starts_with("https://") {
            url = Some(a.clone());
            i += 1;
        } else {
            i += 1;
        }
    }
    let Some(target_url) = url else {
        eprintln!("healthcheck_curl: missing URL");
        return 1;
    };

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return 1;
    };

    rt.block_on(async move {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .danger_accept_invalid_certs(insecure);
        if !insecure
            && let Ok(pem) = fs::read(SYSTEM_CA_BUNDLE)
            && let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem)
        {
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let Ok(client) = builder.build() else {
            return 1;
        };
        let mut req = client.get(&target_url);
        if let Some((u, p)) = basic_auth {
            req = req.basic_auth(u, p);
        }
        match req.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if (200..400).contains(&code) { 0 } else { 1 }
            }
            Err(_) => 1,
        }
    })
}

fn run_healthcheck_listen(args: &[String]) -> i32 {
    let Some(last) = args.last() else {
        return 1;
    };
    let port_str = last.rsplit(':').next().unwrap_or(last.as_str()).trim();
    let Ok(port) = port_str.parse::<u16>() else {
        return 1;
    };
    let needle = format!(":{port:04X}");
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(raw) = fs::read_to_string(proc_file) {
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[1].ends_with(&needle) && cols[3] == "0A" {
                    return 0;
                }
            }
        }
    }
    1
}

fn run_healthcheck_port(args: &[String]) -> i32 {
    let Some(last) = args.last() else {
        return 1;
    };
    let port_str = last.rsplit(':').next().unwrap_or(last.as_str()).trim();
    let Ok(port) = port_str.parse::<u16>() else {
        return 1;
    };
    let needle = format!(":{port:04X}");
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(raw) = fs::read_to_string(proc_file) {
            for line in raw.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4
                    && ((cols[2].ends_with(&needle) && cols[3] == "01")
                        || (cols[1].ends_with(&needle) && cols[3] == "0A"))
                {
                    return 0;
                }
            }
        }
    }
    // Fallback for periodic/transient JSON-RPC & pooled workers between ticks:
    // confirm the target daemon process is alive in /proc.
    if args.len() >= 2 {
        let proc_hint = args[0].trim();
        let stem = proc_hint.trim_end_matches('s');
        if !stem.is_empty()
            && let Ok(entries) = fs::read_dir("/proc")
        {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.chars().all(|c| c.is_ascii_digit())
                    && let Ok(cmd) = fs::read(entry.path().join("cmdline"))
                {
                    let cmd_str = String::from_utf8_lossy(&cmd);
                    if !cmd_str.contains("healthcheck_")
                        && (cmd_str.contains(proc_hint) || cmd_str.contains(stem))
                    {
                        return 0;
                    }
                }
            }
        }
    }
    1
}

fn resolve_binary_path(cmd: &str) -> String {
    if cmd.contains('/') {
        return cmd.to_string();
    }
    for dir in ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let candidate = format!("{dir}/{cmd}");
        if Path::new(&candidate).exists() {
            return candidate;
        }
    }
    cmd.to_string()
}

fn exec_replace(prog: &str, args: &[String]) -> ! {
    let resolved = resolve_binary_path(prog);
    let c_prog = CString::new(resolved.as_bytes()).unwrap_or_else(|_| exit(127));
    let mut c_args: Vec<CString> = Vec::with_capacity(args.len() + 1);
    c_args.push(c_prog.clone());
    for a in args {
        if let Ok(ca) = CString::new(a.as_bytes()) {
            c_args.push(ca);
        }
    }
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe {
        libc::execvp(c_prog.as_ptr(), ptrs.as_ptr());
    }
    eprintln!("kolla-init: failed to exec {resolved}");
    exit(127);
}

fn drop_privileges_to(user: &str) {
    if unsafe { libc::geteuid() } != 0 || user == "root" || user.is_empty() {
        return;
    }
    let (users, _) = parse_passwd_map();
    if let Some((uid, gid)) = users.get(user).copied() {
        if uid == 0 {
            return;
        }
        unsafe {
            let _ = libc::setgroups(1, &gid);
            if libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                eprintln!("kolla-init: failed to drop privileges to {user} ({uid}:{gid})");
                exit(1);
            }
        }
    }
}

fn detect_default_service_user() -> Option<String> {
    let (users, _) = parse_passwd_map();
    users
        .into_iter()
        .find(|(name, (uid, _))| {
            *uid >= 40000 && name != "kolla" && name != "fluentd" && name != "nobody"
        })
        .map(|(name, _)| name)
}

fn parse_uwsgi_ini_env(uwsgi_path: &Path, env_prefix: &str) -> Option<String> {
    let raw = fs::read_to_string(uwsgi_path).ok()?;
    let mut uid = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "http" | "http-socket" if !val.is_empty() => unsafe {
                    std::env::set_var(format!("{env_prefix}_BIND_ADDR"), val);
                },
                "https" if !val.is_empty() => {
                    let parts: Vec<&str> = val.split(',').map(str::trim).collect();
                    if let Some(addr) = parts.first().copied().filter(|s| !s.is_empty()) {
                        unsafe {
                            std::env::set_var(format!("{env_prefix}_BIND_ADDR"), addr);
                        }
                    }
                    if let Some(cert) = parts.get(1).copied().filter(|s| !s.is_empty()) {
                        unsafe {
                            std::env::set_var(format!("{env_prefix}_TLS_CERT_FILE"), cert);
                        }
                    }
                    if let Some(keyf) = parts.get(2).copied().filter(|s| !s.is_empty()) {
                        unsafe {
                            std::env::set_var(format!("{env_prefix}_TLS_KEY_FILE"), keyf);
                        }
                    }
                }
                "uid" if !val.is_empty() => {
                    uid = Some(val.to_string());
                }
                _ => {}
            }
        }
    }
    uid
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '\\' if !in_single => {
                if let Some(nxt) = chars.next() {
                    cur.push(nxt);
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn split_and_chain(script: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let bytes = script.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = script[i..].chars().next().unwrap_or(' ');
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            i += 1;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            i += 1;
        } else if !in_single && !in_double && script[i..].starts_with("&&") {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                cmds.push(trimmed);
            }
            cur.clear();
            i += 2;
        } else {
            cur.push(ch);
            i += ch.len_utf8();
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        cmds.push(trimmed);
    }
    cmds
}

fn run_single_command(words: &[String]) -> i32 {
    if words.is_empty() {
        return 0;
    }
    let mut idx = 0;
    let mut target_user: Option<String> = None;
    if words[idx].ends_with("sudo") {
        idx += 1;
        while idx < words.len() {
            match words[idx].as_str() {
                "-E" | "-H" | "-n" => idx += 1,
                "-u" if idx + 1 < words.len() => {
                    target_user = Some(words[idx + 1].clone());
                    idx += 2;
                }
                "--" => {
                    idx += 1;
                    break;
                }
                s if s.starts_with('-') => idx += 1,
                _ => break,
            }
        }
        if idx >= words.len() {
            return 0;
        }
    }
    let prog = Path::new(&words[idx])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&words[idx]);
    let rest = &words[idx + 1..];
    match prog {
        "true" => 0,
        "false" => 1,
        "kolla_set_configs" => run_set_configs(rest.iter().any(|a| a == "--check")),
        "kolla_copy_cacerts" => {
            run_copy_cacerts();
            0
        }
        "healthcheck_curl" => run_healthcheck_curl(rest),
        "healthcheck_port" => run_healthcheck_port(rest),
        "healthcheck_listen" => run_healthcheck_listen(rest),
        _ => {
            let resolved = resolve_binary_path(&words[idx]);
            let mut cmd = Command::new(&resolved);
            cmd.args(rest);
            if let Some(u) = target_user
                && unsafe { libc::geteuid() } == 0
            {
                let (users, _) = parse_passwd_map();
                if let Some((uid, gid)) = users.get(&u).copied() {
                    use std::os::unix::process::CommandExt;
                    cmd.uid(uid).gid(gid);
                }
            }
            match cmd.status() {
                Ok(st) => st.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("kolla-init: failed to execute {resolved}: {e}");
                    127
                }
            }
        }
    }
}

fn run_shell(args: &[String]) -> i32 {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-c" && i + 1 < args.len() {
            for sub in split_and_chain(&args[i + 1]) {
                let words = split_shell_words(&sub);
                let rc = run_single_command(&words);
                if rc != 0 {
                    return rc;
                }
            }
            return 0;
        }
        i += 1;
    }
    0
}

fn run_bootstrap_for_service() -> i32 {
    let candidates: &[(&str, &[&str])] = &[
        (
            "/usr/local/bin/placement-rs-manage",
            &["--config", "/etc/placement/placement.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/keystone-rs-manage",
            &["--config", "/etc/keystone/keystone.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/glance-rs-manage",
            &["--config", "/etc/glance/glance-api.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/cinder-rs-manage",
            &["--config", "/etc/cinder/cinder.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/neutron-rs-manage",
            &["--config", "/etc/neutron/neutron.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/nova-rs-manage",
            &["--config", "/etc/nova/nova.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/octavia-rs-manage",
            &["--config", "/etc/octavia/octavia.conf", "db-sync"],
        ),
        (
            "/usr/local/bin/masakari-rs-manage",
            &["--config", "/etc/masakari/masakari.conf", "db-sync"],
        ),
    ];
    for (bin, args) in candidates {
        if Path::new(bin).exists() {
            return match Command::new(bin).args(*args).status() {
                Ok(st) => st.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("kolla_start bootstrap failed ({bin}): {e}");
                    1
                }
            };
        }
    }
    eprintln!("kolla_start: no *-rs-manage binary found for KOLLA_BOOTSTRAP");
    1
}

/// Translate a Kolla `config.json` `"command"` string into `(rust_binary, args, keep_root, user_override)`.
fn map_kolla_command(raw_cmd: &str) -> (String, Vec<String>, bool, Option<String>) {
    let words = split_shell_words(raw_cmd);
    let first = words.first().map(String::as_str).unwrap_or("");
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);

    // Extract all `--config-file <path>` pairs if present.
    let mut cfg_files = Vec::new();
    let mut i = 1;
    while i < words.len() {
        if (words[i] == "--config-file" || words[i] == "--config") && i + 1 < words.len() {
            cfg_files.push(words[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    if base == "keystone-startup.sh" {
        let fernet_zero = Path::new("/etc/keystone/fernet-keys/0");
        for _ in 0..36 {
            if fernet_zero.exists() {
                break;
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        let uid = parse_uwsgi_ini_env(Path::new("/etc/keystone/keystone-api-uwsgi.ini"), "KEYSTONE");
        return (
            "/usr/local/bin/keystone-rs".to_string(),
            vec!["--config".into(), "/etc/keystone/keystone.conf".into()],
            false,
            uid.or_else(|| Some("keystone".into())),
        );
    }

    if base == "uwsgi" {
        let ini = words.get(1).map(String::as_str).unwrap_or("");
        if ini.contains("placement") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "PLACEMENT");
            return (
                "/usr/local/bin/placement-rs".into(),
                vec!["--config".into(), "/etc/placement/placement.conf".into()],
                false,
                uid.or_else(|| Some("placement".into())),
            );
        }
        if ini.contains("keystone") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "KEYSTONE");
            return (
                "/usr/local/bin/keystone-rs".into(),
                vec!["--config".into(), "/etc/keystone/keystone.conf".into()],
                false,
                uid.or_else(|| Some("keystone".into())),
            );
        }
        if ini.contains("glance") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "GLANCE");
            return (
                "/usr/local/bin/glance-rs".into(),
                vec!["--config".into(), "/etc/glance/glance-api.conf".into()],
                false,
                uid.or_else(|| Some("glance".into())),
            );
        }
        if ini.contains("cinder") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "CINDER");
            return (
                "/usr/local/bin/cinder-rs".into(),
                vec!["--config".into(), "/etc/cinder/cinder.conf".into()],
                false,
                uid.or_else(|| Some("cinder".into())),
            );
        }
        if ini.contains("neutron") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "NEUTRON");
            return (
                "/usr/local/bin/neutron-rs".into(),
                vec![
                    "--config".into(),
                    "/etc/neutron/neutron.conf".into(),
                    "--config".into(),
                    "/etc/neutron/plugins/ml2/ml2_conf.ini".into(),
                ],
                false,
                uid.or_else(|| Some("neutron".into())),
            );
        }
        if ini.contains("nova-metadata") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "NOVA_METADATA");
            unsafe {
                std::env::set_var("NOVA_METADATA_ONLY", "1");
            }
            return (
                "/usr/local/bin/nova-rs".into(),
                vec!["--config".into(), "/etc/nova/nova.conf".into()],
                false,
                uid.or_else(|| Some("nova".into())),
            );
        }
        if ini.contains("nova") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "NOVA");
            return (
                "/usr/local/bin/nova-rs".into(),
                vec!["--config".into(), "/etc/nova/nova.conf".into()],
                false,
                uid.or_else(|| Some("nova".into())),
            );
        }
        if ini.contains("octavia") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "OCTAVIA");
            return (
                "/usr/local/bin/octavia-api".into(),
                vec!["--config".into(), "/etc/octavia/octavia.conf".into()],
                false,
                uid.or_else(|| Some("octavia".into())),
            );
        }
        if ini.contains("masakari") {
            let uid = parse_uwsgi_ini_env(Path::new(ini), "MASAKARI");
            return (
                "/usr/local/bin/masakari-rs".into(),
                vec!["--config".into(), "/etc/masakari/masakari.conf".into()],
                false,
                uid.or_else(|| Some("masakari".into())),
            );
        }
    }

    let mut std_cfg_args = Vec::new();
    for cf in &cfg_files {
        std_cfg_args.push("--config".to_string());
        std_cfg_args.push(cf.clone());
    }

    match base {
        "cinder-scheduler" => (
            "/usr/local/bin/cinder-scheduler-rs".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/cinder/cinder.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("cinder".into()),
        ),
        "cinder-volume" => (
            "/usr/local/bin/cinder-volume-rs".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/cinder/cinder.conf".into()]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        "cinder-backup" => (
            "/usr/local/bin/cinder-backup-rs".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/cinder/cinder.conf".into()]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        "neutron-rpc-server" => (
            "/usr/local/bin/neutron-rpc-server-rs".into(),
            std_cfg_args,
            false,
            Some("neutron".into()),
        ),
        "neutron-ovn-maintenance-worker" => (
            "/usr/local/bin/neutron-ovn-maintenance-worker-rs".into(),
            std_cfg_args,
            false,
            Some("neutron".into()),
        ),
        "neutron-periodic-workers" => (
            "/usr/local/bin/neutron-periodic-worker-rs".into(),
            std_cfg_args,
            false,
            Some("neutron".into()),
        ),
        "neutron-ovn-metadata-agent" => (
            "/usr/local/bin/neutron-ovn-metadata-agent-rs".into(),
            std_cfg_args,
            true,
            None,
        ),
        "neutron-ovn-vpn-agent" => (
            "/usr/local/bin/neutron-ovn-vpn-agent-rs".into(),
            std_cfg_args,
            true,
            None,
        ),
        "nova-scheduler" => (
            "/usr/local/bin/nova-scheduler-rs".into(),
            vec!["--config".into(), "/etc/nova/nova.conf".into()],
            false,
            Some("nova".into()),
        ),
        "nova-conductor" => (
            "/usr/local/bin/nova-conductor-rs".into(),
            vec!["--config".into(), "/etc/nova/nova.conf".into()],
            false,
            Some("nova".into()),
        ),
        "nova-novncproxy" => (
            "/usr/local/bin/nova-novncproxy-rs".into(),
            vec!["--config".into(), "/etc/nova/nova.conf".into()],
            false,
            Some("nova".into()),
        ),
        "nova-serialproxy" => (
            "/usr/local/bin/nova-serialproxy-rs".into(),
            vec!["--config".into(), "/etc/nova/nova.conf".into()],
            false,
            Some("nova".into()),
        ),
        "nova-compute" => (
            "/usr/local/bin/nova-compute-rs".into(),
            vec!["--config".into(), "/etc/nova/nova.conf".into()],
            true,
            None,
        ),
        "octavia-worker" => (
            "/usr/local/bin/octavia-worker".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/octavia/octavia.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("octavia".into()),
        ),
        "octavia-health-manager" => (
            "/usr/local/bin/octavia-health-manager".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/octavia/octavia.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("octavia".into()),
        ),
        "octavia-housekeeping" => (
            "/usr/local/bin/octavia-housekeeping".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/octavia/octavia.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("octavia".into()),
        ),
        "octavia-driver-agent" => (
            "/usr/local/bin/octavia-driver-agent".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/octavia/octavia.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("octavia".into()),
        ),
        "masakari-engine" => (
            "/usr/local/bin/masakari-engine-rs".into(),
            if std_cfg_args.is_empty() {
                vec!["--config".into(), "/etc/masakari/masakari.conf".into()]
            } else {
                std_cfg_args
            },
            false,
            Some("masakari".into()),
        ),
        "masakari-hostmonitor" => (
            "/usr/local/bin/masakari-hostmonitor-rs".into(),
            if std_cfg_args.is_empty() {
                vec![
                    "--config".into(),
                    "/etc/masakari-monitors/masakari-monitors.conf".into(),
                ]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        "masakari-instancemonitor" => (
            "/usr/local/bin/masakari-instancemonitor-rs".into(),
            if std_cfg_args.is_empty() {
                vec![
                    "--config".into(),
                    "/etc/masakari-monitors/masakari-monitors.conf".into(),
                ]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        "masakari-processmonitor" => (
            "/usr/local/bin/masakari-processmonitor-rs".into(),
            if std_cfg_args.is_empty() {
                vec![
                    "--config".into(),
                    "/etc/masakari-monitors/masakari-monitors.conf".into(),
                ]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        "masakari-introspectiveinstancemonitor" => (
            "/usr/local/bin/masakari-introspectiveinstancemonitor-rs".into(),
            if std_cfg_args.is_empty() {
                vec![
                    "--config".into(),
                    "/etc/masakari-monitors/masakari-monitors.conf".into(),
                ]
            } else {
                std_cfg_args
            },
            true,
            None,
        ),
        _ => (
            first.to_string(),
            words.into_iter().skip(1).collect(),
            false,
            None,
        ),
    }
}

fn run_kolla_start(args: &[String]) -> ! {
    let cfg_path = config_json_path();
    if let Some(first_arg) = args.first() {
        let first_base = Path::new(first_arg)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(first_arg.as_str());
        match first_base {
            "sh" | "bash" => exit(run_shell(&args[1..])),
            "sudo" => exit(run_single_command(args)),
            "kolla_set_configs" => exit(run_set_configs(args[1..].iter().any(|a| a == "--check"))),
            "kolla_copy_cacerts" => {
                run_copy_cacerts();
                exit(0);
            }
            "healthcheck_curl" => exit(run_healthcheck_curl(&args[1..])),
            "healthcheck_port" => exit(run_healthcheck_port(&args[1..])),
            "healthcheck_listen" => exit(run_healthcheck_listen(&args[1..])),
            b if b.ends_with("-manage") || b.ends_with("-status") => {
                if cfg_path.exists() && unsafe { libc::geteuid() } == 0 {
                    let rc = run_set_configs(false);
                    if rc != 0 {
                        exit(rc);
                    }
                }
                exit(run_single_command(args));
            }
            _ => {}
        }
    }
    if cfg_path.exists() {
        if unsafe { libc::geteuid() } == 0 {
            let rc = run_set_configs(false);
            if rc != 0 {
                exit(rc);
            }
        }
        if std::env::var_os("KOLLA_UPGRADE_CHECK").is_some() {
            exit(0);
        }
        if std::env::var_os("KOLLA_BOOTSTRAP").is_some()
            || std::env::var_os("KOLLA_UPGRADE").is_some()
        {
            exit(run_bootstrap_for_service());
        }
        let raw = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
            eprintln!("kolla_start: failed to read {}: {e}", cfg_path.display());
            exit(1);
        });
        let parsed: KollaConfigJson = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("kolla_start: invalid JSON {}: {e}", cfg_path.display());
            exit(1);
        });
        let (bin, mapped_args, keep_root, user_override) = map_kolla_command(&parsed.command);
        if !keep_root && std::env::var_os("KOLLA_KEEP_ROOT").is_none() {
            if let Some(u) = user_override.or_else(detect_default_service_user) {
                drop_privileges_to(&u);
            }
        }
        exec_replace(&bin, &mapped_args);
    }

    // Direct container execution mode (no /var/lib/kolla/config_files/config.json):
    // e.g. `CMD ["/usr/local/bin/placement-rs", "--config", "/etc/placement/placement.conf"]`
    // OR legacy `podman run <image> --config /etc/placement/placement.conf`.
    if args.is_empty() {
        eprintln!("kolla_start: no config.json and no fallback command arguments provided");
        exit(1);
    }
    let (target_bin, target_args): (String, Vec<String>) = if args[0].starts_with('-') {
        let default_bins = [
            "/usr/local/bin/placement-rs",
            "/usr/local/bin/keystone-rs",
            "/usr/local/bin/glance-rs",
            "/usr/local/bin/cinder-rs",
            "/usr/local/bin/cinder-scheduler-rs",
            "/usr/local/bin/cinder-volume-rs",
            "/usr/local/bin/cinder-backup-rs",
            "/usr/local/bin/neutron-rs",
            "/usr/local/bin/neutron-rpc-server-rs",
            "/usr/local/bin/neutron-ovn-maintenance-worker-rs",
            "/usr/local/bin/neutron-periodic-worker-rs",
            "/usr/local/bin/neutron-ovn-metadata-agent-rs",
            "/usr/local/bin/neutron-ovn-vpn-agent-rs",
            "/usr/local/bin/nova-rs",
            "/usr/local/bin/nova-scheduler-rs",
            "/usr/local/bin/nova-conductor-rs",
            "/usr/local/bin/nova-novncproxy-rs",
            "/usr/local/bin/nova-serialproxy-rs",
            "/usr/local/bin/nova-compute-rs",
            "/usr/local/bin/octavia-api",
            "/usr/local/bin/octavia-worker",
            "/usr/local/bin/octavia-health-manager",
            "/usr/local/bin/octavia-housekeeping",
            "/usr/local/bin/octavia-driver-agent",
            "/usr/local/bin/masakari-rs",
            "/usr/local/bin/masakari-engine-rs",
            "/usr/local/bin/masakari-hostmonitor-rs",
            "/usr/local/bin/masakari-instancemonitor-rs",
        ];
        let found = default_bins
            .into_iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or_else(|| {
                eprintln!("kolla_start: no default binary found in /usr/local/bin");
                exit(127);
            });
        (found.to_string(), args.to_vec())
    } else {
        (args[0].clone(), args[1..].to_vec())
    };

    let base_name = Path::new(&target_bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let keep_root = matches!(
        base_name,
        "cinder-volume-rs"
            | "cinder-backup-rs"
            | "nova-compute-rs"
            | "neutron-ovn-metadata-agent-rs"
            | "neutron-ovn-vpn-agent-rs"
            | "masakari-hostmonitor-rs"
            | "masakari-instancemonitor-rs"
    ) || std::env::var_os("KOLLA_KEEP_ROOT").is_some();

    if !keep_root && let Some(u) = detect_default_service_user() {
        drop_privileges_to(&u);
    }
    exec_replace(&target_bin, &target_args);
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let argv0 = raw_args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("kolla_start");
    let rest = if raw_args.len() > 1 {
        &raw_args[1..]
    } else {
        &[]
    };

    match argv0 {
        "kolla_set_configs" => exit(run_set_configs(rest.iter().any(|a| a == "--check"))),
        "kolla_copy_cacerts" => {
            run_copy_cacerts();
            exit(0);
        }
        "healthcheck_curl" => exit(run_healthcheck_curl(rest)),
        "healthcheck_port" => exit(run_healthcheck_port(rest)),
        "healthcheck_listen" => exit(run_healthcheck_listen(rest)),
        "sh" | "bash" => exit(run_shell(rest)),
        "sudo" => {
            let mut full = vec!["sudo".to_string()];
            full.extend_from_slice(rest);
            exit(run_single_command(&full));
        }
        "dumb-init" => {
            // Strip `--single-child` / `--` and dispatch remaining command
            let mut idx = 0;
            while idx < rest.len() {
                if rest[idx] == "--" {
                    idx += 1;
                    break;
                } else if rest[idx].starts_with('-') {
                    idx += 1;
                } else {
                    break;
                }
            }
            if idx >= rest.len() || rest[idx].ends_with("kolla_start") {
                let tail = if idx + 1 < rest.len() {
                    &rest[idx + 1..]
                } else {
                    &[]
                };
                run_kolla_start(tail);
            }
            exec_replace(&rest[idx], &rest[idx + 1..]);
        }
        _ => run_kolla_start(rest),
    }
}
