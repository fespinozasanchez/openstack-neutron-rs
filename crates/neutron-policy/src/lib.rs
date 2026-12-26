use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("Policy disallowed action '{action}'")]
    Forbidden { action: String },
    #[error("Failed to read policy file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Invalid policy file syntax on line {line}: {message}")]
    Parse { line: usize, message: String },
}

#[derive(Debug, Clone, Default)]
pub struct PolicyContext {
    pub user_id: String,
    pub project_id: Option<String>,
    pub domain_id: Option<String>,
    pub roles: Vec<String>,
    pub system_scope: Option<String>,
}

impl PolicyContext {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
    }

    pub fn is_admin(&self) -> bool {
        self.has_role("admin")
    }

    pub fn is_service(&self) -> bool {
        self.has_role("service")
    }

    pub fn is_member(&self) -> bool {
        self.is_admin() || self.has_role("member") || self.has_role("manager")
    }

    pub fn is_reader(&self) -> bool {
        self.is_member() || self.has_role("reader")
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicyTarget {
    attrs: HashMap<String, String>,
}

impl PolicyTarget {
    pub fn with(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.attrs.insert(k.into(), v.into());
        self
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.attrs.get(k).map(String::as_str)
    }
}

/// Neutron `2026.2` `oslo.policy` RBAC enforcer.
#[derive(Debug, Clone)]
pub struct PolicyEnforcer {
    rules: HashMap<String, String>,
}

impl Default for PolicyEnforcer {
    fn default() -> Self {
        let mut r = HashMap::new();
        // Admin-only operations
        for act in [
            "get_agent",
            "update_agent",
            "delete_agent",
            "update_quota",
            "delete_quota",
            "create_flavor",
            "update_flavor",
            "delete_flavor",
            "create_service_profile",
            "update_service_profile",
            "delete_service_profile",
            "create_segment",
            "get_segment",
            "update_segment",
            "delete_segment",
            "get_network_ip_availability",
            "get_network_segment_range",
            "create_network_segment_range",
            "update_network_segment_range",
            "delete_network_segment_range",
            "get_bgp_speaker",
            "create_bgp_speaker",
            "update_bgp_speaker",
            "delete_bgp_speaker",
            "add_bgp_peer",
            "remove_bgp_peer",
            "add_gateway_network",
            "remove_gateway_network",
            "get_bgp_peer",
            "create_bgp_peer",
            "update_bgp_peer",
            "delete_bgp_peer",
            "create_metering_label",
            "delete_metering_label",
            "create_metering_label_rule",
            "delete_metering_label_rule",
            "create_default_security_group_rule",
            "delete_default_security_group_rule",
            "create_network:provider:network_type",
            "create_network:router:external",
            "update_network:router:external",
            "create_port:binding:host_id",
            "update_port:binding:host_id",
            "create_port_binding",
            "delete_port_binding",
            "activate_port_binding",
            "create_dhcp-network",
            "delete_dhcp-network",
            "create_l3-router",
            "delete_l3-router",
        ] {
            r.insert(act.into(), "admin_or_service".into());
        }
        // Member or owner operations
        for act in [
            "create_network",
            "update_network",
            "delete_network",
            "create_subnet",
            "update_subnet",
            "delete_subnet",
            "create_subnetpool",
            "update_subnetpool",
            "delete_subnetpool",
            "onboard_network_subnets",
            "create_port",
            "update_port",
            "delete_port",
            "create_security_group",
            "update_security_group",
            "delete_security_group",
            "create_security_group_rule",
            "delete_security_group_rule",
            "create_router",
            "update_router",
            "delete_router",
            "add_router_interface",
            "remove_router_interface",
            "create_floatingip",
            "update_floatingip",
            "delete_floatingip",
            "create_floatingip_port_forwarding",
            "update_floatingip_port_forwarding",
            "delete_floatingip_port_forwarding",
            "create_qos_policy",
            "update_qos_policy",
            "delete_qos_policy",
            "create_trunk",
            "update_trunk",
            "delete_trunk",
            "create_rbac_policy",
            "update_rbac_policy",
            "delete_rbac_policy",
            "create_address_group",
            "update_address_group",
            "delete_address_group",
            "create_address_scope",
            "update_address_scope",
            "delete_address_scope",
            "create_vpnservice",
            "update_vpnservice",
            "delete_vpnservice",
            "create_ikepolicy",
            "update_ikepolicy",
            "delete_ikepolicy",
            "create_ipsecpolicy",
            "update_ipsecpolicy",
            "delete_ipsecpolicy",
            "create_ipsec_site_connection",
            "update_ipsec_site_connection",
            "delete_ipsec_site_connection",
            "create_endpoint_group",
            "update_endpoint_group",
            "delete_endpoint_group",
            "create_local_ip",
            "update_local_ip",
            "delete_local_ip",
            "create_local_ip_association",
            "delete_local_ip_association",
            "create_ndp_proxy",
            "update_ndp_proxy",
            "delete_ndp_proxy",
            "create_conntrack_helper",
            "update_conntrack_helper",
            "delete_conntrack_helper",
            "create_log",
            "update_log",
            "delete_log",
            "create_firewall_group",
            "update_firewall_group",
            "delete_firewall_group",
            "create_firewall_policy",
            "update_firewall_policy",
            "delete_firewall_policy",
            "create_firewall_rule",
            "update_firewall_rule",
            "delete_firewall_rule",
            "delete_auto_allocated_topology",
            "update_tag",
            "delete_tag",
        ] {
            r.insert(act.into(), "admin_or_member".into());
        }
        Self { rules: r }
    }
}

impl PolicyEnforcer {
    /// Loads RBAC rule overrides from an `oslo.policy` YAML (or JSON) policy file,
    /// overlaying them on top of Neutron `2026.2` defaults.
    pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Self, PolicyError> {
        let p = path.as_ref();
        let content = std::fs::read_to_string(p).map_err(|e| PolicyError::Io {
            path: p.display().to_string(),
            source: e,
        })?;
        Self::from_yaml_str(&content)
    }

    /// Parses `oslo.policy` YAML (`key: value` lines, comments, single/double quotes)
    /// and overlays the rules onto `Self::default()`.
    pub fn from_yaml_str(content: &str) -> Result<Self, PolicyError> {
        let mut enforcer = Self::default();
        let trimmed = content.trim();
        if trimmed.is_empty() || trimmed == "{}" || trimmed == "---" {
            return Ok(enforcer);
        }
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = strip_yaml_comment(raw_line).trim();
            if stripped.is_empty()
                || stripped == "---"
                || stripped == "..."
                || stripped == "{"
                || stripped == "}"
            {
                continue;
            }
            let cleaned = stripped.strip_suffix(',').unwrap_or(stripped).trim();
            let Some((raw_key, raw_val)) = split_yaml_kv(cleaned) else {
                return Err(PolicyError::Parse {
                    line: line_no,
                    message: format!("expected 'rule: expression', got '{cleaned}'"),
                });
            };
            let key = unquote_yaml(raw_key.trim());
            if key.is_empty() {
                return Err(PolicyError::Parse {
                    line: line_no,
                    message: "empty rule name".into(),
                });
            }
            let val = unquote_yaml(raw_val.trim());
            enforcer.rules.insert(key, val);
        }
        Ok(enforcer)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn rule(&self, action: &str) -> Option<&str> {
        self.rules.get(action).map(String::as_str)
    }

    pub fn enforce(
        &self,
        action: &str,
        ctx: &PolicyContext,
        target: &PolicyTarget,
    ) -> Result<(), PolicyError> {
        let rule = self
            .rules
            .get(action)
            .map(String::as_str)
            .unwrap_or("admin_or_reader");
        // Fail closed: `None` (cycle/depth limit, unknown check, malformed expression) denies access.
        if self.eval_expr(rule, ctx, target, 0) == Some(true) {
            Ok(())
        } else {
            Err(PolicyError::Forbidden {
                action: action.to_string(),
            })
        }
    }

    fn eval_expr(
        &self,
        expr: &str,
        ctx: &PolicyContext,
        target: &PolicyTarget,
        depth: u8,
    ) -> Option<bool> {
        if depth > 16 {
            return None;
        }
        let e = expr.trim();
        if e.is_empty() || e == "@" {
            return Some(true);
        }
        if e == "!" {
            return Some(false);
        }
        // Handle `or` at lowest precedence (outside parentheses) using 3-valued Kleene logic
        // so an error/cycle/depth-limit operand (`None`) never flips to `true` under `not`.
        if let Some(parts) = split_logical_op(e, "or") {
            let mut has_none = false;
            for p in parts {
                match self.eval_expr(p, ctx, target, depth + 1) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => has_none = true,
                }
            }
            return if has_none { None } else { Some(false) };
        }
        // Handle `and` at higher precedence using 3-valued Kleene logic.
        if let Some(parts) = split_logical_op(e, "and") {
            let mut has_none = false;
            for p in parts {
                match self.eval_expr(p, ctx, target, depth + 1) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => has_none = true,
                }
            }
            return if has_none { None } else { Some(true) };
        }
        // Strip outer matching parentheses
        if let Some(inner) = strip_outer_parens(e) {
            return self.eval_expr(inner, ctx, target, depth + 1);
        }
        // Handle leading `not ` (propagates `None` rather than inverting failure into `true`).
        if let Some(rest) = e.strip_prefix("not ").or_else(|| e.strip_prefix("NOT ")) {
            return self.eval_expr(rest, ctx, target, depth + 1).map(|v| !v);
        }
        match e {
            "admin_only" => Some(ctx.is_admin()),
            "admin_or_service" => Some(ctx.is_admin() || ctx.is_service()),
            "admin_or_member" => {
                let owner_match = target
                    .get("project_id")
                    .map(|p| ctx.project_id.as_deref() == Some(p))
                    .unwrap_or(true);
                Some(ctx.is_admin() || ctx.is_service() || (ctx.is_member() && owner_match))
            }
            "admin_or_reader" => {
                let owner_match = target
                    .get("project_id")
                    .map(|p| ctx.project_id.as_deref() == Some(p))
                    .unwrap_or(true);
                Some(ctx.is_admin() || ctx.is_service() || (ctx.is_reader() && owner_match))
            }
            "system_admin" => Some(ctx.is_admin() && ctx.system_scope.as_deref() == Some("all")),
            _ => {
                if let Some(role) = e.strip_prefix("role:") {
                    let role = role.trim();
                    return if role.is_empty() {
                        None
                    } else {
                        Some(ctx.has_role(role))
                    };
                }
                if let Some(alias) = e.strip_prefix("rule:") {
                    let alias_name = alias.trim();
                    if let Some(alias_expr) = self.rules.get(alias_name) {
                        return self.eval_expr(alias_expr, ctx, target, depth + 1);
                    }
                    // Built-in oslo.policy rule aliases
                    return match alias_name {
                        "admin_only" | "context_is_admin" | "admin_required" => {
                            Some(ctx.is_admin())
                        }
                        "admin_or_service" | "service_role" => {
                            Some(ctx.is_admin() || ctx.is_service())
                        }
                        "admin_or_owner" | "admin_or_member" => {
                            let owner_match = target
                                .get("project_id")
                                .map(|p| ctx.project_id.as_deref() == Some(p))
                                .unwrap_or(true);
                            Some(
                                ctx.is_admin()
                                    || ctx.is_service()
                                    || (ctx.is_member() && owner_match),
                            )
                        }
                        "project_member" => {
                            let owner_match = target
                                .get("project_id")
                                .map(|p| ctx.project_id.as_deref() == Some(p))
                                .unwrap_or(true);
                            Some(ctx.is_member() && owner_match)
                        }
                        "admin_or_reader" => {
                            let owner_match = target
                                .get("project_id")
                                .map(|p| ctx.project_id.as_deref() == Some(p))
                                .unwrap_or(true);
                            Some(
                                ctx.is_admin()
                                    || ctx.is_service()
                                    || (ctx.is_reader() && owner_match),
                            )
                        }
                        "project_reader" => {
                            let owner_match = target
                                .get("project_id")
                                .map(|p| ctx.project_id.as_deref() == Some(p))
                                .unwrap_or(true);
                            Some(ctx.is_reader() && owner_match)
                        }
                        "owner" => Some(
                            target
                                .get("project_id")
                                .map(|p| ctx.project_id.as_deref() == Some(p))
                                .unwrap_or(false),
                        ),
                        "system_admin" => {
                            Some(ctx.is_admin() && ctx.system_scope.as_deref() == Some("all"))
                        }
                        _ => None,
                    };
                }
                if let Some(scope) = e.strip_prefix("system_scope:") {
                    let scope = scope.trim();
                    return if scope.is_empty() {
                        None
                    } else {
                        Some(ctx.system_scope.as_deref() == Some(scope))
                    };
                }
                if let Some((lhs, rhs)) = e.split_once(':') {
                    let l = lhs.trim();
                    let r = rhs.trim();
                    if l == "project_id" || l == "tenant_id" {
                        return if r == "%(project_id)s" {
                            Some(
                                target
                                    .get("project_id")
                                    .map(|p| ctx.project_id.as_deref() == Some(p))
                                    .unwrap_or(false),
                            )
                        } else {
                            None
                        };
                    }
                    if l == "user_id" {
                        return if r == "%(user_id)s" {
                            Some(
                                target
                                    .get("user_id")
                                    .map(|u| ctx.user_id == u)
                                    .unwrap_or(false),
                            )
                        } else {
                            None
                        };
                    }
                    if l == "field" {
                        // e.g. field:networks:router:external=True
                        return if let Some((res_attr, expected)) = r.split_once('=') {
                            let attr = res_attr
                                .split_once(':')
                                .map(|(_, a)| a)
                                .unwrap_or(res_attr);
                            Some(
                                target
                                    .get(attr)
                                    .map(|v| v.eq_ignore_ascii_case(expected.trim()))
                                    .unwrap_or(false),
                            )
                        } else {
                            None
                        };
                    }
                }
                None
            }
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                // In YAML, key:value separator requires whitespace or EOL after ':'
                let next = bytes.get(i + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                    return Some((&line[..i], &line[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else {
        s.to_string()
    }
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    if !(s.starts_with('(') && s.ends_with(')')) {
        return None;
    }
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && i < s.len() - 1 {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn split_logical_op<'a>(s: &'a str, op: &str) -> Option<Vec<&'a str>> {
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let op_len = op.len();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && i + op_len <= bytes.len() => {
                let slice = &s[i..i + op_len];
                if slice.eq_ignore_ascii_case(op) {
                    let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
                    let next_ok = i + op_len == bytes.len()
                        || bytes[i + op_len].is_ascii_whitespace()
                        || bytes[i + op_len] == b'(';
                    if prev_ok && next_ok {
                        parts.push(s[start..i].trim());
                        start = i + op_len;
                        i += op_len;
                        continue;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    if parts.is_empty() {
        None
    } else {
        parts.push(s[start..].trim());
        Some(parts)
    }
}
