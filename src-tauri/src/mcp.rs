//! Model Context Protocol (MCP) stdio JSON-RPC 2.0 server (`guardctl mcp`).
//!
//! Lets AI agents (Codex, Antigravity, Claude Code, Cursor) inspect and control
//! TunDeck cleanly over newline-delimited JSON-RPC on stdin/stdout.
//! Never logs or returns raw proxy credentials.

use crate::{
    core_rules,
    diagnose::diagnose,
    health, managed_core, profiles,
    rules::{self, DIRECT_DEFAULT},
    settings::{edit_settings, load_settings, CoreLogLevel, CoreMode, DnsMode, ProtectionBackend},
    status::{read_status, read_vpn_targets},
    traffic, Result,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

const PROTOCOL_VERSION: &str = "2024-11-05";

fn tool_definitions() -> Value {
    json!([
        {
            "name": "tundeck_status",
            "description": "Read TunDeck firewall/WFP kill-switch status, TUN adapter state, and managed Mihomo core status.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_doctor",
            "description": "Run the 9-point readiness diagnosis of the VPN core, proxy port, controller, TUN adapter, and routing mode.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_health_check",
            "description": "Run a real-world VPN connectivity check: external IP & country (TUN vs proxy), ChatGPT/OpenAI/Google/YouTube/GitHub/Discord/RU reachability with latency, Cloudflare POP, DNS & IPv6 leak test, and optional 2MB download speed test.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_speed": { "type": "boolean", "description": "Run optional 2MB Cloudflare speed test (adds ~1-4s)." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_settings_get",
            "description": "Get current TunDeck settings (core mode, adapter, ports, WFP/GroupPolicy backend, DNS mode, RU/LAN direct bypass, log level).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_settings_set",
            "description": "Update TunDeck settings. Connection fields require protection to be off; log_level can be changed anytime.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "core_mode": { "type": "string", "enum": ["managed_mihomo", "external_v2rayn"] },
                    "adapter": { "type": "string" },
                    "proxy_port": { "type": "integer", "minimum": 1, "maximum": 65529 },
                    "controller_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "protection_backend": { "type": "string", "enum": ["wfp", "group_policy"] },
                    "dns_mode": { "type": "string", "enum": ["clean_doh", "system"] },
                    "bypass_ru_direct": { "type": "boolean" },
                    "bypass_lan_direct": { "type": "boolean" },
                    "log_level": { "type": "string", "enum": ["silent", "error", "warning", "info", "debug"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_profiles_list",
            "description": "List sanitized VPN subscriptions and proxy nodes (credentials are never returned).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_profiles_select",
            "description": "Hot-switch the active VPN proxy node immediately by node_id or exact node name (no TUN restart).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "string", "description": "Node ID from tundeck_profiles_list." },
                    "name": { "type": "string", "description": "Exact node name if node_id is omitted." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_profiles_ping",
            "description": "Measure real HTTPS latency (ms) of a VPN node through the running Mihomo controller.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "string" }
                },
                "required": ["node_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_profiles_import",
            "description": "Import VPN keys/configs: subscription URL, share URIs (vless/vmess/trojan/ss/hy2/tuic), Clash YAML, Xray JSON, or local v2RayTun.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subscription_url": { "type": "string" },
                    "subscription_name": { "type": "string" },
                    "raw_text": { "type": "string", "description": "Share URIs, base64, Clash YAML, or Xray JSON." },
                    "from_v2raytun": { "type": "boolean", "description": "Import active subscriptions and nodes from local v2RayTun." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_rules_list",
            "description": "List saved split-routing rules, core sync state, and available VPN targets (PROXY, AUTO, or individual server names).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_rules_set",
            "description": "Add, update, or remove a split-routing rule (DOMAIN-SUFFIX, PROCESS-NAME, PROCESS-PATH -> DIRECT, PROXY, REJECT, or a specific server name) and hot-reload the running core.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["upsert", "remove", "set_mode"] },
                    "kind": { "type": "string", "enum": ["DOMAIN-SUFFIX", "PROCESS-NAME", "PROCESS-PATH"] },
                    "value": { "type": "string" },
                    "target": { "type": "string", "description": "DIRECT, PROXY, REJECT, or a node name." },
                    "vpn_only": { "type": "boolean", "description": "For action=set_mode: true = only matched rules via VPN, false = default via VPN." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_traffic_snapshot",
            "description": "Get live connections, direct-internet exit radar, ring-buffer direct-exit history, top processes by traffic, upload/download totals, and recent core errors/warnings.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tundeck_set_logging",
            "description": "Change Mihomo log level immediately on the fly (silent disables log overhead) and/or clear core.log or direct-exit history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "level": { "type": "string", "enum": ["silent", "error", "warning", "info", "debug"] },
                    "clear_log": { "type": "boolean" },
                    "clear_direct_history": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tundeck_close_connections",
            "description": "Close a single active connection by id, or close all active connections.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "all": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn parse_log_level(raw: &str) -> Result<CoreLogLevel> {
    match raw.trim().to_lowercase().as_str() {
        "silent" | "off" => Ok(CoreLogLevel::Silent),
        "error" => Ok(CoreLogLevel::Error),
        "warning" | "warn" => Ok(CoreLogLevel::Warning),
        "info" => Ok(CoreLogLevel::Info),
        "debug" => Ok(CoreLogLevel::Debug),
        _ => Err("Допустимые уровни: silent, error, warning, info, debug.".into()),
    }
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value> {
    match name {
        "tundeck_status" => Ok(json!({
            "protection": read_status()?,
            "managed_core": managed_core::status()?
        })),
        "tundeck_doctor" => Ok(serde_json::to_value(diagnose()?).map_err(|e| e.to_string())?),
        "tundeck_health_check" => {
            let include_speed = args
                .get("include_speed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let report = health::run_health_check(include_speed)?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "tundeck_settings_get" => serde_json::to_value(load_settings()?).map_err(|e| e.to_string()),
        "tundeck_settings_set" => {
            let updated = edit_settings(None, |mut s| {
                if let Some(m) = args.get("core_mode").and_then(Value::as_str) {
                    s.core_mode = if m == "managed_mihomo" {
                        CoreMode::ManagedMihomo
                    } else {
                        CoreMode::ExternalV2rayn
                    };
                }
                if let Some(a) = args.get("adapter").and_then(Value::as_str) {
                    s.adapter = a.to_owned();
                }
                if let Some(p) = args
                    .get("proxy_port")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                {
                    s.proxy_port = p;
                }
                if let Some(p) = args
                    .get("controller_port")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                {
                    s.controller_port = p;
                }
                if let Some(b) = args.get("protection_backend").and_then(Value::as_str) {
                    s.protection_backend = if b == "wfp" {
                        ProtectionBackend::Wfp
                    } else {
                        ProtectionBackend::GroupPolicy
                    };
                }
                if let Some(d) = args.get("dns_mode").and_then(Value::as_str) {
                    s.dns_mode = if d == "system" {
                        DnsMode::System
                    } else {
                        DnsMode::CleanDoh
                    };
                }
                if let Some(v) = args.get("bypass_ru_direct").and_then(Value::as_bool) {
                    s.bypass_ru_direct = v;
                }
                if let Some(v) = args.get("bypass_lan_direct").and_then(Value::as_bool) {
                    s.bypass_lan_direct = v;
                }
                if let Some(lvl) = args.get("log_level").and_then(Value::as_str) {
                    if let Ok(parsed) = parse_log_level(lvl) {
                        s.log_level = parsed;
                    }
                }
                s
            })?;
            let _ = managed_core::reload_runtime_config();
            serde_json::to_value(updated).map_err(|e| e.to_string())
        }
        "tundeck_profiles_list" => {
            serde_json::to_value(profiles::load_view()?).map_err(|e| e.to_string())
        }
        "tundeck_profiles_select" => {
            let id = if let Some(id) = args.get("node_id").and_then(Value::as_str) {
                id.to_owned()
            } else if let Some(node_name) = args.get("name").and_then(Value::as_str) {
                let view = profiles::load_view()?;
                view.nodes
                    .into_iter()
                    .find(|n| n.name.eq_ignore_ascii_case(node_name))
                    .map(|n| n.id)
                    .ok_or_else(|| format!("Узел «{node_name}» не найден."))?
            } else {
                return Err("Укажи node_id или name.".into());
            };
            let view = managed_core::switch_node(&id)?;
            Ok(json!({ "active_node_id": view.active_node_id, "node_count": view.nodes.len() }))
        }
        "tundeck_profiles_ping" => {
            let id = args
                .get("node_id")
                .and_then(Value::as_str)
                .ok_or("Требуется node_id.")?;
            let delay_ms = managed_core::test_node_delay(id)?;
            Ok(json!({ "node_id": id, "delay_ms": delay_ms }))
        }
        "tundeck_profiles_import" => {
            let (view, report) = if args.get("from_v2raytun").and_then(Value::as_bool) == Some(true)
            {
                profiles::import_from_v2raytun()?
            } else if let Some(url) = args.get("subscription_url").and_then(Value::as_str) {
                let sub_name = args
                    .get("subscription_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                profiles::add_subscription(sub_name, url.to_owned())?
            } else if let Some(raw) = args.get("raw_text").and_then(Value::as_str) {
                profiles::import_text(raw)?
            } else {
                return Err("Укажи subscription_url, raw_text или from_v2raytun: true.".into());
            };
            let _ = managed_core::reload_runtime_config();
            Ok(
                json!({ "report": report, "total_nodes": view.nodes.len(), "total_subscriptions": view.subscriptions.len() }),
            )
        }
        "tundeck_rules_list" => Ok(json!({
            "rules": rules::load_rules()?,
            "targets": read_vpn_targets().unwrap_or_default(),
            "core_state": core_rules::state().ok()
        })),
        "tundeck_rules_set" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or("Требуется action.")?;
            let saved = match action {
                "upsert" => {
                    let kind = args
                        .get("kind")
                        .and_then(Value::as_str)
                        .ok_or("Требуется kind.")?;
                    let value = args
                        .get("value")
                        .and_then(Value::as_str)
                        .ok_or("Требуется value.")?;
                    let target = args
                        .get("target")
                        .and_then(Value::as_str)
                        .unwrap_or("DIRECT");
                    let entry = format!("{},{},{}", kind.trim(), value.trim(), target.trim());
                    rules::edit_rules(None, None, |cur| rules::upsert_rule(cur, entry))?
                }
                "remove" => {
                    let kind = args
                        .get("kind")
                        .and_then(Value::as_str)
                        .ok_or("Требуется kind.")?;
                    let value = args
                        .get("value")
                        .and_then(Value::as_str)
                        .ok_or("Требуется value.")?;
                    let prefix = format!("{},{},", kind.trim(), value.trim()).to_lowercase();
                    rules::edit_rules(None, None, |mut cur| {
                        cur.retain(|r| !r.to_lowercase().starts_with(&prefix));
                        cur
                    })?
                }
                "set_mode" => {
                    let vpn_only = args
                        .get("vpn_only")
                        .and_then(Value::as_bool)
                        .ok_or("Требуется vpn_only (bool).")?;
                    rules::edit_rules(None, None, |mut cur| {
                        cur.retain(|r| r != DIRECT_DEFAULT);
                        if vpn_only {
                            cur.push(DIRECT_DEFAULT.into());
                        }
                        cur
                    })?
                }
                _ => return Err("Неизвестный action.".into()),
            };
            let reloaded = if load_settings()
                .map(|s| s.core_mode == CoreMode::ManagedMihomo)
                .unwrap_or(false)
            {
                managed_core::reload_runtime_config().unwrap_or(false)
            } else {
                core_rules::reload().is_ok()
            };
            Ok(json!({ "rules": saved, "reloaded": reloaded }))
        }
        "tundeck_traffic_snapshot" => {
            serde_json::to_value(traffic::snapshot()?).map_err(|e| e.to_string())
        }
        "tundeck_set_logging" => {
            let mut changed_level = None;
            if let Some(lvl_str) = args.get("level").and_then(Value::as_str) {
                let lvl = parse_log_level(lvl_str)?;
                managed_core::set_log_level(lvl)?;
                changed_level = Some(lvl);
            }
            if args.get("clear_log").and_then(Value::as_bool) == Some(true) {
                managed_core::clear_log()?;
            }
            if args.get("clear_direct_history").and_then(Value::as_bool) == Some(true) {
                traffic::clear_direct_history();
            }
            Ok(json!({ "ok": true, "log_level": changed_level }))
        }
        "tundeck_close_connections" => {
            if args.get("all").and_then(Value::as_bool) == Some(true) {
                traffic::close_all_connections()?;
                Ok(json!({ "closed": "all" }))
            } else if let Some(id) = args.get("id").and_then(Value::as_str) {
                traffic::close_connection(id)?;
                Ok(json!({ "closed": id }))
            } else {
                Err("Укажи id или all: true.".into())
            }
        }
        _ => Err(format!("Неизвестный инструмент MCP: {name}")),
    }
}

/// Process a single JSON-RPC 2.0 request line. Returns `None` for notifications.
pub(crate) fn handle_message(raw: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            }));
        }
    };
    let id = req.get("id").cloned();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // JSON-RPC notifications have no id
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "tundeck",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool(tool_name, arguments) {
                Ok(data) => {
                    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".into());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                }
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };
    Some(response)
}

/// Blocking stdio JSON-RPC loop for `guardctl mcp`.
pub(crate) fn run_stdio() -> i32 {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_message(trimmed) {
            if let Ok(serialized) = serde_json::to_string(&reply) {
                if writeln!(stdout, "{serialized}").is_err() || stdout.flush().is_err() {
                    break;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_tools_list() {
        let init = handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "tundeck");
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);

        let notif = handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(notif.is_none());

        let list = handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert!(tools.len() >= 14);
        assert!(tools.iter().any(|t| t["name"] == "tundeck_health_check"));
        assert!(tools.iter().any(|t| t["name"] == "tundeck_set_logging"));
    }

    #[test]
    fn mcp_unknown_tool_returns_is_error() {
        let resp = handle_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], true);
    }
}
