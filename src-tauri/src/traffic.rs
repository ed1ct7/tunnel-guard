//! Live traffic monitor: active Mihomo connections, direct-internet exit radar,
//! persistent ring-buffer history of transient direct exits, top-process
//! bandwidth stats, connection termination, and structured error/warning logs.

use crate::{
    http, managed_core,
    settings::{load_settings, CoreLogLevel},
    status::now_ms,
    Result,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{Read, Seek, SeekFrom},
    sync::Mutex,
};

const MAX_LOG_READ_BYTES: u64 = 128 * 1024;
const MAX_DIRECT_HISTORY: usize = 150;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ConnectionRouteKind {
    Direct,
    Proxy,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveConnection {
    pub id: String,
    pub process: String,
    pub process_path: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub route_kind: ConnectionRouteKind,
    /// True when this is a DIRECT connection to a public (non-LAN) destination.
    pub direct_internet: bool,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirectExitRecord {
    pub key: String,
    pub process: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub rule: String,
    pub hits: u32,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProcessTraffic {
    pub process: String,
    pub connections: usize,
    pub direct_count: usize,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LogLevel {
    Error,
    Warn,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CoreLogEntry {
    pub level: LogLevel,
    pub time: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrafficSnapshot {
    pub controller_reachable: bool,
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<LiveConnection>,
    pub direct_internet_count: usize,
    pub proxy_count: usize,
    pub reject_count: usize,
    pub direct_history: Vec<DirectExitRecord>,
    pub top_processes: Vec<ProcessTraffic>,
    pub logs: Vec<CoreLogEntry>,
    pub error_count: usize,
    pub warn_count: usize,
    pub log_level: CoreLogLevel,
    pub log_file_bytes: u64,
    pub checked_at: u64,
}

static DIRECT_HISTORY: Mutex<Option<VecDeque<DirectExitRecord>>> = Mutex::new(None);

fn record_direct_exits(connections: &[LiveConnection], now: u64) -> Vec<DirectExitRecord> {
    let mut guard = DIRECT_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    let ring = guard.get_or_insert_with(VecDeque::new);

    for conn in connections.iter().filter(|c| c.direct_internet) {
        let dest = if !conn.host.is_empty() {
            conn.host.as_str()
        } else {
            conn.destination_ip.as_str()
        };
        let key = format!(
            "{}|{}|{}",
            conn.process.to_lowercase(),
            dest.to_lowercase(),
            conn.destination_port
        );
        if let Some(pos) = ring.iter().position(|r| r.key == key) {
            if let Some(mut rec) = ring.remove(pos) {
                rec.last_seen = now;
                rec.hits = rec.hits.saturating_add(1);
                if !conn.rule.is_empty() {
                    rec.rule = conn.rule.clone();
                }
                ring.push_front(rec);
            }
        } else {
            ring.push_front(DirectExitRecord {
                key,
                process: conn.process.clone(),
                host: conn.host.clone(),
                destination_ip: conn.destination_ip.clone(),
                destination_port: conn.destination_port.clone(),
                rule: conn.rule.clone(),
                hits: 1,
                first_seen: now,
                last_seen: now,
            });
            while ring.len() > MAX_DIRECT_HISTORY {
                ring.pop_back();
            }
        }
    }

    ring.iter().cloned().collect()
}

pub(crate) fn clear_direct_history() {
    let mut guard = DIRECT_HISTORY.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(ring) = guard.as_mut() {
        ring.clear();
    }
}

fn aggregate_top_processes(connections: &[LiveConnection]) -> Vec<ProcessTraffic> {
    let mut map: HashMap<String, ProcessTraffic> = HashMap::new();
    for c in connections {
        let name = if c.process.trim().is_empty() {
            "system".to_owned()
        } else {
            c.process.clone()
        };
        let entry = map
            .entry(name.to_lowercase())
            .or_insert_with(|| ProcessTraffic {
                process: name,
                connections: 0,
                direct_count: 0,
                upload: 0,
                download: 0,
            });
        entry.connections += 1;
        if c.direct_internet {
            entry.direct_count += 1;
        }
        entry.upload = entry.upload.saturating_add(c.upload);
        entry.download = entry.download.saturating_add(c.download);
    }
    let mut list: Vec<ProcessTraffic> = map.into_values().collect();
    list.sort_by(|a, b| {
        (b.upload + b.download)
            .cmp(&(a.upload + a.download))
            .then_with(|| b.connections.cmp(&a.connections))
    });
    list.truncate(10);
    list
}

pub(crate) fn is_private_ip(ip: &str) -> bool {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        return v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || (a == 26)
            || (a == 100 && (64..=127).contains(&b))
            || (a == 198 && (18..=19).contains(&b));
    }
    if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback()
            || (v6.segments()[0] & 0xfe00) == 0xfc00
            || (v6.segments()[0] & 0xffc0) == 0xfe80;
    }
    false
}

fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_lowercase();
    h == "localhost" || h.ends_with(".local") || h.ends_with(".lan")
}

fn classify_route(chains: &[String]) -> ConnectionRouteKind {
    let last = chains.first().map(String::as_str).unwrap_or_default();
    if last.eq_ignore_ascii_case("DIRECT") {
        ConnectionRouteKind::Direct
    } else if last.eq_ignore_ascii_case("REJECT") || last.eq_ignore_ascii_case("REJECT-DROP") {
        ConnectionRouteKind::Reject
    } else {
        ConnectionRouteKind::Proxy
    }
}

pub(crate) fn parse_connections(payload: &Value) -> (u64, u64, Vec<LiveConnection>) {
    let upload_total = payload
        .get("uploadTotal")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let download_total = payload
        .get("downloadTotal")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut list = Vec::new();

    if let Some(items) = payload.get("connections").and_then(Value::as_array) {
        for item in items {
            let meta = item.get("metadata").unwrap_or(&Value::Null);
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let process = meta
                .get("process")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let process_path = meta
                .get("processPath")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let host = meta
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let dst_ip = meta
                .get("destinationIP")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let dst_port = meta
                .get("destinationPort")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let network = meta
                .get("network")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let rule = item
                .get("rule")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let rule_payload = item
                .get("rulePayload")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let chains: Vec<String> = item
                .get("chains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let route_kind = classify_route(&chains);
            let is_lan = (host.is_empty() && is_private_ip(&dst_ip))
                || (!host.is_empty() && is_local_host(&host));
            let direct_internet = route_kind == ConnectionRouteKind::Direct && !is_lan;

            list.push(LiveConnection {
                id,
                process,
                process_path,
                host,
                destination_ip: dst_ip,
                destination_port: dst_port,
                network,
                rule,
                rule_payload,
                chains,
                route_kind,
                direct_internet,
                upload: item.get("upload").and_then(Value::as_u64).unwrap_or(0),
                download: item.get("download").and_then(Value::as_u64).unwrap_or(0),
                start: item
                    .get("start")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    list.sort_by(|a, b| {
        b.direct_internet
            .cmp(&a.direct_internet)
            .then_with(|| (b.upload + b.download).cmp(&(a.upload + a.download)))
    });

    (upload_total, download_total, list)
}

pub(crate) fn parse_log_line(line: &str) -> Option<CoreLogEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    let level = if lower.contains("level=error")
        || lower.contains("level=fatal")
        || lower.starts_with("erro[")
        || lower.starts_with("fata[")
    {
        LogLevel::Error
    } else if lower.contains("level=warning")
        || lower.contains("level=warn")
        || lower.starts_with("warn[")
    {
        LogLevel::Warn
    } else {
        LogLevel::Info
    };

    let time = extract_field(trimmed, "time=").unwrap_or_default();
    let msg = extract_field(trimmed, "msg=").unwrap_or_else(|| trimmed.to_owned());

    Some(CoreLogEntry {
        level,
        time,
        message: msg.chars().take(400).collect(),
    })
}

fn extract_field(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        for ch in quoted.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        Some(out)
    } else {
        Some(rest.split_whitespace().next()?.to_owned())
    }
}

/// Tail-read up to `MAX_LOG_READ_BYTES` from `core.log` so log reads stay O(1).
fn read_recent_logs(max_entries: usize) -> (Vec<CoreLogEntry>, u64) {
    let Ok(path) = managed_core::log_path() else {
        return (Vec::new(), 0);
    };
    let Ok(mut file) = fs::File::open(&path) else {
        return (Vec::new(), 0);
    };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    if size > MAX_LOG_READ_BYTES {
        let _ = file.seek(SeekFrom::End(-(MAX_LOG_READ_BYTES as i64)));
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return (Vec::new(), size);
    }
    let content = String::from_utf8_lossy(&buf);
    let mut entries: Vec<CoreLogEntry> = content
        .lines()
        .rev()
        .filter_map(parse_log_line)
        .take(max_entries)
        .collect();
    entries.reverse();
    (entries, size)
}

pub(crate) fn snapshot() -> Result<TrafficSnapshot> {
    let settings = load_settings()?;
    let port = managed_core::active_controller_port(&settings);
    let secret = managed_core::active_controller_secret(&settings);
    let now = now_ms();

    let (controller_reachable, upload_total, download_total, connections) = match port {
        Some(p) => match http::get_json(p, "/connections", secret.as_deref()) {
            Ok(val) => {
                let (up, down, conns) = parse_connections(&val);
                (true, up, down, conns)
            }
            Err(_) => (false, 0, 0, Vec::new()),
        },
        None => (false, 0, 0, Vec::new()),
    };

    let direct_internet_count = connections.iter().filter(|c| c.direct_internet).count();
    let proxy_count = connections
        .iter()
        .filter(|c| c.route_kind == ConnectionRouteKind::Proxy)
        .count();
    let reject_count = connections
        .iter()
        .filter(|c| c.route_kind == ConnectionRouteKind::Reject)
        .count();

    let direct_history = record_direct_exits(&connections, now);
    let top_processes = aggregate_top_processes(&connections);

    let (logs, log_file_bytes) = if settings.log_level == CoreLogLevel::Silent {
        let size = managed_core::log_path()
            .ok()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        (Vec::new(), size)
    } else {
        read_recent_logs(200)
    };
    let error_count = logs.iter().filter(|l| l.level == LogLevel::Error).count();
    let warn_count = logs.iter().filter(|l| l.level == LogLevel::Warn).count();

    Ok(TrafficSnapshot {
        controller_reachable,
        upload_total,
        download_total,
        connections,
        direct_internet_count,
        proxy_count,
        reject_count,
        direct_history,
        top_processes,
        logs,
        error_count,
        warn_count,
        log_level: settings.log_level,
        log_file_bytes,
        checked_at: now,
    })
}

pub(crate) fn close_connection(id: &str) -> Result<()> {
    let settings = load_settings()?;
    let port =
        managed_core::active_controller_port(&settings).ok_or("Контроллер ядра недоступен.")?;
    let secret = managed_core::active_controller_secret(&settings);
    let clean = id.trim();
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("Некорректный ID соединения.".into());
    }
    let path = format!("/connections/{clean}");
    http::delete(port, &path, secret.as_deref()).map_err(|e| e.message())
}

pub(crate) fn close_all_connections() -> Result<()> {
    let settings = load_settings()?;
    let port =
        managed_core::active_controller_port(&settings).ok_or("Контроллер ядра недоступен.")?;
    let secret = managed_core::active_controller_secret(&settings);
    http::delete(port, "/connections", secret.as_deref()).map_err(|e| e.message())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_direct_internet_vs_lan_and_proxy() {
        let payload = json!({
            "uploadTotal": 1000,
            "downloadTotal": 5000,
            "connections": [
                {
                    "id": "c1",
                    "upload": 100,
                    "download": 200,
                    "start": "2026-12-27T16:00:00Z",
                    "chains": ["DIRECT"],
                    "rule": "DomainSuffix",
                    "rulePayload": "ru",
                    "metadata": {
                        "network": "tcp",
                        "host": "ya.ru",
                        "destinationIP": "77.88.55.242",
                        "destinationPort": "443",
                        "process": "firefox.exe",
                        "processPath": "C:\\Program Files\\Mozilla Firefox\\firefox.exe"
                    }
                },
                {
                    "id": "c2",
                    "upload": 50,
                    "download": 50,
                    "start": "2026-12-27T16:00:01Z",
                    "chains": ["DIRECT"],
                    "rule": "IPCIDR",
                    "rulePayload": "192.168.0.0/16",
                    "metadata": {
                        "network": "tcp",
                        "host": "",
                        "destinationIP": "192.168.1.1",
                        "destinationPort": "80",
                        "process": "chrome.exe",
                        "processPath": ""
                    }
                },
                {
                    "id": "c3",
                    "upload": 500,
                    "download": 4000,
                    "start": "2026-12-27T16:00:02Z",
                    "chains": ["Estonia", "PROXY"],
                    "rule": "Match",
                    "rulePayload": "",
                    "metadata": {
                        "network": "tcp",
                        "host": "api.openai.com",
                        "destinationIP": "104.18.7.192",
                        "destinationPort": "443",
                        "process": "codex.exe",
                        "processPath": ""
                    }
                }
            ]
        });

        let (up, down, conns) = parse_connections(&payload);
        assert_eq!(up, 1000);
        assert_eq!(down, 5000);
        assert_eq!(conns.len(), 3);
        assert_eq!(conns[0].id, "c1");
        assert!(conns[0].direct_internet);
        assert_eq!(conns[0].route_kind, ConnectionRouteKind::Direct);
        assert_eq!(conns[1].id, "c3");
        assert!(!conns[1].direct_internet);
        assert_eq!(conns[1].route_kind, ConnectionRouteKind::Proxy);
        assert_eq!(conns[2].id, "c2");
        assert!(!conns[2].direct_internet);

        let top = aggregate_top_processes(&conns);
        assert_eq!(top[0].process, "codex.exe");
        assert_eq!(top[0].download, 4000);
    }

    #[test]
    fn parses_mihomo_logfmt_lines() {
        let e = parse_log_line(
            r#"time="2026-12-27T19:00:01Z" level=error msg="dial Estonia error: i/o timeout""#,
        )
        .unwrap();
        assert_eq!(e.level, LogLevel::Error);
        assert_eq!(e.time, "2026-12-27T19:00:01Z");
        assert_eq!(e.message, "dial Estonia error: i/o timeout");
    }
}
