//! Universal VPN profile, subscription, and share-URI store.
//!
//! Supports:
//! - Subscription URLs (fetched via system `curl.exe` with native TLS)
//! - Share URIs: `vless://` (including Reality/Vision/WS/gRPC), `vmess://`,
//!   `trojan://`, `ss://`, `hy2://` / `hysteria2://`, `tuic://`
//! - Base64-encoded subscription payloads
//! - Clash / Mihomo YAML (`proxies:`)
//! - Xray / v2RayTun JSON (`outbounds:` / `xrayFullConfig`)
//! - One-click import from local v2RayTun (`shared_preferences.json`)
//!
//! Credentials stay inside `%LOCALAPPDATA%\TunnelGuard\profiles.json` and are
//! never logged or sent to the frontend UI.

use crate::{
    settings::{atomic_write, lock_config, storage},
    status::now_ms,
    Result,
};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::Read,
    path::PathBuf,
    process::Command,
};
use url::Url;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const PROFILES_FILE: &str = "profiles.json";
const MAX_FETCH_BYTES: usize = 10 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProxyNode {
    pub id: String,
    pub name: String,
    /// `"manual"` or a `Subscription.id`.
    pub source_id: String,
    pub protocol: String,
    pub server_hint: String,
    /// Full Mihomo proxy object (credentials never leave the backend).
    pub proxy: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProfilesStore {
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub nodes: Vec<ProxyNode>,
    #[serde(default)]
    pub active_node_id: Option<String>,
}

/// Sanitized subscription metadata sent to the frontend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SubscriptionSummary {
    pub id: String,
    pub name: String,
    pub host_hint: String,
    pub enabled: bool,
    pub updated_at: u64,
    pub node_count: usize,
    pub last_error: Option<String>,
}

/// Sanitized node metadata sent to the frontend (no UUIDs/keys/passwords).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NodeSummary {
    pub id: String,
    pub name: String,
    pub source_id: String,
    pub protocol: String,
    pub server_hint: String,
}

pub(crate) const AUTO_NODE_ID: &str = "__AUTO__";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProfilesView {
    pub subscriptions: Vec<SubscriptionSummary>,
    pub nodes: Vec<NodeSummary>,
    pub active_node_id: Option<String>,
    pub v2raytun_available: bool,
    pub v2rayn_mixin_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ImportReport {
    pub added_nodes: usize,
    pub added_subscriptions: usize,
    pub skipped: usize,
    pub note: Option<String>,
}

fn default_true() -> bool {
    true
}

fn fnv1a_hex(parts: &[&str]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn host_hint_of(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "subscription".into())
}

fn mask_server(server: &str, port: u16) -> String {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return format!(":{port}");
    }
    format!("{trimmed}:{port}")
}

pub(crate) fn profiles_path() -> Result<PathBuf> {
    Ok(storage()?.join(PROFILES_FILE))
}

pub(crate) fn load_store() -> Result<ProfilesStore> {
    let path = profiles_path()?;
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| "Файл профилей profiles.json повреждён.".into()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ProfilesStore::default()),
        Err(err) => Err(err.to_string()),
    }
}

pub(crate) fn save_store(store: &ProfilesStore) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    atomic_write(&profiles_path()?, &bytes)
}

fn v2raytun_prefs_path() -> Option<PathBuf> {
    let appdata = env::var_os("APPDATA")?;
    let path = PathBuf::from(appdata)
        .join("v2RayTun.net")
        .join("v2RayTun")
        .join("shared_preferences.json");
    path.is_file().then_some(path)
}

pub(crate) fn load_view() -> Result<ProfilesView> {
    let store = load_store()?;
    Ok(to_view(&store))
}

pub(crate) fn to_view(store: &ProfilesStore) -> ProfilesView {
    ProfilesView {
        subscriptions: store
            .subscriptions
            .iter()
            .map(|s| SubscriptionSummary {
                id: s.id.clone(),
                name: s.name.clone(),
                host_hint: host_hint_of(&s.url),
                enabled: s.enabled,
                updated_at: s.updated_at,
                node_count: s.node_count,
                last_error: s.last_error.clone(),
            })
            .collect(),
        nodes: store
            .nodes
            .iter()
            .map(|n| NodeSummary {
                id: n.id.clone(),
                name: n.name.clone(),
                source_id: n.source_id.clone(),
                protocol: n.protocol.clone(),
                server_hint: n.server_hint.clone(),
            })
            .collect(),
        active_node_id: store.active_node_id.clone(),
        v2raytun_available: v2raytun_prefs_path().is_some(),
        v2rayn_mixin_available: crate::managed_core::find_v2rayn_mixin(None).is_some(),
    }
}

/// Ensure all enabled nodes have unique Mihomo proxy names.
pub(crate) fn deduplicate_names(nodes: &mut [ProxyNode]) {
    let mut used: HashMap<String, usize> = HashMap::new();
    for node in nodes.iter_mut() {
        let base = node.name.trim().replace(['\r', '\n'], " ");
        let base = if base.is_empty() {
            format!("{}-{}", node.protocol, &node.id[..6.min(node.id.len())])
        } else {
            base
        };
        let key = base.to_lowercase();
        let count = used.entry(key).or_insert(0);
        *count += 1;
        let final_name = if *count == 1 {
            base
        } else {
            format!("{base} ({})", *count)
        };
        node.name = final_name.clone();
        if let Some(obj) = node.proxy.as_object_mut() {
            obj.insert("name".into(), Value::String(final_name));
        }
    }
}

fn ensure_active(store: &mut ProfilesStore) {
    let valid = store.active_node_id.as_ref().is_some_and(|id| {
        (id == AUTO_NODE_ID && !store.nodes.is_empty()) || store.nodes.iter().any(|n| &n.id == id)
    });
    if !valid {
        store.active_node_id = store.nodes.first().map(|n| n.id.clone());
    }
}

// ------------------------------------------------------------------ base64

pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in cleaned {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn decode_base64_utf8(input: &str) -> Option<String> {
    String::from_utf8(decode_base64(input)?).ok()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(val) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
        .collect()
}

fn split_alpn(raw: &str) -> Vec<Value> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_owned()))
        .collect()
}

pub(crate) fn is_info_dummy(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("мест нет")
        || lower.contains("лимит исчерпан")
        || lower.contains("откройте бота")
        || lower.contains("мои устройства")
        || lower.contains("добавить устройства")
        || lower.contains("затем обновите")
}

// ------------------------------------------------------------------ URI parsers

fn parse_vless(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let url = Url::parse(uri).ok()?;
    let uuid = percent_decode(url.username());
    let server = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let port = url.port().unwrap_or(443);
    if uuid.is_empty() || server.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VLESS {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }

    let security = q.get("security").map(String::as_str).unwrap_or("none");
    let network = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(String::as_str)
        .unwrap_or("tcp");

    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("vless"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("uuid".into(), json!(uuid));
    map.insert("udp".into(), json!(true));
    map.insert("network".into(), json!(network));

    if let Some(flow) = q.get("flow").filter(|s| !s.is_empty()) {
        map.insert("flow".into(), json!(flow));
    }
    if security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality") {
        map.insert("tls".into(), json!(true));
        if let Some(sni) = q
            .get("sni")
            .or_else(|| q.get("servername"))
            .filter(|s| !s.is_empty())
        {
            map.insert("servername".into(), json!(sni));
        }
        if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
            map.insert("client-fingerprint".into(), json!(fp));
        }
        if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
            map.insert("alpn".into(), Value::Array(split_alpn(alpn)));
        }
        if q.get("allowinsecure")
            .or_else(|| q.get("insecure"))
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            map.insert("skip-cert-verify".into(), json!(true));
        }
    }
    if security.eq_ignore_ascii_case("reality") {
        let mut reality = Map::new();
        if let Some(pbk) = q.get("pbk").filter(|s| !s.is_empty()) {
            reality.insert("public-key".into(), json!(pbk));
        }
        if let Some(sid) = q.get("sid") {
            reality.insert("short-id".into(), json!(sid));
        }
        if !reality.is_empty() {
            map.insert("reality-opts".into(), Value::Object(reality));
        }
    }
    attach_transport(&mut map, network, &q);

    let id = fnv1a_hex(&[source_id, "vless", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "vless".into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

fn attach_transport(map: &mut Map<String, Value>, network: &str, q: &HashMap<String, String>) {
    match network.to_lowercase().as_str() {
        "ws" | "httpupgrade" => {
            let mut opts = Map::new();
            let path = q.get("path").cloned().unwrap_or_else(|| "/".into());
            opts.insert("path".into(), json!(path));
            if let Some(host) = q.get("host").filter(|s| !s.is_empty()) {
                opts.insert("headers".into(), json!({ "Host": host }));
            }
            if network.eq_ignore_ascii_case("httpupgrade") {
                map.insert("network".into(), json!("ws"));
                opts.insert("v2ray-http-upgrade".into(), json!(true));
            }
            map.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" => {
            let mut opts = Map::new();
            if let Some(sn) = q.get("servicename").filter(|s| !s.is_empty()) {
                opts.insert("grpc-service-name".into(), json!(sn));
            }
            map.insert("grpc-opts".into(), Value::Object(opts));
        }
        _ => {}
    }
}

fn parse_trojan(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let url = Url::parse(uri).ok()?;
    let password = percent_decode(url.username());
    let server = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let port = url.port().unwrap_or(443);
    if password.is_empty() || server.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Trojan {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }
    let network = q.get("type").map(String::as_str).unwrap_or("tcp");
    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("trojan"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("password".into(), json!(password));
    map.insert("udp".into(), json!(true));
    if let Some(sni) = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .filter(|s| !s.is_empty())
    {
        map.insert("sni".into(), json!(sni));
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        map.insert("client-fingerprint".into(), json!(fp));
    }
    if q.get("allowinsecure")
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        map.insert("skip-cert-verify".into(), json!(true));
    }
    if network != "tcp" {
        map.insert("network".into(), json!(network));
        attach_transport(&mut map, network, &q);
    }
    let id = fnv1a_hex(&[source_id, "trojan", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "trojan".into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

fn parse_vmess(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let encoded = uri.strip_prefix("vmess://")?;
    let json_text = decode_base64_utf8(encoded)?;
    let obj: Value = serde_json::from_str(&json_text).ok()?;
    let server = obj.get("add")?.as_str()?.trim().to_owned();
    let port = match obj.get("port")? {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    let uuid = obj.get("id")?.as_str()?.trim().to_owned();
    if server.is_empty() || uuid.is_empty() {
        return None;
    }
    let name = obj
        .get("ps")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("VMess {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }
    let alter_id = match obj.get("aid") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let cipher = obj
        .get("scy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let network = obj
        .get("net")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp");
    let tls = obj
        .get("tls")
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("tls"));

    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("vmess"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("uuid".into(), json!(uuid));
    map.insert("alterId".into(), json!(alter_id));
    map.insert("cipher".into(), json!(cipher));
    map.insert("udp".into(), json!(true));
    map.insert("tls".into(), json!(tls));
    if let Some(sni) = obj
        .get("sni")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        map.insert("servername".into(), json!(sni));
    }
    if network != "tcp" {
        map.insert("network".into(), json!(network));
        let mut q = HashMap::new();
        if let Some(path) = obj.get("path").and_then(Value::as_str) {
            q.insert("path".into(), path.into());
            q.insert("servicename".into(), path.into());
        }
        if let Some(host) = obj.get("host").and_then(Value::as_str) {
            q.insert("host".into(), host.into());
        }
        attach_transport(&mut map, network, &q);
    }
    let id = fnv1a_hex(&[source_id, "vmess", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "vmess".into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

fn parse_ss(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let rest = uri.strip_prefix("ss://")?;
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(percent_decode(f))),
        None => (rest, None),
    };
    let main = main.split('?').next().unwrap_or(main);
    let (cipher, password, server, port) = if let Some((userinfo, hostport)) = main.split_once('@')
    {
        let decoded = decode_base64_utf8(userinfo).unwrap_or_else(|| percent_decode(userinfo));
        let (c, p) = decoded.split_once(':')?;
        let (h, pt) = hostport.rsplit_once(':')?;
        (
            c.to_owned(),
            p.to_owned(),
            h.trim_matches(['[', ']']).to_owned(),
            pt.parse::<u16>().ok()?,
        )
    } else {
        let decoded = decode_base64_utf8(main)?;
        let (userinfo, hostport) = decoded.rsplit_once('@')?;
        let (c, p) = userinfo.split_once(':')?;
        let (h, pt) = hostport.rsplit_once(':')?;
        (
            c.to_owned(),
            p.to_owned(),
            h.trim_matches(['[', ']']).to_owned(),
            pt.parse::<u16>().ok()?,
        )
    };
    let name = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }
    let map = json!({
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": true
    });
    let id = fnv1a_hex(&[source_id, "ss", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "ss".into(),
        server_hint: mask_server(&server, port),
        proxy: map,
    })
}

fn parse_hysteria2(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let normalized = if let Some(rest) = uri.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else {
        uri.to_owned()
    };
    let url = Url::parse(&normalized).ok()?;
    let password = percent_decode(url.username());
    let server = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let port = url.port().unwrap_or(443);
    if password.is_empty() || server.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Hysteria2 {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }
    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("hysteria2"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("password".into(), json!(password));
    if let Some(sni) = q.get("sni").filter(|s| !s.is_empty()) {
        map.insert("sni".into(), json!(sni));
    }
    if let Some(obfs) = q.get("obfs").filter(|s| !s.is_empty()) {
        map.insert("obfs".into(), json!(obfs));
    }
    if let Some(obfs_pw) = q.get("obfs-password").filter(|s| !s.is_empty()) {
        map.insert("obfs-password".into(), json!(obfs_pw));
    }
    if q.get("insecure")
        .or_else(|| q.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        map.insert("skip-cert-verify".into(), json!(true));
    }
    let id = fnv1a_hex(&[source_id, "hysteria2", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "hysteria2".into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

fn parse_tuic(uri: &str, source_id: &str) -> Option<ProxyNode> {
    let url = Url::parse(uri).ok()?;
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let server = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let port = url.port().unwrap_or(443);
    if uuid.is_empty() || server.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("TUIC {server}:{port}"));
    if is_info_dummy(&name) {
        return None;
    }
    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("tuic"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("uuid".into(), json!(uuid));
    map.insert("password".into(), json!(password));
    if let Some(sni) = q.get("sni").filter(|s| !s.is_empty()) {
        map.insert("sni".into(), json!(sni));
    }
    if let Some(cc) = q.get("congestion_control").filter(|s| !s.is_empty()) {
        map.insert("congestion-controller".into(), json!(cc));
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        map.insert("alpn".into(), Value::Array(split_alpn(alpn)));
    }
    let id = fnv1a_hex(&[source_id, "tuic", &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: "tuic".into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

fn parse_share_uri(line: &str, source_id: &str) -> Option<ProxyNode> {
    let trimmed = line.trim();
    if trimmed.starts_with("vless://") {
        parse_vless(trimmed, source_id)
    } else if trimmed.starts_with("vmess://") {
        parse_vmess(trimmed, source_id)
    } else if trimmed.starts_with("trojan://") {
        parse_trojan(trimmed, source_id)
    } else if trimmed.starts_with("ss://") {
        parse_ss(trimmed, source_id)
    } else if trimmed.starts_with("hy2://") || trimmed.starts_with("hysteria2://") {
        parse_hysteria2(trimmed, source_id)
    } else if trimmed.starts_with("tuic://") {
        parse_tuic(trimmed, source_id)
    } else {
        None
    }
}

// ------------------------------------------------------------------ Xray JSON converter

/// Convert an Xray JSON config (`outbounds: [...]`) to Mihomo proxy nodes.
pub(crate) fn parse_xray_json(
    value: &Value,
    fallback_name: Option<&str>,
    source_id: &str,
) -> Vec<ProxyNode> {
    let mut nodes = Vec::new();
    let outbounds = value
        .get("outbounds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let default_name = fallback_name
        .or_else(|| value.get("remarks").and_then(Value::as_str))
        .unwrap_or("Xray");

    for outbound in outbounds {
        let protocol = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        let tag = outbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if matches!(
            protocol.as_str(),
            "freedom" | "blackhole" | "dns" | "loopback" | ""
        ) {
            continue;
        }
        let name = if default_name != "Xray" {
            default_name.to_owned()
        } else if !tag.is_empty() && !tag.eq_ignore_ascii_case("proxy") {
            tag.to_owned()
        } else {
            default_name.to_owned()
        };
        if is_info_dummy(&name) {
            continue;
        }
        if let Some(node) = convert_xray_outbound(&outbound, &protocol, &name, source_id) {
            nodes.push(node);
        }
    }
    nodes
}

fn convert_xray_outbound(
    outbound: &Value,
    protocol: &str,
    name: &str,
    source_id: &str,
) -> Option<ProxyNode> {
    let settings = outbound.get("settings")?;
    let stream = outbound.get("streamSettings");
    match protocol {
        "vless" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let server = vnext.get("address")?.as_str()?.trim().to_owned();
            let port = u16::try_from(vnext.get("port")?.as_u64()?).ok()?;
            let user = vnext.get("users")?.as_array()?.first()?;
            let uuid = user.get("id")?.as_str()?.trim().to_owned();
            if server.is_empty() || uuid.is_empty() {
                return None;
            }
            let mut map = Map::new();
            map.insert("name".into(), json!(name));
            map.insert("type".into(), json!("vless"));
            map.insert("server".into(), json!(server));
            map.insert("port".into(), json!(port));
            map.insert("uuid".into(), json!(uuid));
            map.insert("udp".into(), json!(true));
            if let Some(flow) = user
                .get("flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                map.insert("flow".into(), json!(flow));
            }
            apply_xray_stream(&mut map, stream);
            let id = fnv1a_hex(&[source_id, "vless", &server, &port.to_string(), name]);
            Some(ProxyNode {
                id,
                name: name.to_owned(),
                source_id: source_id.into(),
                protocol: "vless".into(),
                server_hint: mask_server(&server, port),
                proxy: Value::Object(map),
            })
        }
        "vmess" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let server = vnext.get("address")?.as_str()?.trim().to_owned();
            let port = u16::try_from(vnext.get("port")?.as_u64()?).ok()?;
            let user = vnext.get("users")?.as_array()?.first()?;
            let uuid = user.get("id")?.as_str()?.trim().to_owned();
            let alter_id = user.get("alterId").and_then(Value::as_u64).unwrap_or(0);
            let cipher = user
                .get("security")
                .and_then(Value::as_str)
                .unwrap_or("auto");
            let mut map = Map::new();
            map.insert("name".into(), json!(name));
            map.insert("type".into(), json!("vmess"));
            map.insert("server".into(), json!(server));
            map.insert("port".into(), json!(port));
            map.insert("uuid".into(), json!(uuid));
            map.insert("alterId".into(), json!(alter_id));
            map.insert("cipher".into(), json!(cipher));
            map.insert("udp".into(), json!(true));
            apply_xray_stream(&mut map, stream);
            let id = fnv1a_hex(&[source_id, "vmess", &server, &port.to_string(), name]);
            Some(ProxyNode {
                id,
                name: name.to_owned(),
                source_id: source_id.into(),
                protocol: "vmess".into(),
                server_hint: mask_server(&server, port),
                proxy: Value::Object(map),
            })
        }
        "trojan" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = srv.get("address")?.as_str()?.trim().to_owned();
            let port = u16::try_from(srv.get("port")?.as_u64()?).ok()?;
            let password = srv.get("password")?.as_str()?.to_owned();
            let mut map = Map::new();
            map.insert("name".into(), json!(name));
            map.insert("type".into(), json!("trojan"));
            map.insert("server".into(), json!(server));
            map.insert("port".into(), json!(port));
            map.insert("password".into(), json!(password));
            map.insert("udp".into(), json!(true));
            apply_xray_stream(&mut map, stream);
            let id = fnv1a_hex(&[source_id, "trojan", &server, &port.to_string(), name]);
            Some(ProxyNode {
                id,
                name: name.to_owned(),
                source_id: source_id.into(),
                protocol: "trojan".into(),
                server_hint: mask_server(&server, port),
                proxy: Value::Object(map),
            })
        }
        "shadowsocks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let server = srv.get("address")?.as_str()?.trim().to_owned();
            let port = u16::try_from(srv.get("port")?.as_u64()?).ok()?;
            let cipher = srv.get("method")?.as_str()?.to_owned();
            let password = srv.get("password")?.as_str()?.to_owned();
            let map = json!({
                "name": name,
                "type": "ss",
                "server": server,
                "port": port,
                "cipher": cipher,
                "password": password,
                "udp": true
            });
            let id = fnv1a_hex(&[source_id, "ss", &server, &port.to_string(), name]);
            Some(ProxyNode {
                id,
                name: name.to_owned(),
                source_id: source_id.into(),
                protocol: "ss".into(),
                server_hint: mask_server(&server, port),
                proxy: map,
            })
        }
        _ => None,
    }
}

fn apply_xray_stream(map: &mut Map<String, Value>, stream: Option<&Value>) {
    let Some(stream) = stream else { return };
    let network = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");

    map.insert("network".into(), json!(network));
    if security.eq_ignore_ascii_case("tls") {
        map.insert("tls".into(), json!(true));
        if let Some(tls) = stream.get("tlsSettings") {
            if let Some(sni) = tls
                .get("serverName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let key = if map.get("type") == Some(&json!("trojan")) {
                    "sni"
                } else {
                    "servername"
                };
                map.insert(key.into(), json!(sni));
            }
            if let Some(fp) = tls
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                map.insert("client-fingerprint".into(), json!(fp));
            }
            if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                if !alpn.is_empty() {
                    map.insert("alpn".into(), Value::Array(alpn.clone()));
                }
            }
            if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                map.insert("skip-cert-verify".into(), json!(true));
            }
        }
    } else if security.eq_ignore_ascii_case("reality") {
        map.insert("tls".into(), json!(true));
        if let Some(r) = stream.get("realitySettings") {
            if let Some(sni) = r
                .get("serverName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                map.insert("servername".into(), json!(sni));
            }
            if let Some(fp) = r
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                map.insert("client-fingerprint".into(), json!(fp));
            }
            let mut opts = Map::new();
            if let Some(pbk) = r
                .get("publicKey")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("public-key".into(), json!(pbk));
            }
            if let Some(sid) = r.get("shortId").and_then(Value::as_str) {
                opts.insert("short-id".into(), json!(sid));
            }
            if !opts.is_empty() {
                map.insert("reality-opts".into(), Value::Object(opts));
            }
        }
    }

    if network.eq_ignore_ascii_case("ws") {
        if let Some(ws) = stream.get("wsSettings") {
            let mut opts = Map::new();
            if let Some(path) = ws.get("path").and_then(Value::as_str) {
                opts.insert("path".into(), json!(path));
            }
            if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                opts.insert("headers".into(), Value::Object(headers.clone()));
            }
            map.insert("ws-opts".into(), Value::Object(opts));
        }
    } else if network.eq_ignore_ascii_case("grpc") {
        if let Some(grpc) = stream.get("grpcSettings") {
            let mut opts = Map::new();
            if let Some(sn) = grpc
                .get("serviceName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                opts.insert("grpc-service-name".into(), json!(sn));
            }
            map.insert("grpc-opts".into(), Value::Object(opts));
        }
    }
}

// ------------------------------------------------------------------ Clash YAML & mixed payload

fn parse_clash_yaml(text: &str, source_id: &str) -> Vec<ProxyNode> {
    let Ok(yaml) = serde_yaml::from_str::<serde_yaml::Value>(text.trim_start_matches('\u{feff}'))
    else {
        return Vec::new();
    };
    let Ok(json_val) = serde_json::to_value(yaml) else {
        return Vec::new();
    };
    let Some(proxies) = json_val.get("proxies").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    for entry in proxies {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            continue;
        };
        if is_info_dummy(name) {
            continue;
        }
        let protocol = obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("proxy")
            .to_lowercase();
        let server = obj
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(443);
        let id = fnv1a_hex(&[source_id, &protocol, server, &port.to_string(), name]);
        nodes.push(ProxyNode {
            id,
            name: name.to_owned(),
            source_id: source_id.into(),
            protocol,
            server_hint: mask_server(server, port),
            proxy: entry.clone(),
        });
    }
    nodes
}

// ------------------------------------------------------------------ WireGuard / AmneziaWG .conf

/// Parse standard WireGuard or AmneziaWG / Amnezia Premium `.conf` INI files
/// into a native Mihomo `type: wireguard` proxy (with `amnezia-wg-option`).
pub(crate) fn parse_wireguard_conf(text: &str, source_id: &str) -> Option<ProxyNode> {
    if !text.contains("[Interface]") || !text.contains("[Peer]") {
        return None;
    }
    let mut section = "";
    let mut iface: HashMap<String, String> = HashMap::new();
    let mut peer: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_lowercase();
            let val = v.trim().to_owned();
            if section.eq_ignore_ascii_case("[Interface]") {
                iface.insert(key, val);
            } else if section.eq_ignore_ascii_case("[Peer]") {
                peer.insert(key, val);
            }
        }
    }

    let private_key = iface.get("privatekey")?.trim().to_owned();
    let public_key = peer.get("publickey")?.trim().to_owned();
    let endpoint = peer.get("endpoint")?.trim();
    let (server, port_str) = endpoint.rsplit_once(':')?;
    let server = server.trim_matches(['[', ']']).to_owned();
    let port: u16 = port_str.trim().parse().ok()?;
    if private_key.is_empty() || public_key.is_empty() || server.is_empty() {
        return None;
    }

    let mut ipv4 = String::new();
    let mut ipv6 = String::new();
    if let Some(addrs) = iface.get("address") {
        for part in addrs.split(',') {
            let clean = part.trim().split('/').next().unwrap_or("").trim();
            if clean.contains(':') && ipv6.is_empty() {
                ipv6 = clean.to_owned();
            } else if !clean.is_empty() && ipv4.is_empty() {
                ipv4 = clean.to_owned();
            }
        }
    }

    let mut awg = Map::new();
    for key in [
        "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
    ] {
        if let Some(raw) = iface.get(key) {
            if let Ok(num) = raw.parse::<u64>() {
                awg.insert(key.into(), json!(num));
            }
        }
    }
    for key in ["i1", "i2", "i3", "i4", "i5"] {
        if let Some(raw) = iface.get(key).filter(|s| !s.is_empty()) {
            awg.insert(key.into(), json!(raw));
        }
    }

    let is_awg = !awg.is_empty();
    let protocol = if is_awg { "amneziawg" } else { "wireguard" };
    let name = format!(
        "{} {}",
        if is_awg { "AmneziaWG" } else { "WireGuard" },
        server
    );

    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("wireguard"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("private-key".into(), json!(private_key));
    map.insert("public-key".into(), json!(public_key));
    if !ipv4.is_empty() {
        map.insert("ip".into(), json!(ipv4));
    }
    if !ipv6.is_empty() {
        map.insert("ipv6".into(), json!(ipv6));
    }
    if let Some(psk) = peer.get("presharedkey").filter(|s| !s.is_empty()) {
        map.insert("pre-shared-key".into(), json!(psk));
    }
    if let Some(mtu) = iface.get("mtu").and_then(|s| s.parse::<u64>().ok()) {
        map.insert("mtu".into(), json!(mtu));
    }
    if let Some(dns_raw) = iface.get("dns") {
        let dns_list: Vec<Value> = dns_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| json!(s))
            .collect();
        if !dns_list.is_empty() {
            map.insert("dns".into(), Value::Array(dns_list));
        }
    }
    map.insert("udp".into(), json!(true));
    map.insert("remote-dns-resolve".into(), json!(true));
    if is_awg {
        map.insert("amnezia-wg-option".into(), Value::Object(awg));
    }

    let id = fnv1a_hex(&[source_id, protocol, &server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: protocol.into(),
        server_hint: mask_server(&server, port),
        proxy: Value::Object(map),
    })
}

// ------------------------------------------------------------------ Amnezia vpn://

const MAX_AMNEZIA_UNCOMPRESSED: u64 = 4 * 1024 * 1024;

/// Decode an Amnezia `vpn://...` share URI (URL-safe Base64 -> Qt `qCompress`
/// 4-byte big-endian length prefix + zlib deflate -> JSON).
pub(crate) fn decode_amnezia_vpn_uri(raw: &str) -> Option<Value> {
    let payload = raw.trim().strip_prefix("vpn://")?.trim();
    if payload.is_empty() {
        return None;
    }
    let bytes = decode_base64(payload)?;
    if bytes.len() > 6 && bytes[4] == 0x78 {
        let mut decoder = ZlibDecoder::new(&bytes[4..]).take(MAX_AMNEZIA_UNCOMPRESSED);
        let mut out = Vec::new();
        if decoder.read_to_end(&mut out).is_ok() {
            if let Ok(val) = serde_json::from_slice::<Value>(&out) {
                return Some(val);
            }
        }
    }
    serde_json::from_slice::<Value>(&bytes).ok()
}

fn parse_nested_json_value(val: &Value) -> Option<Value> {
    match val {
        Value::Object(_) => Some(val.clone()),
        Value::String(s) => serde_json::from_str::<Value>(s.trim()).ok(),
        _ => None,
    }
}

fn apply_node_name(node: &mut ProxyNode, preferred: Option<&str>) {
    let Some(name) = preferred.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    node.name = name.to_owned();
    if let Some(obj) = node.proxy.as_object_mut() {
        obj.insert("name".into(), json!(name));
    }
}

fn parse_amnezia_awg_fields(
    cfg: &Value,
    fallback_host: Option<&str>,
    preferred_name: Option<&str>,
    source_id: &str,
) -> Option<ProxyNode> {
    let obj = cfg.as_object()?;
    if let Some(ini) = obj.get("config").and_then(Value::as_str) {
        if let Some(mut node) = parse_wireguard_conf(ini, source_id) {
            apply_node_name(&mut node, preferred_name);
            return Some(node);
        }
    }
    let private_key = obj.get("client_priv_key").and_then(Value::as_str)?.trim();
    let public_key = obj.get("server_pub_key").and_then(Value::as_str)?.trim();
    let server = obj
        .get("hostName")
        .and_then(Value::as_str)
        .or(fallback_host)
        .unwrap_or_default()
        .trim();
    let port: u16 = obj
        .get("port")
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .unwrap_or(51820);
    if private_key.is_empty() || public_key.is_empty() || server.is_empty() {
        return None;
    }

    let mut awg = Map::new();
    for (src_key, dst_key) in [
        ("Jc", "jc"),
        ("Jmin", "jmin"),
        ("Jmax", "jmax"),
        ("S1", "s1"),
        ("S2", "s2"),
        ("S3", "s3"),
        ("S4", "s4"),
        ("H1", "h1"),
        ("H2", "h2"),
        ("H3", "h3"),
        ("H4", "h4"),
    ] {
        let val = obj.get(src_key).or_else(|| obj.get(dst_key));
        if let Some(num) = val.and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        }) {
            awg.insert(dst_key.into(), json!(num));
        }
    }
    for (src_key, dst_key) in [
        ("I1", "i1"),
        ("I2", "i2"),
        ("I3", "i3"),
        ("I4", "i4"),
        ("I5", "i5"),
    ] {
        let val = obj.get(src_key).or_else(|| obj.get(dst_key));
        if let Some(s) = val
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            awg.insert(dst_key.into(), json!(s));
        }
    }

    let is_awg = !awg.is_empty();
    let protocol = if is_awg { "amneziawg" } else { "wireguard" };
    let name = preferred_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "{} {}",
                if is_awg { "AmneziaWG" } else { "WireGuard" },
                server
            )
        });

    let mut map = Map::new();
    map.insert("name".into(), json!(name));
    map.insert("type".into(), json!("wireguard"));
    map.insert("server".into(), json!(server));
    map.insert("port".into(), json!(port));
    map.insert("private-key".into(), json!(private_key));
    map.insert("public-key".into(), json!(public_key));
    if let Some(ip) = obj
        .get("client_ip")
        .and_then(Value::as_str)
        .map(|s| s.split('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
    {
        map.insert("ip".into(), json!(ip));
    }
    if let Some(psk) = obj
        .get("psk_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        map.insert("pre-shared-key".into(), json!(psk));
    }
    if let Some(mtu) = obj.get("mtu").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    }) {
        map.insert("mtu".into(), json!(mtu));
    }
    map.insert("udp".into(), json!(true));
    map.insert("remote-dns-resolve".into(), json!(true));
    if is_awg {
        map.insert("amnezia-wg-option".into(), Value::Object(awg));
    }

    let id = fnv1a_hex(&[source_id, protocol, server, &port.to_string(), &name]);
    Some(ProxyNode {
        id,
        name,
        source_id: source_id.into(),
        protocol: protocol.into(),
        server_hint: mask_server(server, port),
        proxy: Value::Object(map),
    })
}

fn parse_amnezia_json(val: &Value, source_id: &str) -> Result<Vec<ProxyNode>> {
    let Some(obj) = val.as_object() else {
        return Ok(Vec::new());
    };
    let preferred_name = obj
        .get("description")
        .and_then(Value::as_str)
        .or_else(|| obj.get("name").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let host_fallback = obj.get("hostName").and_then(Value::as_str);

    let mut nodes = Vec::new();
    if let Some(containers) = obj.get("containers").and_then(Value::as_array) {
        for container in containers {
            let Some(c_obj) = container.as_object() else {
                continue;
            };
            for proto_key in ["awg", "wireguard"] {
                if let Some(last_cfg) = c_obj
                    .get(proto_key)
                    .and_then(|p| p.get("last_config"))
                    .and_then(parse_nested_json_value)
                {
                    if let Some(node) = parse_amnezia_awg_fields(
                        &last_cfg,
                        host_fallback,
                        preferred_name,
                        source_id,
                    ) {
                        nodes.push(node);
                    }
                }
            }
            if let Some(xray_cfg) = c_obj
                .get("xray")
                .and_then(|p| p.get("last_config"))
                .and_then(parse_nested_json_value)
            {
                nodes.extend(parse_xray_json(&xray_cfg, preferred_name, source_id));
            }
            if let Some(ss_cfg) = c_obj
                .get("shadowsocks")
                .and_then(|p| p.get("last_config"))
                .and_then(parse_nested_json_value)
            {
                if let (Some(cipher), Some(password), Some(server)) = (
                    ss_cfg.get("cipher").and_then(Value::as_str),
                    ss_cfg.get("password").and_then(Value::as_str),
                    ss_cfg
                        .get("hostName")
                        .and_then(Value::as_str)
                        .or(host_fallback),
                ) {
                    let port: u16 = ss_cfg
                        .get("port")
                        .and_then(|v| {
                            v.as_u64()
                                .and_then(|n| u16::try_from(n).ok())
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .unwrap_or(8388);
                    let name = preferred_name
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("Amnezia SS {server}"));
                    let proxy = json!({
                        "name": name,
                        "type": "ss",
                        "server": server,
                        "port": port,
                        "cipher": cipher,
                        "password": password,
                        "udp": true
                    });
                    let id = fnv1a_hex(&[source_id, "ss", server, &port.to_string(), &name]);
                    nodes.push(ProxyNode {
                        id,
                        name,
                        source_id: source_id.into(),
                        protocol: "ss".into(),
                        server_hint: mask_server(server, port),
                        proxy,
                    });
                }
            }
        }
    }

    if !nodes.is_empty() {
        return Ok(nodes);
    }

    if obj.contains_key("api_config") || obj.contains_key("api_key") {
        let svc = obj
            .get("api_config")
            .and_then(|c| c.get("service_type"))
            .and_then(Value::as_str)
            .unwrap_or("amnezia-premium");
        return Err(format!(
            "Распознан динамический API-ключ Amnezia ({svc}), но серверы по нему выдаются только через закрытый шлюз libagw официального приложения AmneziaVPN (ключ сборки не публикуется в open-source). Для подключения в TunDeck используй экспорт AmneziaWG (.conf) или статический vpn:// ключ (AmneziaWG / WireGuard / Xray)."
        ));
    }

    Ok(parse_xray_json(val, preferred_name, source_id))
}

fn parse_amnezia_vpn_lines(text: &str, source_id: &str) -> Result<Vec<ProxyNode>> {
    let mut nodes = Vec::new();
    let mut last_err: Option<String> = None;
    for token in text.split_whitespace() {
        if !token.starts_with("vpn://") {
            continue;
        }
        let Some(val) = decode_amnezia_vpn_uri(token) else {
            last_err = Some(
                "Не удалось декодировать ключ vpn:// (проверь, что ключ скопирован целиком)."
                    .into(),
            );
            continue;
        };
        match parse_amnezia_json(&val, source_id) {
            Ok(found) => nodes.extend(found),
            Err(err) => last_err = Some(err),
        }
    }
    if !nodes.is_empty() {
        return Ok(nodes);
    }
    if let Some(err) = last_err {
        return Err(err);
    }
    Ok(Vec::new())
}

/// Parse any pasted or fetched payload: Amnezia `vpn://`, WireGuard/AmneziaWG `.conf`,
/// Clash YAML, Xray JSON, plain share URIs, or base64-encoded share URI list.
pub(crate) fn parse_import_text(text: &str, source_id: &str) -> Vec<ProxyNode> {
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Vec::new();
    }

    // 0a. Amnezia vpn:// static keys
    if trimmed.contains("vpn://") {
        if let Ok(amnezia_nodes) = parse_amnezia_vpn_lines(trimmed, source_id) {
            if !amnezia_nodes.is_empty() {
                return amnezia_nodes;
            }
        }
    }

    // 0b. WireGuard / AmneziaWG .conf INI
    if let Some(wg) = parse_wireguard_conf(trimmed, source_id) {
        return vec![wg];
    }

    // 1. JSON (Xray config, array of Xray configs, or JSON-formatted Clash/Mihomo config with "proxies")
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(arr) = val.as_array() {
                let mut all = Vec::new();
                for item in arr {
                    all.extend(parse_xray_json(item, None, source_id));
                }
                if !all.is_empty() {
                    return all;
                }
            } else {
                if val.get("proxies").and_then(Value::as_array).is_some() {
                    let clash_nodes = parse_clash_yaml(trimmed, source_id);
                    if !clash_nodes.is_empty() {
                        return clash_nodes;
                    }
                }
                let nodes = parse_xray_json(&val, None, source_id);
                if !nodes.is_empty() {
                    return nodes;
                }
            }
        }
    }

    // 2. Clash / Mihomo YAML (`proxies:`)
    if trimmed.contains("proxies:") || trimmed.contains("\"proxies\"") {
        let yaml_nodes = parse_clash_yaml(trimmed, source_id);
        if !yaml_nodes.is_empty() {
            return yaml_nodes;
        }
    }

    // 3. Plain share URIs line by line
    let mut uri_nodes: Vec<ProxyNode> = trimmed
        .lines()
        .filter_map(|line| parse_share_uri(line, source_id))
        .collect();
    if !uri_nodes.is_empty() {
        return uri_nodes;
    }

    // 4. Base64-encoded subscription body
    if let Some(decoded) = decode_base64_utf8(trimmed) {
        if decoded.contains("proxies:") {
            let yaml_nodes = parse_clash_yaml(&decoded, source_id);
            if !yaml_nodes.is_empty() {
                return yaml_nodes;
            }
        }
        uri_nodes = decoded
            .lines()
            .filter_map(|line| parse_share_uri(line, source_id))
            .collect();
        if !uri_nodes.is_empty() {
            return uri_nodes;
        }
    }

    Vec::new()
}

// ------------------------------------------------------------------ Network fetch

fn fetch_subscription_body(raw_url: &str) -> Result<String> {
    let parsed = Url::parse(raw_url).map_err(|_| "Некорректный URL подписки.")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Поддерживаются только http:// и https:// ссылки подписок.".into());
    }
    let curl = if cfg!(windows) {
        let root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("curl.exe")
    } else {
        PathBuf::from("curl")
    };
    let mut cmd = Command::new(curl);
    cmd.args([
        "-fsSL",
        "--max-time",
        "15",
        "--connect-timeout",
        "8",
        "--max-filesize",
        &MAX_FETCH_BYTES.to_string(),
        "-A",
        "clash-verge/v2.2.0",
        raw_url,
    ]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd
        .output()
        .map_err(|_| "Не удалось запустить curl для загрузки подписки.")?;
    if !output.status.success() {
        return Err("Не удалось скачать подписку (проверь ссылку и доступность сети).".into());
    }
    String::from_utf8(output.stdout)
        .map_err(|_| "Ответ сервера подписки не в кодировке UTF-8.".into())
}

// ------------------------------------------------------------------ Mutations

pub(crate) fn import_text(text: &str) -> Result<(ProfilesView, ImportReport)> {
    let _lock = lock_config()?;
    let mut store = load_store()?;
    let parsed = if text.contains("vpn://") {
        let amnezia = parse_amnezia_vpn_lines(text, "manual")?;
        if !amnezia.is_empty() {
            amnezia
        } else {
            parse_import_text(text, "manual")
        }
    } else {
        parse_import_text(text, "manual")
    };
    if parsed.is_empty() {
        return Err(
            "Не удалось распознать ключи. Поддерживаются vless://, vmess://, trojan://, ss://, hy2://, tuic://, vpn:// (Amnezia), AmneziaWG/WireGuard .conf, Clash YAML и Xray JSON."
                .into(),
        );
    }
    let existing_ids: HashSet<String> = store.nodes.iter().map(|n| n.id.clone()).collect();
    let mut added = 0;
    let mut skipped = 0;
    for node in parsed {
        if existing_ids.contains(&node.id) {
            skipped += 1;
        } else {
            store.nodes.push(node);
            added += 1;
        }
    }
    deduplicate_names(&mut store.nodes);
    ensure_active(&mut store);
    save_store(&store)?;
    Ok((
        to_view(&store),
        ImportReport {
            added_nodes: added,
            added_subscriptions: 0,
            skipped,
            note: None,
        },
    ))
}

pub(crate) fn add_subscription(
    name: Option<String>,
    url: String,
) -> Result<(ProfilesView, ImportReport)> {
    let url = url.trim().to_owned();
    let parsed = Url::parse(&url).map_err(|_| "Некорректный URL подписки.")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Ссылка подписки должна начинаться с http:// или https://.".into());
    }
    let sub_name = name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host_hint_of(&url));
    let sub_id = format!("sub_{}", fnv1a_hex(&[&url]));

    let fetch_result = fetch_subscription_body(&url);
    let _lock = lock_config()?;
    let mut store = load_store()?;

    let (nodes, last_error) = match fetch_result {
        Ok(body) => {
            let parsed_nodes = parse_import_text(&body, &sub_id);
            if parsed_nodes.is_empty() {
                (
                    Vec::new(),
                    Some("Подписка загружена, но узлы не распознаны.".into()),
                )
            } else {
                (parsed_nodes, None)
            }
        }
        Err(err) => (Vec::new(), Some(err)),
    };

    let added_nodes = nodes.len();
    let sub = Subscription {
        id: sub_id.clone(),
        name: sub_name,
        url,
        enabled: true,
        updated_at: now_ms(),
        node_count: added_nodes,
        last_error: last_error.clone(),
    };
    let mut added_subscriptions = 0;
    if let Some(existing) = store.subscriptions.iter_mut().find(|s| s.id == sub_id) {
        *existing = sub;
    } else {
        store.subscriptions.push(sub);
        added_subscriptions = 1;
    }
    if !nodes.is_empty() {
        store.nodes.retain(|n| n.source_id != sub_id);
        store.nodes.extend(nodes);
    }
    deduplicate_names(&mut store.nodes);
    ensure_active(&mut store);
    save_store(&store)?;
    Ok((
        to_view(&store),
        ImportReport {
            added_nodes,
            added_subscriptions,
            skipped: 0,
            note: last_error,
        },
    ))
}

pub(crate) fn refresh_subscription(sub_id: &str) -> Result<(ProfilesView, ImportReport)> {
    let url = {
        let store = load_store()?;
        store
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .map(|s| s.url.clone())
            .ok_or("Подписка не найдена.")?
    };
    let fetch_result = fetch_subscription_body(&url);
    let _lock = lock_config()?;
    let mut store = load_store()?;
    let Some(sub) = store.subscriptions.iter_mut().find(|s| s.id == sub_id) else {
        return Err("Подписка не найдена.".into());
    };
    let (added_nodes, note) = match fetch_result {
        Ok(body) => {
            let parsed = parse_import_text(&body, sub_id);
            if parsed.is_empty() {
                let err = "Подписка скачалась, но узлы не распознаны.".to_string();
                sub.last_error = Some(err.clone());
                sub.updated_at = now_ms();
                (0, Some(err))
            } else {
                let count = parsed.len();
                sub.node_count = count;
                sub.last_error = None;
                sub.updated_at = now_ms();
                store.nodes.retain(|n| n.source_id != sub_id);
                store.nodes.extend(parsed);
                (count, None)
            }
        }
        Err(err) => {
            sub.last_error = Some(err.clone());
            sub.updated_at = now_ms();
            (0, Some(err))
        }
    };
    deduplicate_names(&mut store.nodes);
    ensure_active(&mut store);
    save_store(&store)?;
    Ok((
        to_view(&store),
        ImportReport {
            added_nodes,
            added_subscriptions: 0,
            skipped: 0,
            note,
        },
    ))
}

pub(crate) fn delete_subscription(sub_id: &str) -> Result<ProfilesView> {
    let _lock = lock_config()?;
    let mut store = load_store()?;
    store.subscriptions.retain(|s| s.id != sub_id);
    store.nodes.retain(|n| n.source_id != sub_id);
    ensure_active(&mut store);
    save_store(&store)?;
    Ok(to_view(&store))
}

pub(crate) fn delete_node(node_id: &str) -> Result<ProfilesView> {
    let _lock = lock_config()?;
    let mut store = load_store()?;
    store.nodes.retain(|n| n.id != node_id);
    ensure_active(&mut store);
    save_store(&store)?;
    Ok(to_view(&store))
}

pub(crate) fn select_node(node_id: &str) -> Result<(ProfilesView, String)> {
    let _lock = lock_config()?;
    let mut store = load_store()?;
    if node_id == AUTO_NODE_ID {
        if store.nodes.is_empty() {
            return Err("Нет доступных узлов для режима AUTO.".into());
        }
        store.active_node_id = Some(AUTO_NODE_ID.to_owned());
        save_store(&store)?;
        return Ok((to_view(&store), "AUTO".to_owned()));
    }
    let name = store
        .nodes
        .iter()
        .find(|n| n.id == node_id)
        .map(|n| n.name.clone())
        .ok_or("Узел не найден.")?;
    store.active_node_id = Some(node_id.to_owned());
    save_store(&store)?;
    Ok((to_view(&store), name))
}

/// Import active subscriptions and nodes from local `v2RayTun` preferences.
pub(crate) fn import_from_v2raytun() -> Result<(ProfilesView, ImportReport)> {
    let path = v2raytun_prefs_path()
        .ok_or("Файл настроек v2RayTun (shared_preferences.json) не найден.")?;
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let prefs: Value = serde_json::from_str(&raw)
        .map_err(|_| "Не удалось прочитать shared_preferences.json v2RayTun.")?;
    let obj = prefs
        .as_object()
        .ok_or("Некорректный формат shared_preferences.json.")?;

    let _lock = lock_config()?;
    let mut store = load_store()?;

    let mut expired_sub_ids = HashSet::new();
    let mut sub_id_map: HashMap<String, String> = HashMap::new();
    let mut added_subs = 0;

    for (key, val) in obj {
        let Some(orig_id) = key.strip_prefix("flutter.sub_") else {
            continue;
        };
        let Some(sub_str) = val.as_str() else {
            continue;
        };
        let Ok(sub_json) = serde_json::from_str::<Value>(sub_str) else {
            continue;
        };
        let announce = sub_json
            .get("announce")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if announce.to_lowercase().contains("лимит исчерпан") {
            expired_sub_ids.insert(orig_id.to_owned());
            continue;
        }
        let url = sub_json
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned();
        if url.is_empty() {
            continue;
        }
        let remarks = sub_json
            .get("remarks")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("v2RayTun")
            .to_owned();
        let mapped_id = format!("sub_{}", fnv1a_hex(&[&url]));
        sub_id_map.insert(orig_id.to_owned(), mapped_id.clone());
        if !store.subscriptions.iter().any(|s| s.id == mapped_id) {
            store.subscriptions.push(Subscription {
                id: mapped_id,
                name: remarks,
                url,
                enabled: true,
                updated_at: now_ms(),
                node_count: 0,
                last_error: None,
            });
            added_subs += 1;
        }
    }

    let selected_v2 = obj.get("flutter.selected_config").and_then(Value::as_str);
    let existing_ids: HashSet<String> = store.nodes.iter().map(|n| n.id.clone()).collect();
    let mut added_nodes = 0;
    let mut skipped = 0;
    let mut preferred_active: Option<String> = None;

    for (key, val) in obj {
        let Some(cfg_id) = key.strip_prefix("flutter.config_") else {
            continue;
        };
        let Some(cfg_str) = val.as_str() else {
            continue;
        };
        let Ok(cfg_json) = serde_json::from_str::<Value>(cfg_str) else {
            continue;
        };
        let orig_sub = cfg_json
            .get("subscriptionId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if expired_sub_ids.contains(orig_sub) {
            skipped += 1;
            continue;
        }
        let remarks = cfg_json
            .get("remarks")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if is_info_dummy(remarks) {
            skipped += 1;
            continue;
        }
        let source_id = sub_id_map
            .get(orig_sub)
            .cloned()
            .unwrap_or_else(|| "manual".into());

        let mut parsed = Vec::new();
        if let Some(xf) = cfg_json.get("xrayFullConfig") {
            let xray_val = match xf {
                Value::String(s) => serde_json::from_str::<Value>(s).ok(),
                Value::Object(_) => Some(xf.clone()),
                _ => None,
            };
            if let Some(v) = xray_val {
                parsed.extend(parse_xray_json(
                    &v,
                    (!remarks.is_empty()).then_some(remarks),
                    &source_id,
                ));
            }
        } else if let Some(uri) = cfg_json.get("uri").and_then(Value::as_str) {
            if let Some(node) = parse_share_uri(uri, &source_id) {
                parsed.push(node);
            }
        }

        if parsed.is_empty() {
            skipped += 1;
            continue;
        }
        for node in parsed {
            if selected_v2 == Some(cfg_id) {
                preferred_active = Some(node.id.clone());
            }
            if existing_ids.contains(&node.id) {
                skipped += 1;
            } else {
                store.nodes.push(node);
                added_nodes += 1;
            }
        }
    }

    for sub in &mut store.subscriptions {
        sub.node_count = store.nodes.iter().filter(|n| n.source_id == sub.id).count();
    }
    deduplicate_names(&mut store.nodes);
    if store.active_node_id.is_none() {
        store.active_node_id = preferred_active;
    }
    ensure_active(&mut store);
    save_store(&store)?;

    let note = if !expired_sub_ids.is_empty() {
        Some(format!(
            "Пропущено истёкших подписок v2RayTun: {}.",
            expired_sub_ids.len()
        ))
    } else {
        None
    };

    Ok((
        to_view(&store),
        ImportReport {
            added_nodes,
            added_subscriptions: added_subs,
            skipped,
            note,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_uri() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp#Estonia%20Node";
        let nodes = parse_import_text(uri, "manual");
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.name, "Estonia Node");
        assert_eq!(n.protocol, "vless");
        assert_eq!(n.proxy["type"], "vless");
        assert_eq!(n.proxy["servername"], "www.google.com");
        assert_eq!(n.proxy["reality-opts"]["public-key"], "PUBKEY123");
        assert_eq!(n.proxy["reality-opts"]["short-id"], "abcd");
        assert_eq!(n.proxy["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn parses_hysteria2_and_ss_and_base64() {
        let raw = "hy2://secret@hy.example.com:8443?sni=hy.example.com&insecure=1#FastHY2\nss://YWVzLTI1Ni1nY206cGFzcw==@ss.example.com:8388#MySS";
        let nodes = parse_import_text(raw, "sub_1");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, "hysteria2");
        assert_eq!(nodes[0].proxy["skip-cert-verify"], true);
        assert_eq!(nodes[1].protocol, "ss");
        assert_eq!(nodes[1].proxy["cipher"], "aes-256-gcm");
    }

    #[test]
    fn converts_xray_vless_reality_json() {
        let sample = json!({
            "remarks": "EE Estonia",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "1.2.3.4",
                            "port": 443,
                            "users": [{ "id": "uid-1", "flow": "xtls-rprx-vision" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "yahoo.com",
                            "fingerprint": "chrome",
                            "publicKey": "PK",
                            "shortId": "1234"
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" }
            ]
        });
        let nodes = parse_xray_json(&sample, None, "sub_x");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "EE Estonia");
        assert_eq!(nodes[0].proxy["reality-opts"]["public-key"], "PK");
        assert_eq!(nodes[0].proxy["servername"], "yahoo.com");
    }

    #[test]
    fn deduplicates_proxy_names() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#Same\nvless://11111111-2222-3333-4444-555555555555@b.example.com:443?security=tls#Same";
        let mut nodes = parse_import_text(uri, "manual");
        deduplicate_names(&mut nodes);
        assert_eq!(nodes[0].name, "Same");
        assert_eq!(nodes[1].name, "Same (2)");
        assert_eq!(nodes[1].proxy["name"], "Same (2)");
    }

    #[test]
    fn parses_amneziawg_conf_with_options() {
        let conf = r#"
[Interface]
PrivateKey = PRIVKEY123
Address = 10.8.0.2/32
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 25
H1 = 111
H2 = 222
H3 = 333
H4 = 444

[Peer]
PublicKey = PUBKEY456
PresharedKey = PSK789
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
"#;
        let nodes = parse_import_text(conf, "manual");
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, "amneziawg");
        assert_eq!(n.proxy["type"], "wireguard");
        assert_eq!(n.proxy["ip"], "10.8.0.2");
        assert_eq!(n.proxy["port"], 51820);
        assert_eq!(n.proxy["pre-shared-key"], "PSK789");
        assert_eq!(n.proxy["amnezia-wg-option"]["jc"], 4);
        assert_eq!(n.proxy["amnezia-wg-option"]["h4"], 444);
    }

    #[test]
    fn filters_expired_dummy_nodes() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#%F0%9F%87%B7%F0%9F%87%BA%20%D0%9C%D0%B5%D1%81%D1%82%20%D0%BD%D0%B5%D1%82%20(%D0%BB%D0%B8%D0%BC%D0%B8%D1%82%208)";
        assert!(parse_import_text(uri, "manual").is_empty());
    }

    fn encode_amnezia_vpn_uri(json_val: &Value) -> String {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let raw = serde_json::to_vec(json_val).unwrap();
        let mut buf = (raw.len() as u32).to_be_bytes().to_vec();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        buf.extend_from_slice(&enc.finish().unwrap());
        let mut out = String::from("vpn://");
        for chunk in buf.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 63) as usize] as char);
            out.push(TABLE[((triple >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 63) as usize] as char);
            }
        }
        out
    }

    #[test]
    fn parses_amnezia_vpn_uri_static_awg() {
        let last_cfg = json!({
            "client_priv_key": "PRIVKEY_TEST",
            "server_pub_key": "PUBKEY_TEST",
            "psk_key": "PSK_TEST",
            "hostName": "198.51.100.42",
            "port": 44321,
            "client_ip": "10.8.1.2/32",
            "Jc": "4",
            "Jmin": "40",
            "Jmax": "70",
            "S1": "15",
            "S2": "25",
            "H1": "101",
            "H2": "202",
            "H3": "303",
            "H4": "404",
            "I1": "<b 0xc0ffee>"
        });
        let uri = encode_amnezia_vpn_uri(&json!({
            "description": "Germany AWG",
            "hostName": "198.51.100.42",
            "containers": [{
                "container": "amnezia-awg",
                "awg": { "last_config": last_cfg.to_string() }
            }]
        }));
        let nodes = parse_import_text(&uri, "manual");
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.name, "Germany AWG");
        assert_eq!(n.protocol, "amneziawg");
        assert_eq!(n.proxy["type"], "wireguard");
        assert_eq!(n.proxy["port"], 44321);
        assert_eq!(n.proxy["amnezia-wg-option"]["jc"], 4);
        assert_eq!(n.proxy["amnezia-wg-option"]["i1"], "<b 0xc0ffee>");
    }

    #[test]
    fn detects_amnezia_premium_api_v2_key_with_clear_message() {
        let uri = encode_amnezia_vpn_uri(&json!({
            "name": "Amnezia Premium",
            "config_version": 2,
            "api_config": { "service_type": "amnezia-premium" },
            "auth_data": { "api_key": "dummy" }
        }));
        let err = parse_amnezia_vpn_lines(&uri, "manual").unwrap_err();
        assert!(err.contains("libagw"), "{err}");
    }
}
