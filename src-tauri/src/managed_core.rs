//! Managed Mihomo core lifecycle, leak-free config generation, node switching,
//! and latency testing.

use crate::{
    http,
    profiles::{self, ProfilesStore, AUTO_NODE_ID},
    rules::{self, DIRECT_DEFAULT},
    settings::{
        atomic_write, core_exe_path, load_settings, lock_config, managed_core_default_path,
        storage, storage_path, CoreLogLevel, CoreMode, DnsMode, Settings, TunStack,
    },
    Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, DETACHED_PROCESS};

const RUNTIME_DIR: &str = "runtime";
const CONFIG_FILE: &str = "config.yaml";
const LOG_FILE: &str = "core.log";
const PID_FILE: &str = "core.pid";
const MANAGED_RULES_FILE: &str = "managed-rules.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ManagedCoreStatus {
    pub running: bool,
    pub version: Option<String>,
    pub active_proxy: Option<String>,
    pub controller_port: u16,
    pub proxy_port: u16,
    pub adapter: String,
    pub core_installed: bool,
    pub core_path: String,
    pub node_count: usize,
    pub last_error: Option<String>,
    pub installed_for_all_users: bool,
    pub tun_stack: TunStack,
    pub route_exclude_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MixinImportReport {
    pub source_path: String,
    pub added_rules: usize,
    pub route_exclude_count: usize,
    pub added_nodes: usize,
    pub tun_stack: TunStack,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProvisionResult {
    pub core_path: String,
    pub copied_wintun: bool,
    pub source: String,
}

pub(crate) fn runtime_dir() -> Result<PathBuf> {
    let dir = storage()?.join(RUNTIME_DIR);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

pub(crate) fn config_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join(CONFIG_FILE))
}

pub(crate) fn log_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join(LOG_FILE))
}

pub(crate) fn pid_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join(PID_FILE))
}

pub(crate) fn managed_rules_path() -> Result<PathBuf> {
    Ok(storage()?.join(MANAGED_RULES_FILE))
}

pub(crate) fn load_managed_rules() -> Result<Vec<String>> {
    let path = managed_rules_path()?;
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| "Файл правил managed-rules.json повреждён.".into()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.to_string()),
    }
}

pub(crate) fn save_managed_rules(rules: &[String]) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(rules).map_err(|e| e.to_string())?;
    atomic_write(&managed_rules_path()?, &bytes)
}

/// Candidate locations on disk where an existing `mihomo.exe` might already live.
fn candidate_mihomo_paths(settings: &Settings) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(def) = managed_core_default_path() {
        paths.push(def);
    }
    if !settings.core_path.trim().is_empty() {
        paths.push(PathBuf::from(settings.core_path.trim()));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("core").join("mihomo.exe"));
            paths.push(dir.join("mihomo.exe"));
        }
    }
    if !settings.client_path.trim().is_empty() {
        if let Some(dir) = Path::new(settings.client_path.trim()).parent() {
            paths.push(dir.join("bin").join("mihomo").join("mihomo.exe"));
        }
    }
    #[cfg(windows)]
    for running in crate::windows::running_images("v2rayN.exe")
        .into_iter()
        .flatten()
    {
        if let Some(dir) = running.parent() {
            paths.push(dir.join("bin").join("mihomo").join("mihomo.exe"));
        }
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        paths.push(
            PathBuf::from(local)
                .join("Programs")
                .join("v2rayN")
                .join("bin")
                .join("mihomo")
                .join("mihomo.exe"),
        );
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        paths.push(
            PathBuf::from(pf)
                .join("v2rayN")
                .join("bin")
                .join("mihomo")
                .join("mihomo.exe"),
        );
    }
    paths
}

/// Ensure `%LOCALAPPDATA%\TunnelGuard\core\mihomo.exe` (and `wintun.dll`) exist.
pub(crate) fn provision_core(source_override: Option<&str>) -> Result<ProvisionResult> {
    let settings = load_settings()?;
    let target_exe = managed_core_default_path()?;
    let target_dir = target_exe
        .parent()
        .ok_or("Не удалось определить папку ядра Tunnel Guard.")?;
    fs::create_dir_all(target_dir).map_err(|e| e.to_string())?;

    let source = if let Some(raw) = source_override.filter(|s| !s.trim().is_empty()) {
        let p = PathBuf::from(raw.trim());
        if !p.is_file() {
            return Err(format!("Файл ядра не найден: {}", p.display()));
        }
        p
    } else {
        candidate_mihomo_paths(&settings)
            .into_iter()
            .find(|p| p.is_file())
            .ok_or("mihomo.exe не найден автоматически. Укажи путь к mihomo.exe вручную.")?
    };

    if source != target_exe {
        fs::copy(&source, &target_exe)
            .map_err(|e| format!("Не удалось скопировать mihomo.exe: {e}"))?;
    }

    let mut copied_wintun = target_dir.join("wintun.dll").is_file();
    if let Some(src_dir) = source.parent() {
        let src_wintun = src_dir.join("wintun.dll");
        if src_wintun.is_file() && src_dir != target_dir {
            let _ = fs::copy(&src_wintun, target_dir.join("wintun.dll"));
            copied_wintun = target_dir.join("wintun.dll").is_file();
        }
        // Copy optional geo databases if present nearby
        if let Ok(rt) = runtime_dir() {
            for asset in ["geoip.dat", "geosite.dat", "country.mmdb", "GeoIP.dat"] {
                let candidate = src_dir.join(asset);
                if candidate.is_file() && !rt.join(asset).is_file() {
                    let _ = fs::copy(&candidate, rt.join(asset));
                }
            }
        }
    }

    // Also copy wintun.dll into runtime_dir (Mihomo resolves wintun relative to exe or -d dir)
    if target_dir.join("wintun.dll").is_file() {
        if let Ok(rt) = runtime_dir() {
            let _ = fs::copy(target_dir.join("wintun.dll"), rt.join("wintun.dll"));
        }
    }

    Ok(ProvisionResult {
        core_path: target_exe.to_string_lossy().into_owned(),
        copied_wintun,
        source: source.to_string_lossy().into_owned(),
    })
}

/// Build the complete Mihomo YAML configuration for ManagedMihomo mode.
pub(crate) fn build_config_yaml(
    settings: &Settings,
    store: &ProfilesStore,
    user_rules: &[String],
) -> Result<String> {
    if store.nodes.is_empty() {
        return Err(
            "Нет ни одного VPN-узла. Импортируй подписку, ключ или профили из v2RayTun во вкладке «Профили и VPN»."
                .into(),
        );
    }

    let mut nodes = store.nodes.clone();
    profiles::deduplicate_names(&mut nodes);

    // Put active node (or AUTO) first in PROXY selector so Mihomo starts on it immediately
    let auto_selected = store.active_node_id.as_deref() == Some(AUTO_NODE_ID);
    let active_name = if auto_selected {
        "AUTO".to_owned()
    } else {
        store
            .active_node_id
            .as_ref()
            .and_then(|id| nodes.iter().find(|n| &n.id == id))
            .or_else(|| nodes.first())
            .map(|n| n.name.clone())
            .ok_or("Не выбран активный VPN-узел.")?
    };

    let mut ordered_names: Vec<String> = Vec::with_capacity(nodes.len() + 2);
    ordered_names.push(active_name.clone());
    if !auto_selected {
        ordered_names.push("AUTO".into());
    }
    for node in &nodes {
        if node.name != active_name {
            ordered_names.push(node.name.clone());
        }
    }
    ordered_names.push("DIRECT".into());

    let all_node_names: Vec<String> = nodes.iter().map(|n| n.name.clone()).collect();
    let proxies_json: Vec<Value> = nodes.iter().map(|n| n.proxy.clone()).collect();

    let vpn_only = user_rules
        .last()
        .is_some_and(|r| r.trim() == DIRECT_DEFAULT);
    let mut final_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut push_unique = |rule: &str| {
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen_rules.insert(key) {
            final_rules.push(trimmed.to_owned());
        }
    };

    for rule in user_rules {
        if rule.trim() != DIRECT_DEFAULT {
            push_unique(rule);
        }
    }

    if settings.bypass_lan_direct {
        for r in [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,26.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,local,DIRECT",
            "DOMAIN-SUFFIX,lan,DIRECT",
        ] {
            push_unique(r);
        }
    }

    if settings.bypass_ru_direct && !vpn_only {
        for r in [
            "DOMAIN-SUFFIX,ru,DIRECT",
            "DOMAIN-SUFFIX,su,DIRECT",
            "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
            "DOMAIN-SUFFIX,vk.com,DIRECT",
            "DOMAIN-SUFFIX,vk.me,DIRECT",
            "DOMAIN-SUFFIX,vk-cdn.net,DIRECT",
            "DOMAIN-SUFFIX,yandex.net,DIRECT",
            "DOMAIN-SUFFIX,yandex.com,DIRECT",
            "DOMAIN-SUFFIX,yastatic.net,DIRECT",
            "DOMAIN-SUFFIX,ozon.com,DIRECT",
            "DOMAIN-SUFFIX,ozonusercontent.com,DIRECT",
            "DOMAIN-SUFFIX,wbstatic.net,DIRECT",
            "DOMAIN-SUFFIX,sberbank.com,DIRECT",
            "DOMAIN-SUFFIX,avito.st,DIRECT",
        ] {
            push_unique(r);
        }
    }

    final_rules.push(if vpn_only {
        DIRECT_DEFAULT.into()
    } else {
        "MATCH,PROXY".into()
    });

    let dns = match settings.dns_mode {
        DnsMode::CleanDoh => {
            let mut policy = serde_json::Map::new();
            if settings.bypass_ru_direct {
                for pat in ["+.ru", "+.su", "+.xn--p1ai"] {
                    policy.insert(pat.into(), json!(["77.88.8.8#DIRECT"]));
                }
            }
            json!({
                "enable": true,
                "ipv6": false,
                "listen": "127.0.0.1:1053",
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": [
                    "*.lan",
                    "*.local",
                    "localhost.ptlogin2.qq.com",
                    "dns.msftncsi.com",
                    "+.msftconnecttest.com",
                    "+.msftncsi.com",
                    "time.*.com",
                    "ntp.*.com",
                    "+.pool.ntp.org",
                    "stun.*.*"
                ],
                "default-nameserver": ["77.88.8.8", "1.1.1.1", "8.8.8.8"],
                "proxy-server-nameserver": ["77.88.8.8", "1.1.1.1", "8.8.8.8"],
                "nameserver": [
                    "https://1.1.1.1/dns-query#PROXY",
                    "https://dns.google/dns-query#PROXY"
                ],
                "nameserver-policy": policy
            })
        }
        DnsMode::System => json!({
            "enable": true,
            "ipv6": false,
            "enhanced-mode": "redir-host",
            "default-nameserver": ["77.88.8.8", "1.1.1.1"],
            "nameserver": ["1.1.1.1", "8.8.8.8"]
        }),
    };

    let route_exclude: Vec<String> = if !settings.route_exclude_addresses.is_empty() {
        settings
            .route_exclude_addresses
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    } else if settings.bypass_lan_direct {
        vec![
            "127.0.0.0/8".into(),
            "::1/128".into(),
            "10.0.0.0/8".into(),
            "26.0.0.0/8".into(),
            "100.64.0.0/10".into(),
            "169.254.0.0/16".into(),
            "172.16.0.0/12".into(),
            "192.168.0.0/16".into(),
        ]
    } else {
        Vec::new()
    };

    let mut tun_obj = serde_json::Map::new();
    tun_obj.insert("enable".into(), json!(true));
    tun_obj.insert("stack".into(), json!(settings.tun_stack.as_mihomo_str()));
    tun_obj.insert("device".into(), json!(settings.adapter));
    tun_obj.insert("dns-hijack".into(), json!(["any:53", "tcp://any:53"]));
    tun_obj.insert("auto-route".into(), json!(true));
    tun_obj.insert("auto-detect-interface".into(), json!(true));
    tun_obj.insert("strict-route".into(), json!(true));
    if !route_exclude.is_empty() {
        tun_obj.insert("route-exclude-address".into(), json!(route_exclude));
    }

    let config = json!({
        "mixed-port": settings.proxy_port,
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": settings.log_level.as_mihomo_str(),
        "ipv6": false,
        "unified-delay": true,
        "tcp-concurrent": true,
        "find-process-mode": "always",
        "external-controller": format!("127.0.0.1:{}", settings.controller_port),
        "profile": {
            "store-selected": false,
            "store-fake-ip": false
        },
        "tun": Value::Object(tun_obj),
        "dns": dns,
        "proxies": proxies_json,
        "proxy-groups": [
            {
                "name": "PROXY",
                "type": "select",
                "proxies": ordered_names
            },
            {
                "name": "AUTO",
                "type": "url-test",
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50,
                "proxies": all_node_names
            }
        ],
        "rules": final_rules
    });

    serde_yaml::to_string(&config)
        .map_err(|_| "Не удалось сгенерировать YAML-конфиг Mihomo.".into())
}

pub(crate) fn write_runtime_config() -> Result<(PathBuf, String)> {
    let settings = load_settings()?;
    let store = profiles::load_store()?;
    let rules = load_managed_rules()?;
    let yaml = build_config_yaml(&settings, &store, &rules)?;
    let path = config_path()?;
    atomic_write(&path, yaml.as_bytes())?;
    Ok((path, yaml))
}

/// Push updated config into an already running managed Mihomo without restart.
pub(crate) fn reload_runtime_config() -> Result<bool> {
    let settings = load_settings()?;
    if settings.core_mode != CoreMode::ManagedMihomo {
        return Ok(false);
    }
    let (_path, yaml) = write_runtime_config()?;
    match http::put_config_payload(settings.controller_port, &yaml, None) {
        Ok(()) => Ok(true),
        Err(http::ControllerError::Unreachable) => Ok(false),
        Err(err) => Err(err.message()),
    }
}

/// Change Mihomo log level on the fly (`silent`/`error`/`warning`/`info`/`debug`)
/// without restarting the core or disabling protection.
pub(crate) fn set_log_level(level: CoreLogLevel) -> Result<CoreLogLevel> {
    let _lock = lock_config()?;
    let mut settings = load_settings()?;
    settings.log_level = level;
    let bytes = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
    atomic_write(&storage()?.join("settings.json"), &bytes)?;
    if settings.core_mode == CoreMode::ManagedMihomo {
        let _ = write_runtime_config();
    }
    if let Some(port) = active_controller_port(&settings) {
        let secret = active_controller_secret(&settings);
        let _ = http::patch_json(
            port,
            "/configs",
            &json!({ "log-level": level.as_mihomo_str() }),
            secret.as_deref(),
        );
    }
    Ok(level)
}

/// Truncate `runtime/core.log` cleanly to free disk space.
pub(crate) fn clear_log() -> Result<()> {
    let path = log_path()?;
    if path.exists() {
        let _ = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path);
    }
    Ok(())
}

/// Instant active-node switch via `PUT /proxies/PROXY` (plus persisted in `profiles.json`).
pub(crate) fn switch_node(node_id: &str) -> Result<profiles::ProfilesView> {
    let (view, name) = profiles::select_node(node_id)?;
    let settings = load_settings()?;
    if settings.core_mode == CoreMode::ManagedMihomo {
        let _ = write_runtime_config();
        let _ = http::put_json(
            settings.controller_port,
            "/proxies/PROXY",
            &json!({ "name": name }),
            None,
        );
    }
    Ok(view)
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Measure real latency of a single proxy node through the running Mihomo controller.
pub(crate) fn test_node_delay(node_id: &str) -> Result<u64> {
    let settings = load_settings()?;
    let store = profiles::load_store()?;
    let name = store
        .nodes
        .iter()
        .find(|n| n.id == node_id)
        .map(|n| n.name.clone())
        .ok_or("Узел не найден.")?;
    let port = active_controller_port(&settings)
        .ok_or("Сначала запусти VPN-ядро, чтобы замерить задержку.")?;
    let encoded = percent_encode_segment(&name);
    let path =
        format!("/proxies/{encoded}/delay?timeout=5000&url=https://www.gstatic.com/generate_204");
    let resp = http::get_json_timeout(port, &path, None, Duration::from_secs(7))
        .map_err(|err| err.message())?;
    resp.get("delay")
        .and_then(Value::as_u64)
        .ok_or("Узел не ответил в течение 5 секунд.".into())
}

pub(crate) fn active_controller_port(settings: &Settings) -> Option<u16> {
    match settings.core_mode {
        CoreMode::ManagedMihomo => Some(settings.controller_port),
        CoreMode::ExternalV2rayn => {
            let dir = Path::new(&settings.client_path).parent()?;
            crate::core_rules::load_generated(dir, settings.proxy_port)
                .ok()
                .and_then(|g| g.controller_port())
                .or_else(|| settings.proxy_port.checked_add(6))
        }
    }
}

pub(crate) fn active_controller_secret(settings: &Settings) -> Option<String> {
    match settings.core_mode {
        CoreMode::ManagedMihomo => None,
        CoreMode::ExternalV2rayn => {
            let dir = Path::new(&settings.client_path).parent()?;
            crate::core_rules::load_generated(dir, settings.proxy_port)
                .ok()
                .and_then(|g| g.secret())
        }
    }
}

pub(crate) fn status() -> Result<ManagedCoreStatus> {
    let settings = load_settings()?;
    let store = profiles::load_store().unwrap_or_default();
    let core_path_res = core_exe_path(&Settings {
        core_mode: CoreMode::ManagedMihomo,
        ..settings.clone()
    });
    let (core_installed, core_path_str) = match core_path_res {
        Ok(p) => (true, p.to_string_lossy().into_owned()),
        Err(_) => (
            false,
            managed_core_default_path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
    };

    let version_resp = http::get_json(settings.controller_port, "/version", None);
    let (running, version, active_proxy) = match version_resp {
        Ok(v) => {
            let ver = v.get("version").and_then(Value::as_str).map(str::to_owned);
            let active = http::get_json(settings.controller_port, "/proxies/PROXY", None)
                .ok()
                .and_then(|p| p.get("now").and_then(Value::as_str).map(str::to_owned));
            (true, ver, active)
        }
        Err(_) => (false, None, None),
    };

    let last_error = if !running {
        read_last_core_error()
    } else {
        None
    };

    #[cfg(windows)]
    let installed_for_all_users = crate::windows::is_installed_for_all_users();
    #[cfg(not(windows))]
    let installed_for_all_users = true;

    Ok(ManagedCoreStatus {
        running,
        version,
        active_proxy,
        controller_port: settings.controller_port,
        proxy_port: settings.proxy_port,
        adapter: settings.adapter,
        core_installed,
        core_path: core_path_str,
        node_count: store.nodes.len(),
        last_error,
        installed_for_all_users,
        tun_stack: settings.tun_stack,
        route_exclude_count: settings.route_exclude_addresses.len(),
    })
}

/// Find an existing `v2rayN` `Mixin.yaml` on disk.
pub(crate) fn find_v2rayn_mixin(path_override: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = path_override.filter(|s| !s.trim().is_empty()) {
        let p = PathBuf::from(raw.trim());
        return p.is_file().then_some(p);
    }
    let mut candidates = Vec::new();
    if let Ok(settings) = load_settings() {
        if !settings.client_path.trim().is_empty() {
            if let Some(dir) = Path::new(settings.client_path.trim()).parent() {
                candidates.push(dir.join("guiConfigs").join("Mixin.yaml"));
            }
        }
    }
    #[cfg(windows)]
    for running in crate::windows::running_images("v2rayN.exe")
        .into_iter()
        .flatten()
    {
        if let Some(dir) = running.parent() {
            candidates.push(dir.join("guiConfigs").join("Mixin.yaml"));
        }
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local)
                .join("Programs")
                .join("v2rayN")
                .join("guiConfigs")
                .join("Mixin.yaml"),
        );
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        candidates.push(
            PathBuf::from(pf)
                .join("v2rayN")
                .join("guiConfigs")
                .join("Mixin.yaml"),
        );
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Import `prepend-rules`, `tun.route-exclude-address`, `tun.stack`, and any
/// custom YAML proxy profiles from `v2rayN`'s `guiConfigs/` directory into
/// TunDeck's managed Mihomo configuration.
pub(crate) fn import_v2rayn_mixin(path_override: Option<&str>) -> Result<MixinImportReport> {
    let mixin_path = find_v2rayn_mixin(path_override)
        .ok_or("Файл Mixin.yaml от v2rayN не найден. Укажи путь к Mixin.yaml вручную.")?;
    let raw = fs::read(&mixin_path).map_err(|e| format!("Не удалось прочитать Mixin.yaml: {e}"))?;
    let root = rules::parse_mixin(&raw)?;

    let incoming_rules: Vec<String> = rules::read_rules(&root)?
        .into_iter()
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .collect();

    let mut incoming_excludes: Vec<String> = Vec::new();
    let mut incoming_stack: Option<TunStack> = None;
    if let Some(tun) = root.get("tun").and_then(serde_yaml::Value::as_mapping) {
        if let Some(stack) = tun.get("stack").and_then(serde_yaml::Value::as_str) {
            if stack.eq_ignore_ascii_case("gvisor") {
                incoming_stack = Some(TunStack::Gvisor);
            } else if stack.eq_ignore_ascii_case("mixed") {
                incoming_stack = Some(TunStack::Mixed);
            }
        }
        if let Some(seq) = tun
            .get("route-exclude-address")
            .and_then(serde_yaml::Value::as_sequence)
        {
            let mut seen = HashSet::new();
            for item in seq {
                if let Some(cidr) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if seen.insert(cidr.to_ascii_lowercase()) {
                        incoming_excludes.push(cidr.to_owned());
                    }
                }
            }
        }
    }

    // Merge rules into managed-rules.json (preserving MATCH,DIRECT at end if present)
    let (added_rules, route_exclude_count, final_stack) = {
        let _lock = lock_config()?;
        let current = load_managed_rules()?;
        let had_direct_default = current.last().is_some_and(|r| r.trim() == DIRECT_DEFAULT);
        let mut merged: Vec<String> = current
            .into_iter()
            .filter(|r| r.trim() != DIRECT_DEFAULT)
            .map(|r| r.trim().to_owned())
            .collect();
        let mut seen: HashSet<String> = merged.iter().map(|r| r.to_ascii_lowercase()).collect();
        let mut added = 0usize;
        for rule in incoming_rules {
            if rule == DIRECT_DEFAULT {
                continue;
            }
            let key = rule.to_ascii_lowercase();
            if seen.insert(key) {
                merged.push(rule);
                added += 1;
            }
        }
        if had_direct_default {
            merged.push(DIRECT_DEFAULT.into());
        }
        save_managed_rules(&merged)?;

        let mut settings = load_settings()?;
        if !incoming_excludes.is_empty() {
            settings.route_exclude_addresses = incoming_excludes;
        }
        if let Some(stack) = incoming_stack {
            settings.tun_stack = stack;
        }
        let bytes = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
        atomic_write(&storage()?.join("settings.json"), &bytes)?;
        (
            added,
            settings.route_exclude_addresses.len(),
            settings.tun_stack,
        )
    };

    // Also import any sibling custom Mihomo YAML profiles
    let mut added_nodes = 0usize;
    if let Some(gui_dir) = mixin_path.parent() {
        if let Ok(entries) = fs::read_dir(gui_dir) {
            let mut yaml_files: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml")
                        })
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !n.eq_ignore_ascii_case("Mixin.yaml"))
                })
                .collect();
            yaml_files.sort();
            for file in yaml_files {
                if let Ok(text) = fs::read_to_string(&file) {
                    if text.contains("proxies") {
                        if let Ok((_, rep)) = profiles::import_text(&text) {
                            added_nodes += rep.added_nodes;
                        }
                    }
                }
            }
        }
    }

    let _ = reload_runtime_config();

    Ok(MixinImportReport {
        source_path: mixin_path.to_string_lossy().into_owned(),
        added_rules,
        route_exclude_count,
        added_nodes,
        tun_stack: final_stack,
    })
}

fn read_last_core_error() -> Option<String> {
    let path = log_path().ok()?;
    let content = fs::read_to_string(path).ok()?;
    content
        .lines()
        .rev()
        .find(|line| {
            let l = line.to_lowercase();
            l.contains("level=error") || l.contains("level=fatal") || l.contains("erro[")
        })
        .map(|s| s.chars().take(240).collect())
}

// ------------------------------------------------------------------ Process spawn / stop

fn existing_pid_path() -> Result<PathBuf> {
    Ok(storage_path()?.join(RUNTIME_DIR).join(PID_FILE))
}

fn managed_core_candidate_exes(settings: &Settings) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let managed = Settings {
        core_mode: CoreMode::ManagedMihomo,
        ..settings.clone()
    };
    if let Ok(exe) = core_exe_path(&managed) {
        out.push(exe);
    }
    if let Ok(base) = storage_path() {
        let name = if cfg!(windows) {
            "mihomo.exe"
        } else {
            "mihomo"
        };
        let default_exe = base.join("core").join(name);
        #[cfg(windows)]
        let duplicate = out
            .iter()
            .any(|p| crate::windows::same_image_path(p, &default_exe));
        #[cfg(not(windows))]
        let duplicate = out.iter().any(|p| p == &default_exe);
        if !duplicate {
            out.push(default_exe);
        }
    }
    out
}

fn is_mihomo_exe_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("mihomo.exe") || name.eq_ignore_ascii_case("mihomo")
        })
}

#[cfg(windows)]
fn is_managed_mihomo_image(image: &Path, candidates: &[PathBuf]) -> bool {
    candidates
        .iter()
        .any(|candidate| crate::windows::same_image_path(image, candidate))
        || is_mihomo_exe_name(image)
}

#[cfg(windows)]
fn should_remove_pid_file(outcome: crate::windows::TerminateOutcome) -> bool {
    matches!(
        outcome,
        crate::windows::TerminateOutcome::Terminated | crate::windows::TerminateOutcome::NotFound
    )
}

fn is_managed_core_alive(settings: &Settings) -> bool {
    if http::get_json(settings.controller_port, "/version", None).is_ok() {
        return true;
    }
    #[cfg(windows)]
    {
        for exe in managed_core_candidate_exes(settings) {
            if !crate::windows::running_pids_for_image(&exe).is_empty() {
                return true;
            }
        }
    }
    false
}

fn wait_for_core_shutdown(settings: &Settings, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !is_managed_core_alive(settings) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(150));
    }
}

#[cfg(windows)]
fn stop_managed_core_direct(settings: &Settings) -> Result<()> {
    use crate::windows::{
        loopback_tcp_listener_pids, process_image_path, running_pids_for_image, terminate_process,
        TerminateOutcome,
    };

    let candidates = managed_core_candidate_exes(settings);
    let mut attempted_pids: HashSet<u32> = HashSet::new();
    let mut terminated_any = false;
    let mut access_denied = false;

    // 1. Stop PID recorded in runtime/core.pid, preserving the file if termination needs elevation.
    if let Ok(pid_file) = existing_pid_path() {
        if let Ok(text) = fs::read_to_string(&pid_file) {
            match text.trim().parse::<u32>() {
                Ok(pid) if pid != 0 => {
                    let verified_non_mihomo = process_image_path(pid)
                        .is_some_and(|img| !is_managed_mihomo_image(&img, &candidates));
                    if verified_non_mihomo {
                        // PID was recycled by an unrelated process; clear the stale file.
                        let _ = fs::remove_file(&pid_file);
                    } else {
                        attempted_pids.insert(pid);
                        let outcome = terminate_process(pid, Duration::from_secs(5));
                        if outcome == TerminateOutcome::Terminated {
                            terminated_any = true;
                        } else if outcome == TerminateOutcome::AccessDenied {
                            access_denied = true;
                        }
                        if should_remove_pid_file(outcome) {
                            let _ = fs::remove_file(&pid_file);
                        }
                    }
                }
                _ => {
                    let _ = fs::remove_file(&pid_file);
                }
            }
        }
    }

    // 2. Fallback: stop any running process matching TunDeck's managed mihomo.exe path
    //    (covers missing/deleted core.pid or orphaned instances).
    for exe in &candidates {
        for pid in running_pids_for_image(exe) {
            if !attempted_pids.insert(pid) {
                continue;
            }
            match terminate_process(pid, Duration::from_secs(5)) {
                TerminateOutcome::Terminated => terminated_any = true,
                TerminateOutcome::AccessDenied => access_denied = true,
                _ => {}
            }
        }
    }

    let stopped = if terminated_any {
        wait_for_core_shutdown(settings, Duration::from_secs(3))
    } else {
        !is_managed_core_alive(settings)
    };
    if stopped {
        if let Ok(pid_file) = existing_pid_path() {
            let _ = fs::remove_file(pid_file);
        }
        return Ok(());
    }

    // 3. Final fallback: if the Mihomo controller port is still responding, locate the
    //    listening process on 127.0.0.1:<controller_port> and stop it if it is mihomo.exe.
    let mut terminated_fallback = false;
    if http::get_json(settings.controller_port, "/version", None).is_ok() {
        for pid in loopback_tcp_listener_pids(settings.controller_port) {
            if !attempted_pids.insert(pid) {
                continue;
            }
            let allowed = match process_image_path(pid) {
                Some(img) => is_managed_mihomo_image(&img, &candidates),
                None => false,
            };
            if !allowed {
                continue;
            }
            match terminate_process(pid, Duration::from_secs(5)) {
                TerminateOutcome::Terminated => terminated_fallback = true,
                TerminateOutcome::AccessDenied => access_denied = true,
                _ => {}
            }
        }
    }

    let stopped_after_fallback = if terminated_fallback {
        wait_for_core_shutdown(settings, Duration::from_secs(3))
    } else {
        !is_managed_core_alive(settings)
    };
    if stopped_after_fallback {
        if let Ok(pid_file) = existing_pid_path() {
            let _ = fs::remove_file(pid_file);
        }
        return Ok(());
    }

    if access_denied {
        Err(
            "Недостаточно прав для остановки процесса mihomo.exe (требуются права администратора)."
                .into(),
        )
    } else {
        Err("Не удалось остановить ядро Mihomo.".into())
    }
}

#[cfg(not(windows))]
fn stop_managed_core_direct(settings: &Settings) -> Result<()> {
    if let Ok(pid_file) = existing_pid_path() {
        if let Ok(text) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                let output = Command::new("kill").arg(pid.to_string()).output();
                if output.is_ok_and(|o| o.status.success()) {
                    let _ = fs::remove_file(&pid_file);
                }
            } else {
                let _ = fs::remove_file(&pid_file);
            }
        }
    }
    if wait_for_core_shutdown(settings, Duration::from_secs(3)) {
        if let Ok(pid_file) = existing_pid_path() {
            let _ = fs::remove_file(pid_file);
        }
        Ok(())
    } else {
        Err("Не удалось остановить ядро Mihomo.".into())
    }
}

fn spawn_mihomo_direct() -> Result<()> {
    let settings = load_settings()?;
    let exe = core_exe_path(&Settings {
        core_mode: CoreMode::ManagedMihomo,
        ..settings.clone()
    })?;
    let rt = runtime_dir()?;
    let (cfg_path, _) = write_runtime_config()?;

    stop_managed_core_direct(&settings)?;

    let log_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path()?)
        .map_err(|e| format!("Не удалось открыть core.log: {e}"))?;
    let err_file = log_file
        .try_clone()
        .map_err(|e| format!("Не удалось клонировать core.log: {e}"))?;

    let mut cmd = Command::new(&exe);
    cmd.arg("-d")
        .arg(&rt)
        .arg("-f")
        .arg(&cfg_path)
        .current_dir(&rt)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file));
    // Allow Mihomo SSH private-key paths inside %USERPROFILE%\.ssh
    let mut safe_paths = vec![rt.clone()];
    if let Some(profile) = env::var_os("USERPROFILE") {
        let ssh_dir = PathBuf::from(profile).join(".ssh");
        if ssh_dir.is_dir() {
            safe_paths.push(ssh_dir);
        }
    }
    if let Ok(joined) = env::join_paths(&safe_paths) {
        cmd.env("SAFE_PATHS", joined);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);

    let child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить mihomo.exe: {e}"))?;
    let _ = fs::write(pid_path()?, child.id().to_string());

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if http::get_json(settings.controller_port, "/version", None).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    let detail = read_last_core_error().unwrap_or_else(|| "таймаут ожидания контроллера".into());
    Err(format!("Ядро Mihomo не поднялось: {detail}"))
}

/// Entry point for elevated `--core-worker start|stop|restart`.
#[cfg(windows)]
pub(crate) fn core_worker(args: &[String]) -> i32 {
    let action = args.first().map(String::as_str).unwrap_or_default();
    let res = match action {
        "start" | "restart" => spawn_mihomo_direct(),
        "stop" => load_settings().and_then(|s| stop_managed_core_direct(&s)),
        _ => Err("Неизвестная команда core-worker.".into()),
    };
    match res {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

pub(crate) fn start_core(parent_hwnd: isize) -> Result<ManagedCoreStatus> {
    let _lock = lock_config()?;
    // Validate core binary and profiles before triggering UAC
    let settings = load_settings()?;
    let _ = core_exe_path(&Settings {
        core_mode: CoreMode::ManagedMihomo,
        ..settings.clone()
    })?;
    let _ = write_runtime_config()?;
    drop(_lock);

    #[cfg(windows)]
    {
        if crate::windows::is_admin() {
            spawn_mihomo_direct()?;
        } else {
            crate::windows::elevate_core_worker(parent_hwnd, "start")?;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = parent_hwnd;
        spawn_mihomo_direct()?;
    }

    status()
}

pub(crate) fn stop_core(parent_hwnd: isize) -> Result<ManagedCoreStatus> {
    let settings = load_settings()?;
    #[cfg(windows)]
    {
        if crate::windows::is_admin() {
            stop_managed_core_direct(&settings)?;
        } else {
            // Try stopping directly first without deleting core.pid on AccessDenied.
            // If the managed core runs elevated (normal for TUN), escalate to `--core-worker stop`.
            let direct = stop_managed_core_direct(&settings);
            if direct.is_err() || is_managed_core_alive(&settings) {
                crate::windows::elevate_core_worker(parent_hwnd, "stop")?;
                if !wait_for_core_shutdown(&settings, Duration::from_secs(4)) {
                    return Err(
                        "Не удалось остановить ядро Mihomo. Попробуй завершить mihomo.exe от имени администратора."
                            .into(),
                    );
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = parent_hwnd;
        stop_managed_core_direct(&settings)?;
    }
    status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::parse_import_text;

    #[test]
    fn builds_clean_doh_config_with_tun_and_ru_bypass() {
        let mut store = ProfilesStore::default();
        store.nodes = parse_import_text(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=google.com&pbk=PK&sid=12&fp=chrome#Estonia",
            "manual",
        );
        store.active_node_id = Some(store.nodes[0].id.clone());

        let settings = Settings {
            core_mode: CoreMode::ManagedMihomo,
            adapter: "TunnelGuard-TUN".into(),
            proxy_port: 10808,
            controller_port: 19090,
            dns_mode: DnsMode::CleanDoh,
            bypass_ru_direct: true,
            bypass_lan_direct: true,
            ..Settings::default()
        };

        let yaml = build_config_yaml(
            &settings,
            &store,
            &["DOMAIN-SUFFIX,openai.com,PROXY".into()],
        )
        .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed["mixed-port"].as_u64(), Some(10808));
        assert_eq!(
            parsed["external-controller"].as_str(),
            Some("127.0.0.1:19090")
        );
        assert_eq!(parsed["find-process-mode"].as_str(), Some("always"));
        assert_eq!(parsed["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(parsed["tun"]["device"].as_str(), Some("TunnelGuard-TUN"));
        assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
        let rules = parsed["rules"].as_sequence().unwrap();
        assert_eq!(
            rules.first().and_then(|v| v.as_str()),
            Some("DOMAIN-SUFFIX,openai.com,PROXY")
        );
        assert_eq!(rules.last().and_then(|v| v.as_str()), Some("MATCH,PROXY"));
    }

    #[test]
    fn builds_vpn_only_config_ending_in_match_direct() {
        let store = ProfilesStore {
            nodes: parse_import_text(
                "hy2://pass@hy.example.com:443?sni=hy.example.com#Fast",
                "manual",
            ),
            ..ProfilesStore::default()
        };
        let settings = Settings {
            core_mode: CoreMode::ManagedMihomo,
            ..Settings::default()
        };
        let yaml = build_config_yaml(
            &settings,
            &store,
            &[
                "DOMAIN-SUFFIX,chatgpt.com,PROXY".into(),
                DIRECT_DEFAULT.into(),
            ],
        )
        .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        let rules = parsed["rules"].as_sequence().unwrap();
        assert_eq!(rules.last().and_then(|v| v.as_str()), Some("MATCH,DIRECT"));
    }

    #[test]
    fn builds_gvisor_with_route_exclude_auto_and_deduped_rules() {
        let mut store = ProfilesStore {
            nodes: parse_import_text(
                "hy2://pass@hy.example.com:443?sni=hy.example.com#Fast",
                "manual",
            ),
            ..ProfilesStore::default()
        };
        store.active_node_id = Some(AUTO_NODE_ID.into());
        let settings = Settings {
            core_mode: CoreMode::ManagedMihomo,
            tun_stack: TunStack::Gvisor,
            route_exclude_addresses: vec!["10.0.0.0/8".into(), "155.133.224.20/31".into()],
            ..Settings::default()
        };
        let yaml = build_config_yaml(
            &settings,
            &store,
            &[
                "PROCESS-NAME,example.exe,DIRECT\r".into(),
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
            ],
        )
        .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed["tun"]["stack"].as_str(), Some("gvisor"));
        let excl = parsed["tun"]["route-exclude-address"]
            .as_sequence()
            .unwrap();
        assert_eq!(excl.len(), 2);
        let proxy_group = &parsed["proxy-groups"][0]["proxies"];
        assert_eq!(proxy_group[0].as_str(), Some("AUTO"));
        let rules = parsed["rules"].as_sequence().unwrap();
        assert_eq!(rules[0].as_str(), Some("PROCESS-NAME,example.exe,DIRECT"));
        let cidr_count = rules
            .iter()
            .filter(|v| v.as_str() == Some("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"))
            .count();
        assert_eq!(cidr_count, 1);
    }

    #[test]
    fn recognizes_mihomo_executable_names() {
        assert!(is_mihomo_exe_name(Path::new(
            r"C:\Users\Admin\AppData\Local\TunnelGuard\core\mihomo.exe"
        )));
        assert!(is_mihomo_exe_name(Path::new("/usr/local/bin/MIHOMO")));
        assert!(!is_mihomo_exe_name(Path::new(
            r"C:\Windows\System32\notepad.exe"
        )));
    }

    #[cfg(windows)]
    #[test]
    fn preserves_pid_file_when_termination_denied_or_failed() {
        use crate::windows::TerminateOutcome;

        assert!(should_remove_pid_file(TerminateOutcome::Terminated));
        assert!(should_remove_pid_file(TerminateOutcome::NotFound));
        assert!(!should_remove_pid_file(TerminateOutcome::AccessDenied));
        assert!(!should_remove_pid_file(TerminateOutcome::Failed));
    }
}
