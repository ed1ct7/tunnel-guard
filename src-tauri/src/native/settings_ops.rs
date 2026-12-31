//! Stage 3B service operations: Settings, detection, Mixin import, updates, MCP.
use super::{
    connection, map_backend, map_guard_state,
    view::{
        CoreLogLevelView, CoreModeView, DetectionResult, DnsModeView, McpInfo,
        ProtectionBackendView, Report, SettingsData, SettingsSnapshot, TunStackView, UpdateStatus,
    },
};
use crate::{
    detect, managed_core,
    settings::{self, CoreLogLevel, CoreMode, DnsMode, ProtectionBackend, Settings, TunStack},
    status, updater, Result,
};

pub(crate) fn to_view(s: &Settings) -> SettingsData {
    SettingsData {
        client_path: s.client_path.clone(),
        adapter: s.adapter.clone(),
        proxy_port: s.proxy_port,
        protection_backend: map_backend(s.protection_backend),
        core_mode: match s.core_mode {
            CoreMode::ExternalV2rayn => CoreModeView::ExternalV2rayn,
            CoreMode::ManagedMihomo => CoreModeView::ManagedMihomo,
        },
        core_path: s.core_path.clone(),
        controller_port: s.controller_port,
        dns_mode: match s.dns_mode {
            DnsMode::CleanDoh => DnsModeView::CleanDoh,
            DnsMode::System => DnsModeView::System,
        },
        bypass_ru_direct: s.bypass_ru_direct,
        bypass_lan_direct: s.bypass_lan_direct,
        log_level: map_log_level_to_view(s.log_level),
        tun_stack: match s.tun_stack {
            TunStack::Mixed => TunStackView::Mixed,
            TunStack::Gvisor => TunStackView::Gvisor,
        },
        route_exclude_addresses: s.route_exclude_addresses.clone(),
    }
}

pub(crate) fn from_view(s: &SettingsData) -> Settings {
    Settings {
        client_path: s.client_path.trim().to_owned(),
        adapter: s.adapter.trim().to_owned(),
        proxy_port: s.proxy_port,
        protection_backend: match s.protection_backend {
            ProtectionBackendView::GroupPolicy => ProtectionBackend::GroupPolicy,
            ProtectionBackendView::Wfp => ProtectionBackend::Wfp,
        },
        core_mode: match s.core_mode {
            CoreModeView::ExternalV2rayn => CoreMode::ExternalV2rayn,
            CoreModeView::ManagedMihomo => CoreMode::ManagedMihomo,
        },
        core_path: s.core_path.trim().to_owned(),
        controller_port: s.controller_port,
        dns_mode: match s.dns_mode {
            DnsModeView::CleanDoh => DnsMode::CleanDoh,
            DnsModeView::System => DnsMode::System,
        },
        bypass_ru_direct: s.bypass_ru_direct,
        bypass_lan_direct: s.bypass_lan_direct,
        log_level: map_log_level_from_view(s.log_level),
        tun_stack: match s.tun_stack {
            TunStackView::Mixed => TunStack::Mixed,
            TunStackView::Gvisor => TunStack::Gvisor,
        },
        route_exclude_addresses: s
            .route_exclude_addresses
            .iter()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect(),
    }
}

pub(crate) fn map_log_level_to_view(level: CoreLogLevel) -> CoreLogLevelView {
    match level {
        CoreLogLevel::Silent => CoreLogLevelView::Silent,
        CoreLogLevel::Error => CoreLogLevelView::Error,
        CoreLogLevel::Warning => CoreLogLevelView::Warning,
        CoreLogLevel::Info => CoreLogLevelView::Info,
        CoreLogLevel::Debug => CoreLogLevelView::Debug,
    }
}

pub(crate) fn map_log_level_from_view(level: CoreLogLevelView) -> CoreLogLevel {
    match level {
        CoreLogLevelView::Silent => CoreLogLevel::Silent,
        CoreLogLevelView::Error => CoreLogLevel::Error,
        CoreLogLevelView::Warning => CoreLogLevel::Warning,
        CoreLogLevelView::Info => CoreLogLevel::Info,
        CoreLogLevelView::Debug => CoreLogLevel::Debug,
    }
}

fn mcp_info() -> McpInfo {
    let command_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("guardctl.exe")))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "guardctl.exe".into());
    let snippet = serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "tundeck": {
                "command": command_path,
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default();
    McpInfo {
        command_path,
        snippet,
    }
}

pub(crate) fn load(notice: Option<String>, refresh_connection: bool) -> Result<Report> {
    let settings = settings::load_settings()?;
    let guard = status::read_status()?;
    let core_installed = managed_core::status().is_ok_and(|s| s.core_installed);
    let mixin_available = managed_core::find_v2rayn_mixin(None).is_some();
    let conn = if refresh_connection {
        connection().ok()
    } else {
        None
    };
    Ok(Report::Settings {
        snapshot: SettingsSnapshot {
            settings: to_view(&settings),
            guard_state: map_guard_state(guard.state),
            core_installed,
            mixin_available,
            mcp: mcp_info(),
            update: None,
        },
        notice,
        connection: conn,
    })
}

pub(crate) fn save(next: SettingsData, original: SettingsData) -> Result<Report> {
    let orig = from_view(&original);
    let updated = from_view(&next);
    settings::edit_settings(Some(orig), |_| updated)?;
    load(Some("Настройки подключения сохранены.".into()), true)
}

pub(crate) fn detect_client() -> Result<Report> {
    let found = detect::detect_client()?;
    Ok(Report::Detected(DetectionResult {
        client_path: found.settings.as_ref().map(|s| s.client_path.clone()),
        adapter: found.settings.as_ref().map(|s| s.adapter.clone()),
        proxy_port: found.settings.as_ref().map(|s| s.proxy_port),
        candidates: found.candidates,
        note: found.note,
    }))
}

pub(crate) fn import_mixin(path: Option<&str>) -> Result<Report> {
    if !settings::state_allows_settings_edit(status::read_status()?.state) {
        return Err("Сначала выключи защиту.".into());
    }
    let report = managed_core::import_v2rayn_mixin(path)?;
    let notice = format!(
        "Импорт Mixin.yaml: правил +{}, исключений TUN {}, узлов +{}, стек {}.",
        report.added_rules,
        report.route_exclude_count,
        report.added_nodes,
        report.tun_stack.as_mihomo_str()
    );
    load(Some(notice), true)
}

pub(crate) fn check_update() -> Result<Report> {
    let info = updater::check_update()?;
    Ok(Report::UpdateChecked(UpdateStatus {
        current_version: info.current_version,
        latest_version: info.latest_version,
        update_available: info.update_available,
        notes: info.notes,
        asset_name: info.asset_name,
        asset_url: info.asset_url,
        asset_size: info.asset_size,
        expected_sha256: info.expected_sha256,
    }))
}

pub(crate) fn install_update(
    asset_url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
) -> Result<Report> {
    let path = updater::download_and_launch_update(asset_url, asset_name, expected_sha256)?;
    Ok(Report::UpdateLaunched(format!(
        "Установщик запущен: {path}. Закройте TunDeck из трея, если потребуется заменить файлы."
    )))
}
