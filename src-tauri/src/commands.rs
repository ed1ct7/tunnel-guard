use crate::{
    core_rules::{self, CoreRulesState},
    detect::{self, ClientDetection},
    diagnose::{self, Diagnosis},
    health::{self, HealthReport},
    managed_core::{self, ManagedCoreStatus, MixinImportReport, ProvisionResult},
    monitor,
    profiles::{self, ImportReport, ProfilesView},
    rules::{self, ConfigSnapshot},
    settings::{self, CoreLogLevel, CoreMode, Settings},
    status::{self, Action, Status},
    traffic::{self, TrafficSnapshot},
    updater::{self, UpdateInfo},
    Result,
};
use tauri::AppHandle;
#[cfg(windows)]
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tauri::async_runtime::spawn_blocking(job)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub(crate) fn load_settings() -> Result<Settings> {
    settings::load_settings()
}

#[tauri::command]
pub(crate) async fn save_settings(settings: Settings, original: Settings) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        settings::edit_settings(Some(original), |_| settings).map(|_| ())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub(crate) fn config_snapshot() -> Result<ConfigSnapshot> {
    rules::config_snapshot()
}

#[tauri::command]
pub(crate) fn recover_routing_draft() -> Result<Option<Vec<String>>> {
    rules::recover_routing_draft()
}

#[tauri::command]
pub(crate) async fn pick_exe(app: AppHandle) -> Result<Option<String>> {
    let file = tauri::async_runtime::spawn_blocking(move || {
        let dialog = app.dialog().file();
        let dialog = if cfg!(windows) {
            dialog.add_filter("Программы", &["exe"])
        } else {
            dialog
        };
        dialog.blocking_pick_file()
    })
    .await
    .map_err(|error| error.to_string())?;
    file.map(|path| {
        path.into_path()
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(|error| error.to_string())
    })
    .transpose()
}

#[tauri::command]
pub(crate) fn open_client() -> Result<()> {
    settings::open_client()
}

#[tauri::command]
pub(crate) fn load_rules() -> Result<Vec<String>> {
    rules::load_rules()
}

#[tauri::command]
pub(crate) async fn save_rules(
    rules: Vec<String>,
    original: Vec<String>,
    settings: Settings,
) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        rules::edit_rules(Some(settings), Some(original), |_| rules).map(|_| ())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub(crate) async fn vpn_targets() -> Result<Vec<String>> {
    tauri::async_runtime::spawn_blocking(status::read_vpn_targets)
        .await
        .map_err(|error| error.to_string())?
}

/// Fresh read through the shared monitor reader; also emits `guard-state`.
#[tauri::command]
pub(crate) async fn guard_status(app: AppHandle) -> Result<Status> {
    blocking(move || monitor::refresh_now(&app)).await
}

#[tauri::command]
pub(crate) async fn change_protection(app: AppHandle, action: Action) -> Result<()> {
    #[cfg(windows)]
    {
        let window = app
            .get_webview_window("main")
            .ok_or("Окно Tunnel Guard недоступно.")?;
        let parent = window.hwnd().map_err(|error| error.to_string())?.0 as isize;
        let result = blocking(move || {
            let report = move |progress: crate::progress::Progress| {
                let _ = app.emit("guard-progress", progress);
            };
            crate::windows::elevate(action, parent, &report)
        })
        .await;
        monitor::request_refresh();
        result
    }
    #[cfg(not(windows))]
    {
        let _ = (app, action);
        Err("Системный kill switch для этой ОС пока не реализован.".into())
    }
}

#[tauri::command]
pub(crate) async fn diagnose() -> Result<Diagnosis> {
    blocking(diagnose::diagnose).await
}

#[tauri::command]
pub(crate) async fn core_rules_state() -> Result<CoreRulesState> {
    blocking(core_rules::state).await
}

#[tauri::command]
pub(crate) async fn reload_core() -> Result<CoreRulesState> {
    blocking(core_rules::reload).await
}

#[tauri::command]
pub(crate) async fn detect_client() -> Result<ClientDetection> {
    blocking(detect::detect_client).await
}

#[tauri::command]
pub(crate) fn set_window_visible(visible: bool) {
    monitor::set_visible(visible);
}

#[tauri::command]
pub(crate) async fn profiles_load() -> Result<ProfilesView> {
    blocking(profiles::load_view).await
}

#[tauri::command]
pub(crate) async fn profiles_import_text(text: String) -> Result<(ProfilesView, ImportReport)> {
    blocking(move || {
        let res = profiles::import_text(&text)?;
        let _ = managed_core::reload_runtime_config();
        Ok(res)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_add_subscription(
    name: Option<String>,
    url: String,
) -> Result<(ProfilesView, ImportReport)> {
    blocking(move || {
        let res = profiles::add_subscription(name, url)?;
        let _ = managed_core::reload_runtime_config();
        Ok(res)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_refresh_subscription(
    id: String,
) -> Result<(ProfilesView, ImportReport)> {
    blocking(move || {
        let res = profiles::refresh_subscription(&id)?;
        let _ = managed_core::reload_runtime_config();
        Ok(res)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_delete_subscription(id: String) -> Result<ProfilesView> {
    blocking(move || {
        let view = profiles::delete_subscription(&id)?;
        let _ = managed_core::reload_runtime_config();
        Ok(view)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_delete_node(id: String) -> Result<ProfilesView> {
    blocking(move || {
        let view = profiles::delete_node(&id)?;
        let _ = managed_core::reload_runtime_config();
        Ok(view)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_select_node(id: String) -> Result<ProfilesView> {
    blocking(move || managed_core::switch_node(&id)).await
}

#[tauri::command]
pub(crate) async fn profiles_import_v2raytun() -> Result<(ProfilesView, ImportReport)> {
    blocking(|| {
        let res = profiles::import_from_v2raytun()?;
        let _ = managed_core::reload_runtime_config();
        Ok(res)
    })
    .await
}

#[tauri::command]
pub(crate) async fn profiles_ping_node(id: String) -> Result<u64> {
    blocking(move || managed_core::test_node_delay(&id)).await
}

#[tauri::command]
pub(crate) async fn managed_core_status() -> Result<ManagedCoreStatus> {
    blocking(managed_core::status).await
}

#[tauri::command]
pub(crate) async fn managed_core_provision(source_path: Option<String>) -> Result<ProvisionResult> {
    blocking(move || managed_core::provision_core(source_path.as_deref())).await
}

#[tauri::command]
pub(crate) async fn managed_core_start(app: AppHandle) -> Result<ManagedCoreStatus> {
    #[cfg(windows)]
    let parent = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize)
        .unwrap_or(0);
    #[cfg(not(windows))]
    let parent = {
        let _ = &app;
        0isize
    };
    let res = blocking(move || managed_core::start_core(parent)).await;
    monitor::request_refresh();
    res
}

#[tauri::command]
pub(crate) async fn managed_core_stop(app: AppHandle) -> Result<ManagedCoreStatus> {
    #[cfg(windows)]
    let parent = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as isize)
        .unwrap_or(0);
    #[cfg(not(windows))]
    let parent = {
        let _ = &app;
        0isize
    };
    let res = blocking(move || managed_core::stop_core(parent)).await;
    monitor::request_refresh();
    res
}

#[tauri::command]
pub(crate) async fn managed_core_import_mixin(path: Option<String>) -> Result<MixinImportReport> {
    blocking(move || managed_core::import_v2rayn_mixin(path.as_deref())).await
}

#[tauri::command]
pub(crate) async fn traffic_snapshot() -> Result<TrafficSnapshot> {
    blocking(traffic::snapshot).await
}

#[tauri::command]
pub(crate) async fn traffic_close_connection(id: String) -> Result<()> {
    blocking(move || traffic::close_connection(&id)).await
}

#[tauri::command]
pub(crate) async fn traffic_close_all() -> Result<()> {
    blocking(traffic::close_all_connections).await
}

/// 1-click quick routing override from the live Traffic Monitor: adds a rule
/// (`DOMAIN-SUFFIX` or `PROCESS-NAME` -> `PROXY` or `DIRECT`), saves it, and
/// hot-reloads the running core when possible.
#[tauri::command]
pub(crate) async fn traffic_quick_route(
    kind: String,
    value: String,
    target: String,
) -> Result<Vec<String>> {
    blocking(move || {
        let entry = format!("{},{},{}", kind.trim(), value.trim(), target.trim());
        let saved = rules::edit_rules(None, None, |current| rules::upsert_rule(current, entry))?;
        if let Ok(settings) = settings::load_settings() {
            if settings.core_mode == CoreMode::ManagedMihomo {
                let _ = managed_core::reload_runtime_config();
            } else {
                let _ = core_rules::reload();
            }
        }
        Ok(saved)
    })
    .await
}

#[tauri::command]
pub(crate) async fn health_check(include_speed: bool) -> Result<HealthReport> {
    blocking(move || health::run_health_check(include_speed)).await
}

#[tauri::command]
pub(crate) async fn set_core_log_level(level: CoreLogLevel) -> Result<CoreLogLevel> {
    blocking(move || managed_core::set_log_level(level)).await
}

#[tauri::command]
pub(crate) async fn clear_core_log() -> Result<()> {
    blocking(managed_core::clear_log).await
}

#[tauri::command]
pub(crate) async fn clear_direct_history() -> Result<()> {
    blocking(|| {
        traffic::clear_direct_history();
        Ok(())
    })
    .await
}

#[tauri::command]
pub(crate) fn mcp_command_path() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("guardctl.exe")))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "guardctl.exe".into())
}

#[tauri::command]
pub(crate) async fn check_update() -> Result<UpdateInfo> {
    blocking(updater::check_update).await
}

#[tauri::command]
pub(crate) async fn install_update(
    asset_url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<String> {
    blocking(move || {
        updater::download_and_launch_update(&asset_url, &asset_name, expected_sha256.as_deref())
    })
    .await
}
