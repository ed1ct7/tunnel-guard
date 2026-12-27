use crate::{commands, monitor, process_groups, tray};
use tauri::{AppHandle, Manager, WindowEvent};

pub(crate) fn worker_exit_code() -> Option<i32> {
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--firewall-worker") {
            return Some(crate::windows::elevated_worker(&args[2..]));
        }
        if args.get(1).map(String::as_str) == Some("--wfp-worker") {
            return Some(crate::windows::wfp_worker(&args[2..]));
        }
        if args.get(1).map(String::as_str) == Some("--process-network-worker") {
            return Some(process_groups::group_network_worker(&args[2..]));
        }
        if args.get(1).map(String::as_str) == Some("--core-worker") {
            return Some(crate::managed_core::core_worker(&args[2..]));
        }
    }
    None
}

pub(crate) fn reveal(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    monitor::set_visible(true);
}

pub(crate) fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| reveal(app)))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::load_settings,
            commands::save_settings,
            commands::config_snapshot,
            commands::recover_routing_draft,
            process_groups::load_process_groups,
            process_groups::save_process_groups,
            process_groups::run_process_group,
            process_groups::process_network_states,
            process_groups::set_process_network,
            commands::pick_exe,
            commands::open_client,
            commands::load_rules,
            commands::save_rules,
            commands::vpn_targets,
            commands::guard_status,
            commands::change_protection,
            commands::diagnose,
            commands::core_rules_state,
            commands::reload_core,
            commands::detect_client,
            commands::set_window_visible,
            commands::profiles_load,
            commands::profiles_import_text,
            commands::profiles_add_subscription,
            commands::profiles_refresh_subscription,
            commands::profiles_delete_subscription,
            commands::profiles_delete_node,
            commands::profiles_select_node,
            commands::profiles_import_v2raytun,
            commands::profiles_ping_node,
            commands::managed_core_status,
            commands::managed_core_provision,
            commands::managed_core_start,
            commands::managed_core_stop,
            commands::managed_core_import_mixin,
            commands::traffic_snapshot,
            commands::traffic_close_connection,
            commands::traffic_close_all,
            commands::traffic_quick_route,
            commands::health_check,
            commands::set_core_log_level,
            commands::clear_core_log,
            commands::clear_direct_history,
            commands::mcp_command_path,
            commands::check_update,
            commands::install_update
        ])
        .setup(|app| {
            tray::build_tray(app)?;
            #[cfg(windows)]
            monitor::monitor(app.handle().clone());
            monitor::monitor_config(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                if window.label() == "main" {
                    monitor::set_visible(false);
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("Tunnel Guard startup failed");
}
