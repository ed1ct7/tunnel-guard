//! Stage 3A service operations: Profiles, subscriptions, import, provision, latency.
use super::{
    connection, installed, usable,
    view::{
        NodeDelay, NodeItem, ProfilesSnapshot, ProgressEvent, Report, SubscriptionItem,
    },
};
use crate::{
    managed_core, profiles,
    settings::{self, CoreMode},
    Result,
};
use std::{fs, path::Path};

const MAX_IMPORT_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) fn snapshot() -> Result<ProfilesSnapshot> {
    let settings = settings::load_settings()?;
    let is_managed = settings.core_mode == CoreMode::ManagedMihomo;
    let store = profiles::load_store()?;
    let view = profiles::to_view(&store);
    let usable_ids: std::collections::HashSet<&str> = store
        .nodes
        .iter()
        .filter(|n| usable(n))
        .map(|n| n.id.as_str())
        .collect();
    let nodes: Vec<NodeItem> = view
        .nodes
        .into_iter()
        .filter(|n| usable_ids.contains(n.id.as_str()))
        .map(|n| NodeItem {
            id: n.id,
            name: n.name,
            source_id: n.source_id,
            protocol: n.protocol,
            server_hint: n.server_hint,
        })
        .collect();
    let invalid_count = store.nodes.len().saturating_sub(nodes.len());
    let subscriptions: Vec<SubscriptionItem> = view
        .subscriptions
        .into_iter()
        .map(|s| SubscriptionItem {
            id: s.id,
            name: s.name,
            host_hint: s.host_hint,
            enabled: s.enabled,
            updated_at: s.updated_at,
            node_count: s.node_count,
            last_error: s.last_error,
        })
        .collect();
    let (core_running, core_installed, active_proxy, last_error) = if is_managed {
        let core = managed_core::status()?;
        (
            core.running,
            core.core_installed,
            core.active_proxy,
            core.last_error,
        )
    } else {
        (false, false, None, None)
    };
    Ok(ProfilesSnapshot {
        is_managed,
        core_running,
        core_installed,
        trusted: installed(),
        active_proxy,
        active_node_id: view.active_node_id,
        subscriptions,
        nodes,
        invalid_count,
        v2raytun_available: view.v2raytun_available,
        v2rayn_mixin_available: view.v2rayn_mixin_available,
        last_error,
    })
}

pub(crate) fn load(notice: Option<String>, refresh_connection: bool) -> Result<Report> {
    let snap = snapshot()?;
    let conn = if refresh_connection {
        connection().ok()
    } else {
        None
    };
    Ok(Report::Profiles {
        snapshot: snap,
        notice,
        connection: conn,
    })
}

pub(crate) fn import_text(text: &str) -> Result<Report> {
    let (_, report) = profiles::import_text(text)?;
    let _ = managed_core::reload_runtime_config();
    let notice = if report.skipped > 0 {
        format!(
            "Импортировано серверов: {} (пропущено дублей: {}).",
            report.added_nodes, report.skipped
        )
    } else {
        format!("Импортировано серверов: {}.", report.added_nodes)
    };
    load(Some(notice), true)
}

pub(crate) fn import_file(path_str: &str) -> Result<Report> {
    let path = Path::new(path_str);
    let meta = fs::metadata(path).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
    if !meta.is_file() {
        return Err("Выбранный путь не является файлом.".into());
    }
    if meta.len() > MAX_IMPORT_FILE_BYTES {
        return Err("Файл слишком большой (максимум 2 МиБ).".into());
    }
    let text = fs::read_to_string(path)
        .map_err(|_| "Файл должен быть текстовым в кодировке UTF-8.".to_string())?;
    import_text(&text)
}

pub(crate) fn add_subscription(name: Option<String>, url: String) -> Result<Report> {
    let (_, report) = profiles::add_subscription(name, url)?;
    let _ = managed_core::reload_runtime_config();
    let notice = match report.note {
        Some(note) => format!("Подписка сохранена (+{}). {}", report.added_nodes, note),
        None => format!("Подписка добавлена. Загружено серверов: {}.", report.added_nodes),
    };
    load(Some(notice), true)
}

pub(crate) fn refresh_subscription(id: &str) -> Result<Report> {
    let (_, report) = profiles::refresh_subscription(id)?;
    let _ = managed_core::reload_runtime_config();
    let notice = match report.note {
        Some(note) => note,
        None => format!("Подписка обновлена. Серверов: {}.", report.added_nodes),
    };
    load(Some(notice), true)
}

pub(crate) fn delete_subscription(id: &str) -> Result<Report> {
    profiles::delete_subscription(id)?;
    let _ = managed_core::reload_runtime_config();
    load(Some("Подписка удалена.".into()), true)
}

pub(crate) fn delete_node(id: &str) -> Result<Report> {
    profiles::delete_node(id)?;
    let _ = managed_core::reload_runtime_config();
    load(Some("Сервер удалён.".into()), true)
}

pub(crate) fn switch_node(id: &str) -> Result<Report> {
    managed_core::switch_node(id)?;
    load(Some("Активный сервер обновлён.".into()), true)
}

pub(crate) fn import_v2raytun() -> Result<Report> {
    let (_, report) = profiles::import_from_v2raytun()?;
    let _ = managed_core::reload_runtime_config();
    let notice = format!(
        "Импорт v2RayTun: серверов +{}, подписок +{}.",
        report.added_nodes, report.added_subscriptions
    );
    load(Some(notice), true)
}

pub(crate) fn import_mixin() -> Result<Report> {
    if !settings::state_allows_settings_edit(crate::status::read_status()?.state) {
        return Err("Сначала выключи защиту.".into());
    }
    let report = managed_core::import_v2rayn_mixin(None)?;
    let notice = format!(
        "Импорт Mixin.yaml: правил +{}, исключений TUN {}, узлов +{}.",
        report.added_rules, report.route_exclude_count, report.added_nodes
    );
    load(Some(notice), true)
}

pub(crate) fn provision_core(source: Option<&str>) -> Result<Report> {
    let res = managed_core::provision_core(source)?;
    let wintun = if res.copied_wintun {
        "с wintun.dll"
    } else {
        "без wintun.dll"
    };
    let notice = format!("Встроенное ядро подготовлено ({wintun}): {}.", res.core_path);
    load(Some(notice), true)
}

pub(crate) fn ping_node(id: &str) -> Result<Report> {
    let delay = match managed_core::test_node_delay(id) {
        Ok(ms) => NodeDelay::Ms(ms),
        Err(_) => NodeDelay::Failed,
    };
    Ok(Report::NodePing {
        node_id: id.to_owned(),
        delay,
    })
}

pub(crate) fn ping_all<F>(ids: &[String], on_progress: &F) -> Result<Report>
where
    F: Fn(ProgressEvent) + Sync,
{
    let total = ids.len();
    let mut results = Vec::with_capacity(total);
    for (idx, id) in ids.iter().enumerate() {
        let delay = match managed_core::test_node_delay(id) {
            Ok(ms) => NodeDelay::Ms(ms),
            Err(_) => NodeDelay::Failed,
        };
        on_progress(ProgressEvent::PingProgress {
            done: idx + 1,
            total,
            node_id: id.clone(),
            delay,
        });
        results.push((id.clone(), delay));
    }
    Ok(Report::PingAllDone { results })
}
