//! Stage 4C service operations: Live traffic, quick routes, connection control, direct history, logs.
use super::{
    settings_ops,
    view::{
        ConnectionItem, CoreLogLevelView, DirectExitItem, LogEntryItem, LogLevelView,
        ProcessTrafficItem, Report, RouteKindView, TrafficData,
    },
};
use crate::{
    core_rules, managed_core, rules,
    settings::{self, CoreMode},
    traffic::{self, ConnectionRouteKind, LogLevel},
    Result,
};

pub(crate) fn load(notice: Option<String>) -> Result<Report> {
    let s = traffic::snapshot()?;
    let connections = s
        .connections
        .into_iter()
        .map(|c| ConnectionItem {
            id: c.id,
            process: c.process,
            host: c.host,
            destination_ip: c.destination_ip,
            destination_port: c.destination_port,
            network: c.network,
            rule: c.rule,
            chains: c.chains,
            route_kind: match c.route_kind {
                ConnectionRouteKind::Direct => RouteKindView::Direct,
                ConnectionRouteKind::Proxy => RouteKindView::Proxy,
                ConnectionRouteKind::Reject => RouteKindView::Reject,
            },
            direct_internet: c.direct_internet,
            upload: c.upload,
            download: c.download,
        })
        .collect();
    let direct_history = s
        .direct_history
        .into_iter()
        .map(|d| DirectExitItem {
            key: d.key,
            process: d.process,
            host: d.host,
            destination_ip: d.destination_ip,
            destination_port: d.destination_port,
            rule: d.rule,
            hits: d.hits,
            last_seen: d.last_seen,
        })
        .collect();
    let top_processes = s
        .top_processes
        .into_iter()
        .map(|p| ProcessTrafficItem {
            process: p.process,
            connections: p.connections,
            direct_count: p.direct_count,
            upload: p.upload,
            download: p.download,
        })
        .collect();
    let logs = s
        .logs
        .into_iter()
        .map(|l| LogEntryItem {
            level: match l.level {
                LogLevel::Error => LogLevelView::Error,
                LogLevel::Warn => LogLevelView::Warn,
                LogLevel::Info => LogLevelView::Info,
            },
            time: l.time,
            message: l.message,
        })
        .collect();
    Ok(Report::Traffic {
        snapshot: TrafficData {
            controller_reachable: s.controller_reachable,
            upload_total: s.upload_total,
            download_total: s.download_total,
            connections,
            direct_internet_count: s.direct_internet_count,
            proxy_count: s.proxy_count,
            reject_count: s.reject_count,
            direct_history,
            top_processes,
            logs,
            error_count: s.error_count,
            warn_count: s.warn_count,
            log_level: settings_ops::map_log_level_to_view(s.log_level),
            log_file_bytes: s.log_file_bytes,
        },
        notice,
    })
}

pub(crate) fn close_connection(id: &str) -> Result<Report> {
    traffic::close_connection(id)?;
    load(Some("Соединение закрыто.".into()))
}

pub(crate) fn close_all() -> Result<Report> {
    traffic::close_all_connections()?;
    load(Some("Все активные соединения закрыты.".into()))
}

pub(crate) fn quick_route(
    kind: &str,
    value: &str,
    target: &str,
    close_id: Option<&str>,
) -> Result<Report> {
    let entry = format!("{},{},{}", kind.trim(), value.trim(), target.trim());
    rules::edit_rules(None, None, |current| {
        rules::upsert_rule(current, entry.clone())
    })?;
    if let Ok(settings) = settings::load_settings() {
        if settings.core_mode == CoreMode::ManagedMihomo {
            let _ = managed_core::reload_runtime_config();
        } else {
            let _ = core_rules::reload();
        }
    }
    if let Some(id) = close_id {
        let _ = traffic::close_connection(id);
    }
    load(Some(format!("Быстрый маршрут добавлен: {entry}.")))
}

pub(crate) fn set_log_level(level: CoreLogLevelView) -> Result<Report> {
    managed_core::set_log_level(settings_ops::map_log_level_from_view(level))?;
    load(Some(format!("Уровень журнала: {}.", level.label())))
}

pub(crate) fn clear_log() -> Result<Report> {
    managed_core::clear_log()?;
    load(Some("Журнал ядра очищен.".into()))
}

pub(crate) fn clear_direct_history() -> Result<Report> {
    traffic::clear_direct_history();
    load(Some("История прямых выходов очищена.".into()))
}

pub(crate) fn traffic_summary() -> Result<Report> {
    let s = traffic::snapshot()?;
    if !s.controller_reachable {
        return Err("Контроллер недоступен. Проверьте подключение.".into());
    }
    let mut rows = vec![
        (
            "Соединения".into(),
            format!(
                "Прокси {} · напрямую в интернет {} · отклонено {}",
                s.proxy_count, s.direct_internet_count, s.reject_count
            ),
            format!("Всего {}", s.connections.len()),
        ),
        (
            "Получено".into(),
            format!("Передано {} Б", s.upload_total),
            format!("{} Б", s.download_total),
        ),
        (
            "Журнал ядра".into(),
            format!("Предупреждений {}", s.warn_count),
            format!("Ошибок {}", s.error_count),
        ),
    ];
    rows.extend(s.top_processes.into_iter().take(10).map(|p| {
        (
            if p.process.trim().is_empty() {
                "Процесс не определён".into()
            } else {
                p.process
            },
            format!("Прямых подключений {}", p.direct_count),
            format!("Соединений {}", p.connections),
        )
    }));
    Ok(Report::Details(rows))
}
