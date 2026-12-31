//! Stage 4C: Traffic & Errors screen (connections table, search, quick routes,
//! close connections, direct-exit history, core log management).
use super::{
    widgets::{
        button, clamp_offset, danger_button, format_bytes, main_button, pager, readonly_field,
        safe_label, select, text_field, NEXT, PAGE, PREVIOUS,
    },
    ConfirmAction, Effect, Page, Screen, BACK, REFRESH, TRAFFIC,
};
use crate::view::{
    ConnectionItem, CoreLogLevelView, DirectExitItem, Job, LogEntryItem, LogLevelView,
    RouteKindView, TrafficData,
};
use wskit_ui_win::controls::SettingRow;

pub const SUMMARY_ROW: u32 = 600;
pub const TAB_SELECT: u32 = 601;
pub const SEARCH: u32 = 602;
pub const CLOSE_ALL: u32 = 603;
pub const CLEAR_HISTORY: u32 = 604;
pub const LOG_LEVEL: u32 = 605;
pub const LOG_FILTER: u32 = 606;
pub const CLEAR_LOG: u32 = 607;
pub const EMPTY_ROW: u32 = 608;

pub const CONN_ROUTE_BASE: u32 = 6100;
pub const CONN_CLOSE_BASE: u32 = 6400;
pub const HIST_ROUTE_BASE: u32 = 6700;
pub const LOG_ROW_BASE: u32 = 6900;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum TrafficTab {
    #[default]
    All,
    DirectRadar,
    DirectHistory,
    Logs,
    TopProcesses,
}

impl TrafficTab {
    pub fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::DirectRadar => 1,
            Self::DirectHistory => 2,
            Self::Logs => 3,
            Self::TopProcesses => 4,
        }
    }

    pub fn from_index(index: usize) -> Self {
        match index {
            1 => Self::DirectRadar,
            2 => Self::DirectHistory,
            3 => Self::Logs,
            4 => Self::TopProcesses,
            _ => Self::All,
        }
    }
}

#[derive(Default)]
pub struct TrafficState {
    pub snapshot: Option<TrafficData>,
    pub tab: TrafficTab,
    pub query: String,
    pub log_filter: usize, // 0=All, 1=Error, 2=Warn, 3=Info
}

impl TrafficState {
    pub fn filtered_connections(&self) -> Vec<ConnectionItem> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        let needle = self.query.trim().to_lowercase();
        snap.connections
            .iter()
            .filter(|c| {
                if self.tab == TrafficTab::DirectRadar && !c.direct_internet {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                c.process.to_lowercase().contains(&needle)
                    || c.host.to_lowercase().contains(&needle)
                    || c.destination_ip.to_lowercase().contains(&needle)
                    || c.rule.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    pub fn filtered_history(&self) -> Vec<DirectExitItem> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        let needle = self.query.trim().to_lowercase();
        snap.direct_history
            .iter()
            .filter(|d| {
                needle.is_empty()
                    || d.process.to_lowercase().contains(&needle)
                    || d.host.to_lowercase().contains(&needle)
                    || d.destination_ip.to_lowercase().contains(&needle)
                    || d.rule.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }

    pub fn filtered_logs(&self) -> Vec<LogEntryItem> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        let needle = self.query.trim().to_lowercase();
        snap.logs
            .iter()
            .filter(|l| {
                match self.log_filter {
                    1 if l.level != LogLevelView::Error => return false,
                    2 if l.level != LogLevelView::Warn => return false,
                    3 if l.level != LogLevelView::Info => return false,
                    _ => {}
                }
                needle.is_empty() || l.message.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect()
    }
}

fn quick_route_spec(host: &str, process: &str) -> Option<(String, String)> {
    let h = host.trim();
    if !h.is_empty() && h.contains('.') {
        return Some(("DOMAIN-SUFFIX".into(), h.to_owned()));
    }
    let p = process.trim();
    if !p.is_empty() && p.to_ascii_lowercase().ends_with(".exe") {
        return Some(("PROCESS-NAME".into(), p.to_owned()));
    }
    None
}

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        main_button(
            button(
                REFRESH,
                "Обновить трафик и журнал",
                s.error
                    .as_deref()
                    .or(s.notice.as_deref())
                    .unwrap_or("Прочитать активные соединения и записи журнала ядра"),
                "Обновить",
            ),
            false,
        ),
    ];

    let Some(snap) = &s.traffic.snapshot else {
        rows.push(readonly_field(
            SUMMARY_ROW,
            "Загрузка трафика",
            "Опрашиваем контроллер Mihomo и журнал…",
            "Загрузка",
        ));
        return rows;
    };

    let summary_val = if snap.controller_reachable {
        format!(
            "↓ {} · ↑ {}",
            format_bytes(snap.download_total),
            format_bytes(snap.upload_total)
        )
    } else {
        "Контроллер недоступен".into()
    };
    rows.push(readonly_field(
        SUMMARY_ROW,
        "Сводка трафика",
        format!(
            "VPN: {} · напрямую в интернет: {} · отклонено: {} · ошибок/пред.: {}/{}",
            snap.proxy_count,
            snap.direct_internet_count,
            snap.reject_count,
            snap.error_count,
            snap.warn_count
        ),
        summary_val,
    ));

    rows.push(select(
        TAB_SELECT,
        "Раздел монитора",
        "Переключение между соединениями, радаром прямого выхода, историей и журналом",
        vec![
            format!("Все соединения ({})", snap.connections.len()),
            format!("Прямой выход ({})", snap.direct_internet_count),
            format!("История прямых выходов ({})", snap.direct_history.len()),
            format!("Журнал ядра ({})", snap.logs.len()),
            format!("Топ процессов ({})", snap.top_processes.len()),
        ],
        s.traffic.tab.index(),
        true,
    ));

    rows.push(text_field(
        SEARCH,
        "Поиск",
        "Фильтр по процессу, домену, IP или тексту журнала",
        &s.traffic.query,
        false,
        true,
    ));

    match s.traffic.tab {
        TrafficTab::All | TrafficTab::DirectRadar => {
            if snap.controller_reachable && !snap.connections.is_empty() {
                rows.push(danger_button(
                    CLOSE_ALL,
                    "Закрыть все активные соединения",
                    "Принудительно разорвать все открытые потоки (с подтверждением)",
                    "Закрыть все",
                ));
            }
            let list = s.traffic.filtered_connections();
            if list.is_empty() {
                rows.push(readonly_field(
                    EMPTY_ROW,
                    "Соединений нет",
                    if !snap.controller_reachable {
                        "Контроллер ядра недоступен. Подключите VPN и обновите."
                    } else if s.traffic.tab == TrafficTab::DirectRadar {
                        "Прямых выходов в интернет сейчас не обнаружено."
                    } else {
                        "Активных соединений по фильтру не найдено."
                    },
                    "0",
                ));
            } else {
                let offset = clamp_offset(s.offset, list.len());
                for (i, c) in list.iter().skip(offset).take(PAGE).enumerate() {
                    let dest = if !c.host.is_empty() {
                        format!("{}:{}", c.host, c.destination_port)
                    } else {
                        format!("{}:{}", c.destination_ip, c.destination_port)
                    };
                    let proc_name = safe_label(&c.process, "system");
                    let target = if c.route_kind == RouteKindView::Direct {
                        "PROXY"
                    } else {
                        "DIRECT"
                    };
                    let action_caption = if target == "PROXY" {
                        "Через VPN"
                    } else {
                        "Напрямую"
                    };
                    let mut route_btn = button(
                        CONN_ROUTE_BASE + i as u32,
                        format!("{proc_name} → {dest}"),
                        format!(
                            "{} · {} · ↓{} ↑{} · правило: {}",
                            c.route_kind.label(),
                            c.network.to_uppercase(),
                            format_bytes(c.download),
                            format_bytes(c.upload),
                            safe_label(&c.rule, "—")
                        ),
                        action_caption,
                    );
                    route_btn.enabled = quick_route_spec(&c.host, &c.process).is_some();
                    rows.push(route_btn);

                    if snap.controller_reachable {
                        rows.push(danger_button(
                            CONN_CLOSE_BASE + i as u32,
                            format!("Закрыть · {dest}"),
                            format!("Процесс: {proc_name}"),
                            "Закрыть",
                        ));
                    }
                }
                pager(&mut rows, s.offset, list.len());
            }
        }
        TrafficTab::DirectHistory => {
            if !snap.direct_history.is_empty() {
                rows.push(button(
                    CLEAR_HISTORY,
                    "Очистить историю прямых выходов",
                    "Удалить накопленные записи о кратковременных прямых подключениях",
                    "Очистить историю",
                ));
            }
            let list = s.traffic.filtered_history();
            if list.is_empty() {
                rows.push(readonly_field(
                    EMPTY_ROW,
                    "История прямых выходов пуста",
                    "Здесь фиксируются подключения в интернет в обход VPN.",
                    "0",
                ));
            } else {
                let offset = clamp_offset(s.offset, list.len());
                for (i, d) in list.iter().skip(offset).take(PAGE).enumerate() {
                    let dest = if !d.host.is_empty() {
                        format!("{}:{}", d.host, d.destination_port)
                    } else {
                        format!("{}:{}", d.destination_ip, d.destination_port)
                    };
                    let proc_name = safe_label(&d.process, "system");
                    let mut row = button(
                        HIST_ROUTE_BASE + i as u32,
                        format!("{proc_name} → {dest}"),
                        format!("Повторов: {} · правило: {}", d.hits, safe_label(&d.rule, "—")),
                        "Через VPN",
                    );
                    row.enabled = quick_route_spec(&d.host, &d.process).is_some();
                    rows.push(row);
                }
                pager(&mut rows, s.offset, list.len());
            }
        }
        TrafficTab::Logs => {
            rows.push(select(
                LOG_LEVEL,
                "Уровень журнала ядра",
                format!("Размер core.log: {}", format_bytes(snap.log_file_bytes)),
                CoreLogLevelView::ALL
                    .iter()
                    .map(|l| l.label().into())
                    .collect(),
                snap.log_level.index(),
                true,
            ));
            rows.push(select(
                LOG_FILTER,
                "Фильтр записей",
                format!("Ошибок: {} · предупреждений: {}", snap.error_count, snap.warn_count),
                vec![
                    "Все уровни".into(),
                    "Только ошибки".into(),
                    "Предупреждения".into(),
                    "Инфо".into(),
                ],
                s.traffic.log_filter,
                true,
            ));
            rows.push(danger_button(
                CLEAR_LOG,
                "Очистить файл журнала (core.log)",
                "Удалить содержимое лог-файла ядра (с подтверждением)",
                "Очистить лог",
            ));
            let list = s.traffic.filtered_logs();
            if list.is_empty() {
                rows.push(readonly_field(
                    EMPTY_ROW,
                    "Записей журнала нет",
                    "Журнал ядра пуст или записи скрыты фильтром.",
                    "0",
                ));
            } else {
                let offset = clamp_offset(s.offset, list.len());
                for (i, log) in list.iter().skip(offset).take(PAGE).enumerate() {
                    rows.push(readonly_field(
                        LOG_ROW_BASE + i as u32,
                        format!("{} · {}", log.level.label(), safe_label(&log.time, "—")),
                        &log.message,
                        log.level.label(),
                    ));
                }
                pager(&mut rows, s.offset, list.len());
            }
        }
        TrafficTab::TopProcesses => {
            if snap.top_processes.is_empty() {
                rows.push(readonly_field(
                    EMPTY_ROW,
                    "Нет данных по процессам",
                    "Обновите снимок при активном подключении.",
                    "0",
                ));
            } else {
                for (i, p) in snap.top_processes.iter().enumerate() {
                    rows.push(readonly_field(
                        LOG_ROW_BASE + i as u32,
                        safe_label(&p.process, "system"),
                        format!(
                            "Соединений: {} · прямых: {} · ↓{} ↑{}",
                            p.connections,
                            p.direct_count,
                            format_bytes(p.download),
                            format_bytes(p.upload)
                        ),
                        format_bytes(p.download.saturating_add(p.upload)),
                    ));
                }
            }
        }
    }

    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = TRAFFIC;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::TrafficLoad),
        CLOSE_ALL => {
            s.open_confirm(ConfirmAction::TrafficCloseAll, Page::Traffic);
            Effect::None
        }
        CLEAR_HISTORY => s.start(Job::TrafficClearDirectHistory),
        CLEAR_LOG => {
            s.open_confirm(ConfirmAction::TrafficClearLog, Page::Traffic);
            Effect::None
        }
        PREVIOUS | NEXT => {
            s.offset = if id == NEXT {
                s.offset + PAGE
            } else {
                s.offset.saturating_sub(PAGE)
            };
            s.focus = BACK;
            Effect::None
        }
        x if (CONN_ROUTE_BASE..CONN_CLOSE_BASE).contains(&x) => {
            let list = s.traffic.filtered_connections();
            let idx = clamp_offset(s.offset, list.len()) + (x - CONN_ROUTE_BASE) as usize;
            if let Some(c) = list.get(idx).cloned() {
                if let Some((kind, value)) = quick_route_spec(&c.host, &c.process) {
                    let target = if c.route_kind == RouteKindView::Direct {
                        "PROXY"
                    } else {
                        "DIRECT"
                    };
                    return s.start(Job::TrafficQuickRoute {
                        kind,
                        value,
                        target: target.into(),
                        close_id: Some(c.id),
                    });
                }
            }
            Effect::None
        }
        x if (CONN_CLOSE_BASE..HIST_ROUTE_BASE).contains(&x) => {
            let list = s.traffic.filtered_connections();
            let idx = clamp_offset(s.offset, list.len()) + (x - CONN_CLOSE_BASE) as usize;
            if let Some(c) = list.get(idx).cloned() {
                return s.start(Job::TrafficCloseConnection(c.id));
            }
            Effect::None
        }
        x if (HIST_ROUTE_BASE..LOG_ROW_BASE).contains(&x) => {
            let list = s.traffic.filtered_history();
            let idx = clamp_offset(s.offset, list.len()) + (x - HIST_ROUTE_BASE) as usize;
            if let Some(d) = list.get(idx).cloned() {
                if let Some((kind, value)) = quick_route_spec(&d.host, &d.process) {
                    return s.start(Job::TrafficQuickRoute {
                        kind,
                        value,
                        target: "PROXY".into(),
                        close_id: None,
                    });
                }
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn on_select(s: &mut Screen, id: u32, index: usize) -> Effect {
    match id {
        TAB_SELECT => {
            s.traffic.tab = TrafficTab::from_index(index);
            s.offset = 0;
            Effect::None
        }
        LOG_FILTER => {
            s.traffic.log_filter = index;
            s.offset = 0;
            Effect::None
        }
        LOG_LEVEL => {
            let level = CoreLogLevelView::from_index(index);
            s.start(Job::TrafficSetLogLevel(level))
        }
        _ => Effect::None,
    }
}

pub fn on_text(s: &mut Screen, id: u32, value: String) {
    if id == SEARCH {
        s.traffic.query = value;
        s.offset = 0;
    }
}
