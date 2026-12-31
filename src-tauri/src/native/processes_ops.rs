//! Stage 4D service operations: Process groups, find/stop, WFP network blocking via existing worker.
use super::{
    installed,
    view::{
        MatchedProcess, MatchedService, NetworkStateView, ProcessGroupItem, ProcessGroupsSnapshot,
        ProcessRunOutcome, ProcessSelector, Report, SelectorKind,
    },
};
use crate::{
    process_groups::{self, Group, Groups, NetworkState, Selector},
    Result,
};
use serde_json::Value;

fn map_network(state: NetworkState) -> NetworkStateView {
    match state {
        NetworkState::Off => NetworkStateView::Off,
        NetworkState::Blocked => NetworkStateView::Blocked,
        NetworkState::Partial => NetworkStateView::Partial,
    }
}

fn selector_to_view(sel: &Selector) -> ProcessSelector {
    match sel {
        Selector::Name { value } => ProcessSelector {
            kind: SelectorKind::Name,
            value: value.clone(),
            image: String::new(),
        },
        Selector::Path { value } => ProcessSelector {
            kind: SelectorKind::Path,
            value: value.clone(),
            image: String::new(),
        },
        Selector::PackageFamily { value } => ProcessSelector {
            kind: SelectorKind::PackageFamily,
            value: value.clone(),
            image: String::new(),
        },
        Selector::Argument { image, value } => ProcessSelector {
            kind: SelectorKind::Argument,
            value: value.clone(),
            image: image.clone(),
        },
        Selector::Service { value } => ProcessSelector {
            kind: SelectorKind::Service,
            value: value.clone(),
            image: String::new(),
        },
    }
}

fn selector_from_view(sel: &ProcessSelector) -> Selector {
    let value = sel.value.trim().to_owned();
    match sel.kind {
        SelectorKind::Name => Selector::Name { value },
        SelectorKind::Path => Selector::Path { value },
        SelectorKind::PackageFamily => Selector::PackageFamily { value },
        SelectorKind::Argument => Selector::Argument {
            image: sel.image.trim().to_owned(),
            value,
        },
        SelectorKind::Service => Selector::Service { value },
    }
}

fn groups_from_view(items: &[ProcessGroupItem]) -> Groups {
    Groups {
        groups: items
            .iter()
            .map(|g| Group {
                id: g.id.trim().to_owned(),
                title: g.title.trim().to_owned(),
                selectors: g.selectors.iter().map(selector_from_view).collect(),
                includes: g.includes.clone(),
                _legacy_stop_setting: (),
            })
            .collect(),
    }
}

pub(crate) fn load(
    outcome: Option<ProcessRunOutcome>,
    notice: Option<String>,
) -> Result<Report> {
    let config = process_groups::load_process_groups()?;
    let (net_states, network_error) = match process_groups::network_states() {
        Ok(map) => (map, None),
        Err(err) => (Default::default(), Some(err)),
    };
    let groups = config
        .groups
        .iter()
        .map(|g| ProcessGroupItem {
            id: g.id.clone(),
            title: g.title.clone(),
            selectors: g.selectors.iter().map(selector_to_view).collect(),
            includes: g.includes.clone(),
            network_state: net_states
                .get(&g.id)
                .copied()
                .map(map_network)
                .unwrap_or(NetworkStateView::Off),
        })
        .collect();
    Ok(Report::Processes {
        snapshot: ProcessGroupsSnapshot {
            groups,
            trusted: installed(),
            network_error,
        },
        outcome,
        notice,
    })
}

pub(crate) fn save(
    groups: Vec<ProcessGroupItem>,
    original: Vec<ProcessGroupItem>,
) -> Result<Report> {
    let next = groups_from_view(&groups);
    let orig = groups_from_view(&original);
    process_groups::save_process_groups(next, orig)?;
    load(None, Some("Группы процессов сохранены.".into()))
}

fn parse_outcome(id: &str, title: String, stop: bool, value: &Value) -> ProcessRunOutcome {
    let processes: Vec<MatchedProcess> = value
        .get("processes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|p| {
                    let pid = p.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let name = p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("process")
                        .to_owned();
                    let status = p
                        .get("status")
                        .and_then(Value::as_str)
                        .or_else(|| p.get("path").and_then(Value::as_str))
                        .unwrap_or_default()
                        .to_owned();
                    MatchedProcess {
                        pid,
                        name,
                        detail: status,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let services: Vec<MatchedService> = value
        .get("services")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| MatchedService {
                    name: s
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("service")
                        .to_owned(),
                    status: s
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                })
                .collect()
        })
        .unwrap_or_default();
    let note = if processes.is_empty() && services.is_empty() {
        "Совпадений не найдено.".into()
    } else if stop {
        format!(
            "Остановка выполнена: процессов {}, служб {}.",
            processes.len(),
            services.len()
        )
    } else {
        format!(
            "Найдено: процессов {}, служб {}.",
            processes.len(),
            services.len()
        )
    };
    ProcessRunOutcome {
        group_id: id.to_owned(),
        group_title: title,
        stopped: stop,
        processes,
        services,
        note,
    }
}

pub(crate) fn run(
    id: &str,
    stop: bool,
    original: Vec<ProcessGroupItem>,
) -> Result<Report> {
    let title = original
        .iter()
        .find(|g| g.id == id)
        .map(|g| g.title.clone())
        .unwrap_or_else(|| id.to_owned());
    let orig = groups_from_view(&original);
    let raw = process_groups::execute_with_config(id, stop, Some(&orig))?;
    let outcome = parse_outcome(id, title, stop, &raw);
    let notice = outcome.note.clone();
    load(Some(outcome), Some(notice))
}

pub(crate) fn set_network(
    id: &str,
    blocked: bool,
    original: Vec<ProcessGroupItem>,
    parent: isize,
) -> Result<Report> {
    let orig = groups_from_view(&original);
    process_groups::set_network_with_parent(id, blocked, &orig, parent)?;
    let notice = if blocked {
        "Доступ к сети для группы заблокирован (WFP)."
    } else {
        "Доступ к сети для группы восстановлен."
    };
    load(None, Some(notice.into()))
}
