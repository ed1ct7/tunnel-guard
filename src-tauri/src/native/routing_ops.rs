//! Stage 4B service operations: Routing rules, history, core_rules reconciliation, draft recovery.
use super::{
    settings_ops,
    view::{
        CoreRulesKind, CoreRulesStatusView, Report, RoutingSnapshot, RuleHistoryEntry,
        SettingsData,
    },
};
use crate::{
    core_rules::{self, RulesState},
    history, rules,
    settings::{self, CoreMode},
    status, Result,
};

fn map_core_rules(state: core_rules::CoreRulesState) -> CoreRulesStatusView {
    CoreRulesStatusView {
        state: match state.state {
            RulesState::Applied => CoreRulesKind::Applied,
            RulesState::Pending => CoreRulesKind::Pending,
            RulesState::Unknown => CoreRulesKind::Unknown,
        },
        detail: state.detail,
    }
}

pub(crate) fn load(notice: Option<String>) -> Result<Report> {
    let settings = settings::load_settings()?;
    let current_rules = rules::load_rules().unwrap_or_default();
    let vpn_targets = status::read_vpn_targets().unwrap_or_default();
    let core_state = core_rules::state()
        .map(map_core_rules)
        .unwrap_or(CoreRulesStatusView {
            state: CoreRulesKind::Unknown,
            detail: Some("Не удалось проверить состояние правил в ядре.".into()),
        });
    let history_entries: Vec<RuleHistoryEntry> = history::load()
        .into_iter()
        .rev()
        .take(20)
        .map(|h| RuleHistoryEntry {
            at: h.at,
            rules: h.rules,
        })
        .collect();
    let has_recovery_draft = settings::storage_path()
        .map(|dir| dir.join("routing-draft.json").is_file())
        .unwrap_or(false);
    let mixin_warning = if settings.core_mode == CoreMode::ExternalV2rayn {
        rules::mixin_path(&settings)
            .ok()
            .and_then(|path| rules::mixin_content_enabled_for(&path).ok())
            .and_then(|enabled| {
                (!enabled).then(|| {
                    "В v2rayN выключен Enable Mixin Content: сохранённые правила не применятся."
                        .into()
                })
            })
    } else {
        None
    };
    Ok(Report::Routing {
        snapshot: RoutingSnapshot {
            settings: settings_ops::to_view(&settings),
            rules: current_rules,
            vpn_targets,
            core_rules: core_state,
            history: history_entries,
            has_recovery_draft,
            mixin_warning,
        },
        notice,
    })
}

pub(crate) fn save(
    next_rules: Vec<String>,
    original: Vec<String>,
    settings_view: SettingsData,
) -> Result<Report> {
    let expected_settings = settings_ops::from_view(&settings_view);
    rules::edit_rules(Some(expected_settings), Some(original), |_| next_rules)?;
    load(Some("Правила маршрутизации сохранены.".into()))
}

pub(crate) fn reload_core() -> Result<Report> {
    let state = core_rules::reload()?;
    let notice = match state.state {
        RulesState::Applied => "Готово: активное ядро использует сохранённые правила.".into(),
        _ => state
            .detail
            .unwrap_or_else(|| "Ядро перечитало конфигурацию, проверьте статус правил.".into()),
    };
    load(Some(notice))
}

pub(crate) fn recover_draft() -> Result<Report> {
    let recovered = rules::recover_routing_draft()?;
    Ok(Report::RoutingDraftRecovered(recovered))
}
