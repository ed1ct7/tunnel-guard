//! Stage 4B: Routing screen (rule editor, conflict detection, history, apply & core_rules).
use super::{
    widgets::{
        button, clamp_offset, danger_button, main_button, pager, readonly_field, select,
        text_field, NEXT, PAGE, PREVIOUS,
    },
    ConfirmAction, Effect, FilePickerKind, Page, Screen, BACK, REFRESH, ROUTES,
};
use crate::view::{
    count_rule_changes, detect_conflicts, is_vpn_only, parse_rule_parts, upsert_rule_list,
    validate_rule_value, with_vpn_only_mode, CoreRulesKind, Job, RoutingSnapshot, RuleConflict,
    RuleKind, DIRECT_DEFAULT,
};
use wskit_ui_win::controls::SettingRow;

pub const CORE_STATUS: u32 = 500;
pub const APPLY_CORE: u32 = 501;
pub const MIXIN_WARN: u32 = 502;
pub const RECOVER_DRAFT: u32 = 503;
pub const MODE_SELECT: u32 = 504;
pub const RULE_KIND: u32 = 505;
pub const RULE_VALUE: u32 = 506;
pub const PICK_EXE: u32 = 507;
pub const RULE_TARGET: u32 = 508;
pub const ADD_RULE: u32 = 509;
pub const SAVE: u32 = 510;
pub const DISCARD: u32 = 511;
pub const OPEN_HISTORY: u32 = 512;
pub const FILTER_QUERY: u32 = 513;
pub const FILTER_ROUTE: u32 = 514;
pub const CONFLICTS_HEAD: u32 = 515;
pub const EMPTY_ROW: u32 = 516;

pub const CONFLICT_BASE: u32 = 5100;
pub const RULE_DEL_BASE: u32 = 5200;
pub const HISTORY_RESTORE_BASE: u32 = 5600;

#[derive(Default)]
pub struct RoutingState {
    pub snapshot: Option<RoutingSnapshot>,
    pub draft: Vec<String>,
    pub has_recovery_draft: bool,
    pub kind_index: usize,
    pub new_value: String,
    pub target_index: usize,
    pub form_error: Option<String>,
    pub query: String,
    pub route_filter: usize, // 0=All, 1=VPN, 2=Direct, 3=Reject
}

impl RoutingState {
    pub fn apply_snapshot(&mut self, snap: RoutingSnapshot) {
        self.draft = snap.rules.clone();
        self.has_recovery_draft = snap.has_recovery_draft;
        self.form_error = None;
        self.snapshot = Some(snap);
        self.target_index = 0;
    }

    pub fn dirty(&self) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|sn| sn.rules != self.draft)
    }

    pub fn changes(&self) -> usize {
        self.snapshot
            .as_ref()
            .map_or(0, |sn| count_rule_changes(&sn.rules, &self.draft))
    }

    pub fn conflicts(&self) -> Vec<RuleConflict> {
        let targets = self
            .snapshot
            .as_ref()
            .map(|sn| sn.vpn_targets.as_slice())
            .unwrap_or(&[]);
        detect_conflicts(&self.draft, targets)
    }

    pub fn target_options(&self) -> Vec<(String, String)> {
        let mut opts = vec![
            ("DIRECT".into(), "Напрямую (DIRECT)".into()),
            ("REJECT".into(), "Блокировать (REJECT)".into()),
        ];
        if let Some(snap) = &self.snapshot {
            for t in &snap.vpn_targets {
                if !t.eq_ignore_ascii_case("DIRECT") && !t.eq_ignore_ascii_case("REJECT") {
                    opts.push((t.clone(), format!("VPN: {t}")));
                }
            }
        }
        if opts.len() == 2 {
            opts.push(("PROXY".into(), "VPN: PROXY".into()));
        }
        opts
    }

    pub fn filtered_rules(&self) -> Vec<(usize, String)> {
        let needle = self.query.trim().to_lowercase();
        self.draft
            .iter()
            .enumerate()
            .filter(|(_, r)| r.trim() != DIRECT_DEFAULT)
            .filter(|(_, r)| {
                let route = parse_rule_parts(r).map(|(_, _, t)| t).unwrap_or("");
                match self.route_filter {
                    1 if route.eq_ignore_ascii_case("DIRECT")
                        || route.eq_ignore_ascii_case("REJECT") =>
                    {
                        return false;
                    }
                    2 if !route.eq_ignore_ascii_case("DIRECT") => return false,
                    3 if !route.eq_ignore_ascii_case("REJECT") => return false,
                    _ => {}
                }
                needle.is_empty() || r.to_lowercase().contains(&needle)
            })
            .map(|(i, r)| (i, r.clone()))
            .collect()
    }
}

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        button(
            REFRESH,
            "Перечитать и сверить с ядром",
            s.error
                .as_deref()
                .or(s.notice.as_deref())
                .unwrap_or("Перечитать список правил и проверить состояние активного Mihomo"),
            "Обновить",
        ),
    ];

    let Some(snap) = &s.routing.snapshot else {
        rows.push(readonly_field(
            CORE_STATUS,
            "Загрузка правил",
            "Читаем правила и сверяем с ядром…",
            "Загрузка",
        ));
        return rows;
    };

    if let Some(warn) = &snap.mixin_warning {
        rows.push(readonly_field(
            MIXIN_WARN,
            "Mixin не активен в v2rayN",
            warn,
            "Предупреждение",
        ));
    }

    if s.routing.has_recovery_draft {
        rows.push(button(
            RECOVER_DRAFT,
            "Найден черновик правил",
            "Восстановить сохранённый ранее routing-draft.json",
            "Восстановить",
        ));
    }

    // Core rules reconciliation status
    let (core_val, core_desc) = match snap.core_rules.state {
        CoreRulesKind::Applied => (
            "Совпадает с ядром",
            "Активное ядро Mihomo использует сохранённый список правил.",
        ),
        CoreRulesKind::Pending => (
            "Ожидает применения",
            "Правила сохранены на диске, но работающее ядро использует старый список.",
        ),
        CoreRulesKind::Unknown => (
            "Неизвестно",
            snap.core_rules
                .detail
                .as_deref()
                .unwrap_or("Не удалось сравнить правила с работающим Mihomo."),
        ),
    };
    rows.push(readonly_field(
        CORE_STATUS,
        "Сверка с активным ядром",
        core_desc,
        core_val,
    ));

    let dirty = s.routing.dirty();
    if !dirty && snap.core_rules.state == CoreRulesKind::Pending {
        rows.push(main_button(
            button(
                APPLY_CORE,
                "Применить правила в активном ядре",
                "Передать сохранённые правила в работающий Mihomo без перезапуска клиента",
                "Применить сейчас",
            ),
            false,
        ));
    }

    // Routing mode
    let vpn_only = is_vpn_only(&s.routing.draft);
    rows.push(select(
        MODE_SELECT,
        "Режим трафика вне списка",
        if vpn_only {
            "Через VPN идёт только то, что в списке; остальное — напрямую (MATCH,DIRECT)."
        } else {
            "Правила из списка идут по своему маршруту, остальное решает профиль VPN."
        },
        vec![
            "Как в профиле VPN".into(),
            "Только выбранное через VPN".into(),
        ],
        if vpn_only { 1 } else { 0 },
        true,
    ));

    // Rule editor
    let kind = RuleKind::from_index(s.routing.kind_index);
    rows.push(select(
        RULE_KIND,
        "Тип нового правила",
        "Выберите домен, имя процесса или полный путь к программе",
        RuleKind::ALL.iter().map(|k| k.label().into()).collect(),
        s.routing.kind_index,
        true,
    ));
    rows.push(text_field(
        RULE_VALUE,
        "Значение правила",
        s.routing
            .form_error
            .as_deref()
            .unwrap_or(match kind {
                RuleKind::DomainSuffix => "Домен без https:// и звёздочек, например example.org",
                RuleKind::ProcessName => "Имя процесса с .exe, например steam.exe",
                RuleKind::ProcessPath => "Полный путь к .exe, например C:\\Apps\\app.exe",
            }),
        &s.routing.new_value,
        false,
        true,
    ));
    if kind == RuleKind::ProcessPath {
        rows.push(button(
            PICK_EXE,
            "Выбрать программу (.exe)",
            "Подставить полный путь к исполняемому файлу",
            "Обзор…",
        ));
    }
    let targets = s.routing.target_options();
    rows.push(select(
        RULE_TARGET,
        "Маршрут",
        "Куда направлять совпавший трафик",
        targets.iter().map(|(_, label)| label.clone()).collect(),
        s.routing.target_index,
        true,
    ));
    rows.push(button(
        ADD_RULE,
        "Добавить или обновить правило",
        "Правило с тем же типом и значением заменит существующее",
        "Добавить правило",
    ));

    // Conflict detection panel
    let conflicts = s.routing.conflicts();
    if !conflicts.is_empty() {
        rows.push(readonly_field(
            CONFLICTS_HEAD,
            "Обнаружены конфликты правил",
            "Проверьте перекрытия и противоречия перед сохранением",
            format!("Конфликтов: {}", conflicts.len()),
        ));
        for (i, c) in conflicts.iter().take(6).enumerate() {
            rows.push(readonly_field(
                CONFLICT_BASE + i as u32,
                &c.summary,
                &c.detail,
                "Конфликт",
            ));
        }
    }

    // Save / Discard / History
    let has_primary = !dirty && snap.core_rules.state == CoreRulesKind::Pending;
    let mut save_btn = button(
        SAVE,
        "Сохранить правила",
        if dirty {
            format!("Изменений в черновике: {}", s.routing.changes())
        } else {
            "Нет несохранённых изменений.".into()
        },
        "Сохранить",
    );
    if !has_primary {
        save_btn = main_button(save_btn, false);
    }
    save_btn.enabled = dirty;
    rows.push(save_btn);

    if dirty {
        rows.push(button(
            DISCARD,
            "Отменить изменения черновика",
            "Вернуться к последнему сохранённому списку правил",
            "Сбросить",
        ));
    }

    rows.push(button(
        OPEN_HISTORY,
        "История изменений правил",
        format!("Сохранённых снимков: {}", snap.history.len()),
        "История",
    ));

    // Search & filter rules list
    rows.push(text_field(
        FILTER_QUERY,
        "Поиск в списке правил",
        "Фильтр по домену, процессу или маршруту",
        &s.routing.query,
        false,
        true,
    ));
    rows.push(select(
        FILTER_ROUTE,
        "Фильтр по маршруту",
        "Показать все или только выбранное направление",
        vec![
            "Все маршруты".into(),
            "Через VPN".into(),
            "Напрямую".into(),
            "Блокировать".into(),
        ],
        s.routing.route_filter,
        true,
    ));

    let visible = s.routing.filtered_rules();
    if visible.is_empty() {
        rows.push(readonly_field(
            EMPTY_ROW,
            "Список правил пуст",
            if s.routing.draft.is_empty() {
                "Добавьте первое правило выше."
            } else {
                "По текущему фильтру правил нет."
            },
            "0",
        ));
    } else {
        let offset = clamp_offset(s.offset, visible.len());
        for (i, (orig_idx, rule)) in visible.iter().skip(offset).take(PAGE).enumerate() {
            let (label, desc) = match parse_rule_parts(rule) {
                Some((k, v, t)) => (format!("#{}: {v}", orig_idx + 1), format!("{k} → {t}")),
                None => (format!("#{}", orig_idx + 1), rule.clone()),
            };
            rows.push(danger_button(
                RULE_DEL_BASE + i as u32,
                label,
                desc,
                "Удалить",
            ));
        }
        pager(&mut rows, s.offset, visible.len());
    }

    rows
}

pub fn history_rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![button(
        BACK,
        "Маршрутизация",
        "Вернуться к редактору правил",
        "Назад",
    )];
    let Some(snap) = &s.routing.snapshot else {
        return rows;
    };
    if snap.history.is_empty() {
        rows.push(readonly_field(
            EMPTY_ROW,
            "История пуста",
            "История заполняется автоматически при сохранении правил.",
            "0",
        ));
        return rows;
    }
    let offset = clamp_offset(s.offset, snap.history.len());
    for (i, entry) in snap.history.iter().skip(offset).take(PAGE).enumerate() {
        let preview = entry
            .rules
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        let desc = if preview.is_empty() {
            "Пустой список правил".into()
        } else {
            preview
        };
        rows.push(button(
            HISTORY_RESTORE_BASE + i as u32,
            format!("Снимок #{} ({} правил)", i + 1, entry.rules.len()),
            desc,
            "В черновик",
        ));
    }
    pager(&mut rows, s.offset, snap.history.len());
    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = ROUTES;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::RoutingLoad),
        RECOVER_DRAFT => s.start(Job::RoutingRecoverDraft),
        PICK_EXE => Effect::PickFile(FilePickerKind::RoutingExe),
        ADD_RULE => {
            let kind = RuleKind::from_index(s.routing.kind_index);
            match validate_rule_value(kind, &s.routing.new_value) {
                Ok(val) => {
                    let targets = s.routing.target_options();
                    let target = targets
                        .get(s.routing.target_index)
                        .map(|(code, _)| code.as_str())
                        .unwrap_or("DIRECT");
                    s.routing.draft = upsert_rule_list(&s.routing.draft, kind, &val, target);
                    s.routing.new_value.clear();
                    s.routing.form_error = None;
                    s.notice = Some(format!("Правило добавлено в черновик: {val} → {target}."));
                    s.focus = SAVE;
                }
                Err(msg) => {
                    s.routing.form_error = Some(msg.into());
                    s.focus = RULE_VALUE;
                }
            }
            Effect::None
        }
        SAVE => {
            let Some(snap) = &s.routing.snapshot else {
                return Effect::None;
            };
            if !s.routing.dirty() {
                return Effect::None;
            }
            let turning_on_vpn_only =
                is_vpn_only(&s.routing.draft) && !is_vpn_only(&snap.rules);
            if turning_on_vpn_only {
                s.open_confirm(
                    ConfirmAction::RoutingVpnOnlySave {
                        rules: s.routing.draft.clone(),
                        original: snap.rules.clone(),
                        settings: snap.settings.clone(),
                    },
                    Page::Routing,
                );
                return Effect::None;
            }
            let rules = s.routing.draft.clone();
            let original = snap.rules.clone();
            let settings = snap.settings.clone();
            s.start(Job::RoutingSave {
                rules,
                original,
                settings,
            })
        }
        DISCARD => {
            if let Some(snap) = &s.routing.snapshot {
                s.routing.draft = snap.rules.clone();
                s.routing.form_error = None;
                s.offset = 0;
                s.notice = Some("Изменения черновика отменены.".into());
            }
            Effect::None
        }
        APPLY_CORE => {
            s.open_confirm(ConfirmAction::RoutingReloadCore, Page::Routing);
            Effect::None
        }
        OPEN_HISTORY => {
            s.page = Page::RoutingHistory;
            s.offset = 0;
            s.focus = BACK;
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
        x if x >= RULE_DEL_BASE => {
            let filtered = s.routing.filtered_rules();
            let idx = clamp_offset(s.offset, filtered.len()) + (x - RULE_DEL_BASE) as usize;
            if let Some(orig_idx) = filtered.get(idx).map(|(i, _)| *i) {
                if orig_idx < s.routing.draft.len() {
                    s.routing.draft.remove(orig_idx);
                    s.offset = clamp_offset(s.offset, s.routing.filtered_rules().len());
                    s.notice = Some("Правило удалено из черновика. Нажмите «Сохранить».".into());
                }
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn invoke_history(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Routing;
            s.offset = 0;
            s.focus = OPEN_HISTORY;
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
        x if x >= HISTORY_RESTORE_BASE => {
            let len = s.routing.snapshot.as_ref().map_or(0, |sn| sn.history.len());
            let idx = clamp_offset(s.offset, len) + (x - HISTORY_RESTORE_BASE) as usize;
            if let Some(entry) = s
                .routing
                .snapshot
                .as_ref()
                .and_then(|sn| sn.history.get(idx))
                .cloned()
            {
                s.routing.draft = entry.rules;
                s.page = Page::Routing;
                s.offset = 0;
                s.focus = SAVE;
                s.notice = Some("Снимок из истории загружен в черновик. Проверьте и сохраните.".into());
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn on_select(s: &mut Screen, id: u32, index: usize) {
    match id {
        MODE_SELECT => {
            let vpn_only = index == 1;
            s.routing.draft = with_vpn_only_mode(&s.routing.draft, vpn_only);
        }
        RULE_KIND => {
            s.routing.kind_index = index;
            s.routing.form_error = None;
        }
        RULE_TARGET => {
            s.routing.target_index = index;
        }
        FILTER_ROUTE => {
            s.routing.route_filter = index;
            s.offset = 0;
        }
        _ => (),
    }
}

pub fn on_text(s: &mut Screen, id: u32, value: String) {
    match id {
        RULE_VALUE => {
            s.routing.new_value = value;
            s.routing.form_error = None;
        }
        FILTER_QUERY => {
            s.routing.query = value;
            s.offset = 0;
        }
        _ => (),
    }
}
