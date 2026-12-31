//! Stage 4D: Process Groups screen (groups list, find/stop, WFP network access via worker,
//! group editor with selectors and cycle-safe includes).
use super::{
    widgets::{
        button, clamp_offset, danger_button, main_button, pager, readonly_field, safe_label,
        select, text_field, toggle, NEXT, PAGE, PREVIOUS,
    },
    ConfirmAction, Effect, FilePickerKind, Page, Screen, BACK, PROCESSES, REFRESH,
};
use crate::view::{
    forbidden_includes, validate_group_draft, validate_selector, Job, NetworkStateView,
    ProcessGroupItem, ProcessGroupsSnapshot, ProcessRunOutcome, ProcessSelector, SelectorKind,
};
use wskit_ui_win::controls::SettingRow;

pub const NEW_GROUP: u32 = 700;
pub const NET_ERROR: u32 = 701;
pub const OUTCOME_HEAD: u32 = 702;
pub const EMPTY_ROW: u32 = 703;

// Editor fixed IDs
pub const EDIT_ID: u32 = 710;
pub const EDIT_TITLE: u32 = 711;
pub const SEL_KIND: u32 = 712;
pub const SEL_IMAGE: u32 = 713;
pub const SEL_VALUE: u32 = 714;
pub const PICK_EXE: u32 = 715;
pub const SEL_ADD: u32 = 716;
pub const EDIT_SAVE: u32 = 717;
pub const EDIT_DELETE: u32 = 718;
pub const EDIT_ERROR: u32 = 719;

// Dynamic row ranges
pub const OUTCOME_ITEM_BASE: u32 = 7100;
pub const GROUP_FIND_BASE: u32 = 7200;
pub const GROUP_STOP_BASE: u32 = 7350;
pub const GROUP_NET_BASE: u32 = 7500;
pub const GROUP_EDIT_BASE: u32 = 7650;
pub const SEL_DEL_BASE: u32 = 7800;
pub const INC_TOGGLE_BASE: u32 = 7900;

#[derive(Default)]
pub struct ProcessesState {
    pub snapshot: Option<ProcessGroupsSnapshot>,
    pub original: Vec<ProcessGroupItem>,
    pub last_outcome: Option<ProcessRunOutcome>,
    // Group editor draft
    pub editing_existing: bool,
    pub draft: Option<ProcessGroupItem>,
    pub new_selector_kind: usize,
    pub new_selector_image: String,
    pub new_selector_value: String,
    pub form_error: Option<String>,
}

impl ProcessesState {
    pub fn apply_snapshot(&mut self, snap: ProcessGroupsSnapshot) {
        self.original = snap.groups.clone();
        self.snapshot = Some(snap);
        self.form_error = None;
    }

    pub fn start_new_group(&mut self) {
        let next_num = self.original.len() + 1;
        let mut id = format!("group_{next_num}");
        let mut n = next_num;
        while self.original.iter().any(|g| g.id == id) {
            n += 1;
            id = format!("group_{n}");
        }
        self.editing_existing = false;
        self.draft = Some(ProcessGroupItem {
            id,
            title: String::new(),
            selectors: Vec::new(),
            includes: Vec::new(),
            network_state: NetworkStateView::Off,
        });
        self.new_selector_kind = 0;
        self.new_selector_image.clear();
        self.new_selector_value.clear();
        self.form_error = None;
    }

    pub fn start_edit_group(&mut self, group: ProcessGroupItem) {
        self.editing_existing = true;
        self.draft = Some(group);
        self.new_selector_kind = 0;
        self.new_selector_image.clear();
        self.new_selector_value.clear();
        self.form_error = None;
    }
}

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        button(
            REFRESH,
            "Обновить группы и статус сети",
            s.error
                .as_deref()
                .or(s.notice.as_deref())
                .unwrap_or("Перечитать process-groups.json и состояние WFP-блокировок"),
            "Обновить",
        ),
        main_button(
            button(
                NEW_GROUP,
                "Новая группа процессов",
                "Создать группу по имени .exe, полному пути, аргументам, пакету или службе",
                "Создать группу",
            ),
            false,
        ),
    ];

    let Some(snap) = &s.processes.snapshot else {
        rows.push(readonly_field(
            EMPTY_ROW,
            "Загрузка групп",
            "Читаем process-groups.json и сетевые правила…",
            "Загрузка",
        ));
        return rows;
    };

    if let Some(err) = &snap.network_error {
        rows.push(readonly_field(
            NET_ERROR,
            "Статус сетевых блокировок недоступен",
            err,
            "Ошибка",
        ));
    }

    if let Some(out) = &s.processes.last_outcome {
        rows.push(readonly_field(
            OUTCOME_HEAD,
            format!(
                "{}: {}",
                if out.stopped { "Завершено" } else { "Найдено" },
                out.group_title
            ),
            &out.note,
            format!(
                "П:{} С:{}",
                out.processes.len(),
                out.services.len()
            ),
        ));
        let mut idx = 0u32;
        for p in out.processes.iter().take(6) {
            rows.push(readonly_field(
                OUTCOME_ITEM_BASE + idx,
                format!("{} (PID {})", p.name, p.pid),
                &p.detail,
                "Процесс",
            ));
            idx += 1;
        }
        for svc in out.services.iter().take(6) {
            rows.push(readonly_field(
                OUTCOME_ITEM_BASE + idx,
                format!("Служба {}", svc.name),
                &svc.status,
                "Служба",
            ));
            idx += 1;
        }
    }

    if snap.groups.is_empty() {
        rows.push(readonly_field(
            EMPTY_ROW,
            "Группы процессов не настроены",
            "Создайте группу, чтобы находить, останавливать приложения или ограничивать их выход в сеть.",
            "0",
        ));
        return rows;
    }

    let offset = clamp_offset(s.offset, snap.groups.len());
    for (i, g) in snap.groups.iter().skip(offset).take(PAGE).enumerate() {
        let title = safe_label(&g.title, &g.id);
        let summary = format!(
            "Условий: {} · вложенных: {} · {}",
            g.selectors.len(),
            g.includes.len(),
            g.network_state.label()
        );
        rows.push(button(
            GROUP_FIND_BASE + i as u32,
            &title,
            summary,
            "Найти",
        ));
        rows.push(danger_button(
            GROUP_STOP_BASE + i as u32,
            format!("Завершить · {title}"),
            "Принудительно остановить процессы и службы группы (с подтверждением)",
            "Завершить",
        ));

        let blocked_now = g.network_state != NetworkStateView::Off;
        let (net_caption, net_reason, net_danger) = if blocked_now {
            let reason = (!snap.trusted)
                .then_some("Для управления сетью нужна установка в Program Files.");
            ("Вернуть сеть", reason, false)
        } else {
            (
                "Заблокировать сеть",
                g.block_disabled_reason(snap.trusted),
                true,
            )
        };
        let mut net_row = button(
            GROUP_NET_BASE + i as u32,
            format!("Доступ к сети · {title}"),
            net_reason.unwrap_or(g.network_state.label()),
            net_caption,
        );
        if net_danger {
            net_row = main_button(net_row, true);
        }
        net_row.enabled = net_reason.is_none();
        rows.push(net_row);

        let edit_reason = g.edit_disabled_reason();
        let mut edit_row = button(
            GROUP_EDIT_BASE + i as u32,
            format!("Настроить · {title}"),
            edit_reason.unwrap_or("Редактировать условия поиска, вложенные группы или удалить"),
            "Изменить",
        );
        edit_row.enabled = edit_reason.is_none();
        rows.push(edit_row);
    }
    pager(&mut rows, s.offset, snap.groups.len());
    rows
}

pub fn edit_rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![button(
        BACK,
        "Группы процессов",
        "Вернуться к списку групп без сохранения",
        "Назад",
    )];

    let Some(draft) = &s.processes.draft else {
        return rows;
    };

    if let Some(err) = s.processes.form_error.as_deref().or(s.error.as_deref()) {
        rows.push(readonly_field(
            EDIT_ERROR,
            "Проверьте данные группы",
            err,
            "Ошибка",
        ));
    }

    rows.push(text_field(
        EDIT_ID,
        "ID группы (латиница, цифры, _ и -)",
        if s.processes.editing_existing {
            "ID существующей группы фиксирован"
        } else {
            "Уникальный идентификатор для process-groups.json"
        },
        &draft.id,
        false,
        !s.processes.editing_existing,
    ));
    rows.push(text_field(
        EDIT_TITLE,
        "Название группы",
        "Понятное название для отображения в списке",
        &draft.title,
        false,
        true,
    ));

    // Selector builder
    let kind = SelectorKind::from_index(s.processes.new_selector_kind);
    rows.push(select(
        SEL_KIND,
        "Тип условия поиска",
        "Выберите критерий поиска процесса или службы",
        SelectorKind::ALL.iter().map(|k| k.label().into()).collect(),
        s.processes.new_selector_kind,
        true,
    ));
    if kind == SelectorKind::Argument {
        rows.push(text_field(
            SEL_IMAGE,
            "Имя .exe для поиска аргумента",
            "Например node.exe",
            &s.processes.new_selector_image,
            false,
            true,
        ));
    }
    rows.push(text_field(
        SEL_VALUE,
        "Значение условия",
        match kind {
            SelectorKind::Name => "Имя файла с .exe, например app.exe",
            SelectorKind::Path => "Полный путь к .exe (требуется для блокировки сети WFP)",
            SelectorKind::PackageFamily => "Например Publisher.App_123456789abcd",
            SelectorKind::Argument => "Фрагмент командной строки, например --profile work",
            SelectorKind::Service => "Имя службы Windows, например Spooler",
        },
        &s.processes.new_selector_value,
        false,
        true,
    ));
    if kind == SelectorKind::Path {
        rows.push(button(
            PICK_EXE,
            "Выбрать .exe на диске",
            "Подставить полный путь к программе",
            "Обзор…",
        ));
    }
    rows.push(button(
        SEL_ADD,
        "Добавить условие",
        "Проверить и добавить условие в эту группу",
        "Добавить",
    ));

    for (i, sel) in draft.selectors.iter().enumerate() {
        rows.push(danger_button(
            SEL_DEL_BASE + i as u32,
            format!("{} · {}", sel.kind.label(), sel.summary()),
            "Удалить это условие из группы",
            "Удалить",
        ));
    }

    // Cycle-safe includes toggles
    let forbidden = forbidden_includes(&s.processes.original, &draft.id);
    for (i, other) in s.processes.original.iter().enumerate() {
        if other.id == draft.id {
            continue;
        }
        let would_cycle = forbidden.iter().any(|f| f == &other.id);
        let included = draft.includes.iter().any(|inc| inc == &other.id);
        rows.push(toggle(
            INC_TOGGLE_BASE + i as u32,
            format!("Включить группу «{}»", safe_label(&other.title, &other.id)),
            if would_cycle {
                "Недоступно: приведёт к циклическому включению групп."
            } else {
                "Поиск и остановка также затронут условия этой группы"
            },
            included,
            !would_cycle,
        ));
    }

    let validation_err =
        validate_group_draft(draft, &s.processes.original, s.processes.editing_existing).err();
    let mut save_btn = main_button(
        button(
            EDIT_SAVE,
            "Сохранить группу",
            validation_err.unwrap_or("Записать изменения в process-groups.json"),
            "Сохранить",
        ),
        false,
    );
    save_btn.enabled = validation_err.is_none();
    rows.push(save_btn);

    if s.processes.editing_existing {
        rows.push(danger_button(
            EDIT_DELETE,
            "Удалить группу",
            "Удалить эту группу из process-groups.json (с подтверждением)",
            "Удалить группу",
        ));
    }

    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = PROCESSES;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::ProcessesLoad),
        NEW_GROUP => {
            s.processes.start_new_group();
            s.page = Page::ProcessEdit;
            s.focus = EDIT_TITLE;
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
        x if (GROUP_FIND_BASE..GROUP_STOP_BASE).contains(&x) => {
            let idx = clamp_offset(s.offset, s.processes.original.len())
                + (x - GROUP_FIND_BASE) as usize;
            if let Some(g) = s.processes.original.get(idx).cloned() {
                return s.start(Job::ProcessesRun {
                    id: g.id,
                    stop: false,
                    original: s.processes.original.clone(),
                });
            }
            Effect::None
        }
        x if (GROUP_STOP_BASE..GROUP_NET_BASE).contains(&x) => {
            let idx = clamp_offset(s.offset, s.processes.original.len())
                + (x - GROUP_STOP_BASE) as usize;
            if let Some(g) = s.processes.original.get(idx).cloned() {
                s.open_confirm(
                    ConfirmAction::ProcessStop {
                        id: g.id,
                        title: g.title,
                        original: s.processes.original.clone(),
                    },
                    Page::Processes,
                );
            }
            Effect::None
        }
        x if (GROUP_NET_BASE..GROUP_EDIT_BASE).contains(&x) => {
            let idx = clamp_offset(s.offset, s.processes.original.len())
                + (x - GROUP_NET_BASE) as usize;
            let trusted = s.processes.snapshot.as_ref().is_some_and(|sn| sn.trusted);
            if let Some(g) = s.processes.original.get(idx).cloned() {
                let blocked_now = g.network_state != NetworkStateView::Off;
                if !blocked_now && g.block_disabled_reason(trusted).is_some() {
                    return Effect::None;
                }
                if blocked_now && !trusted {
                    return Effect::None;
                }
                s.open_confirm(
                    ConfirmAction::ProcessNetwork {
                        id: g.id,
                        title: g.title,
                        blocked: !blocked_now,
                        original: s.processes.original.clone(),
                    },
                    Page::Processes,
                );
            }
            Effect::None
        }
        x if x >= GROUP_EDIT_BASE => {
            let idx = clamp_offset(s.offset, s.processes.original.len())
                + (x - GROUP_EDIT_BASE) as usize;
            if let Some(g) = s.processes.original.get(idx).cloned() {
                if g.edit_disabled_reason().is_some() {
                    return Effect::None;
                }
                s.processes.start_edit_group(g);
                s.page = Page::ProcessEdit;
                s.focus = EDIT_TITLE;
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn invoke_edit(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Processes;
            s.processes.draft = None;
            s.processes.form_error = None;
            s.focus = BACK;
            Effect::None
        }
        PICK_EXE => Effect::PickFile(FilePickerKind::ProcessExe),
        SEL_ADD => {
            let sel = ProcessSelector {
                kind: SelectorKind::from_index(s.processes.new_selector_kind),
                value: s.processes.new_selector_value.trim().to_owned(),
                image: s.processes.new_selector_image.trim().to_owned(),
            };
            match validate_selector(&sel) {
                Ok(()) => {
                    if let Some(draft) = s.processes.draft.as_mut() {
                        if !draft.selectors.contains(&sel) {
                            draft.selectors.push(sel);
                        }
                    }
                    s.processes.new_selector_value.clear();
                    s.processes.new_selector_image.clear();
                    s.processes.form_error = None;
                }
                Err(msg) => {
                    s.processes.form_error = Some(msg.into());
                    s.focus = SEL_VALUE;
                }
            }
            Effect::None
        }
        EDIT_SAVE => {
            let Some(draft) = s.processes.draft.clone() else {
                return Effect::None;
            };
            if let Err(msg) =
                validate_group_draft(&draft, &s.processes.original, s.processes.editing_existing)
            {
                s.processes.form_error = Some(msg.into());
                return Effect::None;
            }
            let original = s.processes.original.clone();
            let mut next = original.clone();
            if s.processes.editing_existing {
                if let Some(existing) = next.iter_mut().find(|g| g.id == draft.id) {
                    *existing = draft;
                } else {
                    next.push(draft);
                }
            } else {
                next.push(draft);
            }
            s.start(Job::ProcessesSave {
                groups: next,
                original,
            })
        }
        EDIT_DELETE => {
            if let Some(draft) = s.processes.draft.clone() {
                s.open_confirm(
                    ConfirmAction::ProcessDeleteGroup {
                        id: draft.id,
                        title: draft.title,
                    },
                    Page::ProcessEdit,
                );
            }
            Effect::None
        }
        x if (SEL_DEL_BASE..INC_TOGGLE_BASE).contains(&x) => {
            let idx = (x - SEL_DEL_BASE) as usize;
            if let Some(draft) = s.processes.draft.as_mut() {
                if idx < draft.selectors.len() {
                    draft.selectors.remove(idx);
                }
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn on_toggle(s: &mut Screen, id: u32, on: bool) {
    if id >= INC_TOGGLE_BASE {
        let idx = (id - INC_TOGGLE_BASE) as usize;
        let Some(other_id) = s.processes.original.get(idx).map(|g| g.id.clone()) else {
            return;
        };
        if let Some(draft) = s.processes.draft.as_mut() {
            if on {
                if !draft.includes.contains(&other_id) {
                    draft.includes.push(other_id);
                }
            } else {
                draft.includes.retain(|inc| inc != &other_id);
            }
        }
    }
}

pub fn on_select(s: &mut Screen, id: u32, index: usize) {
    if id == SEL_KIND {
        s.processes.new_selector_kind = index;
        s.processes.form_error = None;
    }
}

pub fn on_text(s: &mut Screen, id: u32, value: String) {
    match id {
        EDIT_ID if !s.processes.editing_existing => {
            if let Some(draft) = s.processes.draft.as_mut() {
                draft.id = value;
            }
        }
        EDIT_TITLE => {
            if let Some(draft) = s.processes.draft.as_mut() {
                draft.title = value;
            }
        }
        SEL_IMAGE => {
            s.processes.new_selector_image = value;
            s.processes.form_error = None;
        }
        SEL_VALUE => {
            s.processes.new_selector_value = value;
            s.processes.form_error = None;
        }
        _ => (),
    }
}
