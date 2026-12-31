//! Stage 3A: Profiles & VPN screen (import, subscriptions, provision, ping-all progress, filters).
use super::{
    widgets::{
        button, clamp_offset, danger_button, main_button, pager, readonly_field, safe_label,
        select, text_field, toggle, NEXT, PAGE, PREVIOUS,
    },
    ConfirmAction, Effect, FilePickerKind, Page, Screen, BACK, PROFILES, REFRESH,
};
use crate::view::{Job, NodeDelay, NodeItem, ProfilesSnapshot, Server};
use std::collections::HashMap;
use wskit_ui_win::controls::SettingRow;

pub const OPEN_IMPORT: u32 = 200;
pub const PROVISION: u32 = 201;
pub const PING_ALL: u32 = 202;
pub const SEARCH: u32 = 203;
pub const FILTER_PROTOCOL: u32 = 204;
pub const FILTER_SOURCE: u32 = 205;
pub const FILTER_ALIVE: u32 = 206;
pub const SORT_PING: u32 = 207;
pub const SWITCH_MODE: u32 = 208;
pub const STATUS_ROW: u32 = 209;
pub const INVALID_ROW: u32 = 210;
pub const SELECT_AUTO: u32 = 211;
pub const TAB_SELECT: u32 = 212;

// Import sub-page IDs
pub const SUB_NAME: u32 = 220;
pub const SUB_URL: u32 = 221;
pub const SUB_ADD: u32 = 222;
pub const RAW_TEXT: u32 = 223;
pub const IMPORT_TEXT: u32 = 224;
pub const IMPORT_FILE: u32 = 225;
pub const IMPORT_V2RAYTUN: u32 = 226;
pub const IMPORT_MIXIN: u32 = 227;
pub const IMPORT_FEEDBACK: u32 = 228;

// Dynamic row ranges
pub const SUB_REFRESH_BASE: u32 = 1000;
pub const SUB_DELETE_BASE: u32 = 1500;
pub const NODE_SELECT_BASE: u32 = 2000;
pub const NODE_PING_BASE: u32 = 2400;
pub const NODE_DELETE_BASE: u32 = 2800;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum ProfilesTab {
    #[default]
    Servers,
    Subscriptions,
}

#[derive(Default)]
pub struct ProfilesState {
    pub snapshot: Option<ProfilesSnapshot>,
    pub tab: ProfilesTab,
    pub query: String,
    pub protocol_index: usize,
    pub source_index: usize,
    pub only_alive: bool,
    pub sort_by_ping: bool,
    pub delays: HashMap<String, NodeDelay>,
    pub ping_progress: Option<(usize, usize)>,
    pub sub_name: String,
    pub sub_url: String,
    pub import_text: String,
    pub form_error: Option<String>,
}

impl ProfilesState {
    pub fn apply_snapshot(&mut self, snap: ProfilesSnapshot) {
        self.snapshot = Some(snap);
        self.form_error = None;
        self.protocol_index = 0;
        self.source_index = 0;
    }

    pub fn protocols(&self) -> Vec<String> {
        let mut list = vec!["Все".into()];
        if let Some(snap) = &self.snapshot {
            let mut seen = Vec::new();
            for n in &snap.nodes {
                let p = n.protocol.to_uppercase();
                if !p.is_empty() && !seen.contains(&p) {
                    seen.push(p);
                }
            }
            seen.sort();
            list.extend(seen);
        }
        list
    }

    pub fn sources(&self) -> Vec<(String, String)> {
        let mut list = vec![
            ("all".into(), "Все источники".into()),
            ("manual".into(), "Добавлены вручную".into()),
        ];
        if let Some(snap) = &self.snapshot {
            for s in &snap.subscriptions {
                list.push((s.id.clone(), s.name.clone()));
            }
        }
        list
    }

    pub fn filtered_nodes(&self) -> Vec<NodeItem> {
        let Some(snap) = &self.snapshot else {
            return Vec::new();
        };
        let protocols = self.protocols();
        let selected_proto = protocols.get(self.protocol_index).cloned();
        let sources = self.sources();
        let selected_source = sources.get(self.source_index).map(|(id, _)| id.as_str());
        let needle = self.query.trim().to_lowercase();

        let mut list: Vec<NodeItem> = snap
            .nodes
            .iter()
            .filter(|n| {
                if self.protocol_index > 0
                    && selected_proto
                        .as_deref()
                        .is_some_and(|p| !n.protocol.eq_ignore_ascii_case(p))
                {
                    return false;
                }
                if self.source_index > 0
                    && selected_source.is_some_and(|src| n.source_id != src)
                {
                    return false;
                }
                if self.only_alive && !matches!(self.delays.get(&n.id), Some(NodeDelay::Ms(_))) {
                    return false;
                }
                if !needle.is_empty() {
                    let hit = n.name.to_lowercase().contains(&needle)
                        || n.server_hint.to_lowercase().contains(&needle)
                        || n.protocol.to_lowercase().contains(&needle);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        if self.sort_by_ping {
            list.sort_by_key(|n| match self.delays.get(&n.id) {
                Some(NodeDelay::Ms(ms)) => (0u8, *ms),
                Some(NodeDelay::Failed) => (2u8, u64::MAX),
                None => (1u8, u64::MAX),
            });
        }
        list
    }
}

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        button(
            REFRESH,
            "Обновить список",
            s.error
                .as_deref()
                .or(s.notice.as_deref())
                .unwrap_or("Перечитать профили, подписки и статус ядра"),
            "Обновить",
        ),
    ];

    let Some(snap) = &s.profiles.snapshot else {
        rows.push(readonly_field(
            STATUS_ROW,
            "Загрузка профилей",
            "Читаем сохранённые подписки и серверы…",
            "Загрузка",
        ));
        return rows;
    };

    if !snap.is_managed {
        rows.push(main_button(
            button(
                SWITCH_MODE,
                "Режим внешнего клиента (v2rayN)",
                "Туннелем управляет v2rayN. Подписки можно добавлять здесь, а переключить режим — в Настройках.",
                "Открыть настройки",
            ),
            false,
        ));
    } else if !snap.core_installed {
        rows.push(main_button(
            button(
                PROVISION,
                "Встроенное ядро не подготовлено",
                "Скопировать mihomo.exe и wintun.dll в папку TunDeck для запуска VPN.",
                "Подготовить ядро",
            ),
            false,
        ));
    } else {
        rows.push(main_button(
            button(
                OPEN_IMPORT,
                "Добавить серверы или подписку",
                "Импорт URI (vless/vmess/trojan/ss/hy2/tuic/vpn://), YAML/JSON/WireGuard, файл или подписка",
                "Импорт и подписки",
            ),
            false,
        ));
    }

    if snap.is_managed && !snap.core_installed || !snap.is_managed {
        rows.push(button(
            OPEN_IMPORT,
            "Импорт серверов и подписок",
            "Добавить URL подписки, ключи URI, файл или импорт из v2RayTun",
            "Импортировать",
        ));
    }

    if snap.invalid_count > 0 {
        rows.push(readonly_field(
            INVALID_ROW,
            "Недействительные записи скрыты",
            "Неполные или служебные записи из подписок не показываются как рабочие серверы.",
            format!("Скрыто: {}", snap.invalid_count),
        ));
    }

    rows.push(select(
        TAB_SELECT,
        "Раздел",
        format!(
            "Серверов: {} · подписок: {}",
            snap.nodes.len(),
            snap.subscriptions.len()
        ),
        vec![
            format!("Серверы ({})", snap.nodes.len()),
            format!("Подписки ({})", snap.subscriptions.len()),
        ],
        if s.profiles.tab == ProfilesTab::Servers {
            0
        } else {
            1
        },
        true,
    ));

    match s.profiles.tab {
        ProfilesTab::Servers => {
            // Ping all with live progress + disabledReason
            let ping_reason = snap.ping_disabled_reason();
            let ping_desc = if let Some((done, total)) = s.profiles.ping_progress {
                format!("Идёт замер задержки: {done} из {total}…")
            } else if let Some(why) = ping_reason {
                why.into()
            } else {
                "Проверить реальную задержку всех отфильтрованных серверов через Mihomo.".into()
            };
            let mut ping_row = button(
                PING_ALL,
                "Замер задержки всех серверов",
                ping_desc,
                if s.profiles.ping_progress.is_some() {
                    "Проверка…"
                } else {
                    "Проверить все"
                },
            );
            ping_row.enabled = ping_reason.is_none();
            rows.push(ping_row);

            rows.push(text_field(
                SEARCH,
                "Поиск сервера",
                "Фильтр по названию, хосту или протоколу",
                &s.profiles.query,
                false,
                true,
            ));

            let protocols = s.profiles.protocols();
            rows.push(select(
                FILTER_PROTOCOL,
                "Протокол",
                "Фильтр по типу протокола",
                protocols,
                s.profiles.protocol_index,
                true,
            ));

            let source_labels: Vec<String> = s
                .profiles
                .sources()
                .into_iter()
                .map(|(_, label)| label)
                .collect();
            rows.push(select(
                FILTER_SOURCE,
                "Источник",
                "Фильтр по подписке или ручному импорту",
                source_labels,
                s.profiles.source_index,
                true,
            ));

            rows.push(toggle(
                FILTER_ALIVE,
                "Только ответившие (alive)",
                "Скрыть серверы без успешного замера задержки",
                s.profiles.only_alive,
                true,
            ));
            rows.push(toggle(
                SORT_PING,
                "Сортировать по задержке",
                "Сначала серверы с наименьшим пингом",
                s.profiles.sort_by_ping,
                true,
            ));

            if snap.is_managed && !snap.nodes.is_empty() && snap.invalid_count == 0 {
                let is_auto = snap.active_node_id.as_deref() == Some("__AUTO__");
                let mut auto_row = button(
                    SELECT_AUTO,
                    "Автовыбор (AUTO)",
                    "Автоматический выбор наилучшего узла по url-test",
                    if is_auto { "Выбран" } else { "Выбрать AUTO" },
                );
                auto_row.enabled = !is_auto;
                rows.push(auto_row);
            }

            let filtered = s.profiles.filtered_nodes();
            if filtered.is_empty() {
                rows.push(readonly_field(
                    STATUS_ROW,
                    "Серверы не найдены",
                    if snap.nodes.is_empty() {
                        "Добавьте подписку или вставьте ключ в разделе «Импорт и подписки»."
                    } else {
                        "Измените поиск или снимите фильтр «Только ответившие»."
                    },
                    "0",
                ));
            } else {
                let offset = clamp_offset(s.offset, filtered.len());
                for (i, node) in filtered.iter().skip(offset).take(PAGE).enumerate() {
                    let is_active = snap.active_node_id.as_deref() == Some(node.id.as_str());
                    let delay_str = match s.profiles.delays.get(&node.id) {
                        Some(NodeDelay::Ms(ms)) => format!("{ms} мс"),
                        Some(NodeDelay::Failed) => "таймаут".into(),
                        None => "не проверен".into(),
                    };
                    let desc = format!(
                        "{} · {} · {}",
                        node.protocol.to_uppercase(),
                        node.server_hint,
                        delay_str
                    );
                    let mut sel_row = button(
                        NODE_SELECT_BASE + i as u32,
                        safe_label(&node.name, "Сервер"),
                        desc,
                        if !snap.is_managed {
                            "Только просмотр"
                        } else if is_active {
                            "Активен"
                        } else if snap.core_running {
                            "Переключить"
                        } else {
                            "Выбрать"
                        },
                    );
                    sel_row.enabled = snap.is_managed && !is_active;
                    rows.push(sel_row);

                    if snap.is_managed && snap.core_running {
                        rows.push(button(
                            NODE_PING_BASE + i as u32,
                            format!("Пинг · {}", safe_label(&node.name, "Сервер")),
                            format!("Текущий замер: {delay_str}"),
                            "Пинг",
                        ));
                    }
                    rows.push(danger_button(
                        NODE_DELETE_BASE + i as u32,
                        format!("Удалить · {}", safe_label(&node.name, "Сервер")),
                        "Потребуется подтверждение",
                        "Удалить",
                    ));
                }
                pager(&mut rows, s.offset, filtered.len());
            }
        }
        ProfilesTab::Subscriptions => {
            if snap.subscriptions.is_empty() {
                rows.push(readonly_field(
                    STATUS_ROW,
                    "Нет подписок",
                    "Нажмите «Импорт и подписки», чтобы добавить URL подписки.",
                    "0",
                ));
            } else {
                let offset = clamp_offset(s.offset, snap.subscriptions.len());
                for (i, sub) in snap
                    .subscriptions
                    .iter()
                    .skip(offset)
                    .take(PAGE)
                    .enumerate()
                {
                    let desc = match &sub.last_error {
                        Some(err) => format!("{} · серверов: {} · ошибка: {err}", sub.host_hint, sub.node_count),
                        None => format!("{} · серверов: {}", sub.host_hint, sub.node_count),
                    };
                    rows.push(button(
                        SUB_REFRESH_BASE + i as u32,
                        safe_label(&sub.name, "Подписка"),
                        desc,
                        "Обновить",
                    ));
                    rows.push(danger_button(
                        SUB_DELETE_BASE + i as u32,
                        format!("Удалить подписку · {}", safe_label(&sub.name, "Подписка")),
                        "Удалит подписку и все её серверы (с подтверждением)",
                        "Удалить",
                    ));
                }
                pager(&mut rows, s.offset, snap.subscriptions.len());
            }
        }
    }

    rows
}

pub fn import_rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![button(
        BACK,
        "Профили и VPN",
        "Вернуться к списку серверов",
        "Назад",
    )];

    if let Some(err) = s.profiles.form_error.as_deref().or(s.error.as_deref()) {
        rows.push(readonly_field(
            IMPORT_FEEDBACK,
            "Ошибка импорта",
            err,
            "Проверьте данные",
        ));
    }

    rows.push(text_field(
        SUB_NAME,
        "Название подписки (необязательно)",
        "Если оставить пустым, используется имя хоста",
        &s.profiles.sub_name,
        false,
        true,
    ));
    rows.push(text_field(
        SUB_URL,
        "URL подписки (http:// или https://)",
        "Поддерживаются Clash YAML, Base64 и списки share-URI",
        &s.profiles.sub_url,
        false,
        true,
    ));
    let mut add_sub = main_button(
        button(
            SUB_ADD,
            "Добавить подписку по ссылке",
            "Загрузить серверы и сохранить источник в profiles.json",
            "Добавить подписку",
        ),
        false,
    );
    add_sub.enabled = !s.profiles.sub_url.trim().is_empty();
    rows.push(add_sub);

    rows.push(text_field(
        RAW_TEXT,
        "Ключи URI / Base64 / YAML / JSON / WireGuard .conf",
        "Поддерживаются vless://, vmess://, trojan://, ss://, hy2://, tuic://, vpn:// (Amnezia)",
        &s.profiles.import_text,
        true,
        true,
    ));
    let mut import_btn = button(
        IMPORT_TEXT,
        "Импортировать из текста",
        "Распознать вставленные ключи или конфигурацию",
        "Импортировать",
    );
    import_btn.enabled = !s.profiles.import_text.trim().is_empty();
    rows.push(import_btn);

    rows.push(button(
        IMPORT_FILE,
        "Импортировать из файла…",
        "Выбрать .yaml, .yml, .json, .conf или .txt файл на диске",
        "Выбрать файл…",
    ));

    if let Some(snap) = &s.profiles.snapshot {
        if snap.v2raytun_available {
            rows.push(button(
                IMPORT_V2RAYTUN,
                "Импорт из v2RayTun",
                "Перенести активные подписки и серверы из локального v2RayTun",
                "Импортировать",
            ));
        }
        if snap.v2rayn_mixin_available {
            let lock_reason = s
                .data
                .as_ref()
                .and_then(crate::view::Connection::settings_disabled_reason);
            let mut mixin_row = button(
                IMPORT_MIXIN,
                "Импорт Mixin.yaml из v2rayN",
                lock_reason.unwrap_or("Перенести правила, исключения TUN и YAML-профили из v2rayN"),
                "Импортировать",
            );
            mixin_row.enabled = lock_reason.is_none();
            rows.push(mixin_row);
        }
    }
    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = PROFILES;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::ProfilesLoad),
        OPEN_IMPORT => {
            s.page = Page::ProfilesImport;
            s.profiles.form_error = None;
            s.error = None;
            s.focus = SUB_URL;
            Effect::None
        }
        SWITCH_MODE => {
            s.page = Page::Settings;
            s.offset = 0;
            s.focus = BACK;
            s.start(Job::SettingsLoad)
        }
        PROVISION => {
            if s.profiles
                .snapshot
                .as_ref()
                .is_some_and(|sn| sn.prepare_disabled_reason().is_none())
            {
                return s.start(Job::ProfilesProvisionCore(None));
            }
            Effect::None
        }
        PING_ALL => {
            let Some(snap) = &s.profiles.snapshot else {
                return Effect::None;
            };
            if snap.ping_disabled_reason().is_some() {
                return Effect::None;
            }
            let ids: Vec<String> = s
                .profiles
                .filtered_nodes()
                .into_iter()
                .map(|n| n.id)
                .collect();
            if ids.is_empty() {
                return Effect::None;
            }
            s.profiles.ping_progress = Some((0, ids.len()));
            s.start(Job::ProfilesPingAll(ids))
        }
        SELECT_AUTO => {
            if s.profiles.snapshot.as_ref().is_some_and(|sn| sn.is_managed) {
                s.open_confirm(
                    ConfirmAction::Core(Job::ProfilesSwitchNode(Server {
                        id: "__AUTO__".into(),
                        name: "Автовыбор".into(),
                    })),
                    Page::Profiles,
                );
            }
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
        x if (SUB_REFRESH_BASE..SUB_DELETE_BASE).contains(&x) => {
            let len = s
                .profiles
                .snapshot
                .as_ref()
                .map_or(0, |sn| sn.subscriptions.len());
            let idx = clamp_offset(s.offset, len) + (x - SUB_REFRESH_BASE) as usize;
            if let Some(sub) = s
                .profiles
                .snapshot
                .as_ref()
                .and_then(|sn| sn.subscriptions.get(idx))
                .cloned()
            {
                return s.start(Job::ProfilesRefreshSubscription(sub.id));
            }
            Effect::None
        }
        x if (SUB_DELETE_BASE..NODE_SELECT_BASE).contains(&x) => {
            let len = s
                .profiles
                .snapshot
                .as_ref()
                .map_or(0, |sn| sn.subscriptions.len());
            let idx = clamp_offset(s.offset, len) + (x - SUB_DELETE_BASE) as usize;
            if let Some(sub) = s
                .profiles
                .snapshot
                .as_ref()
                .and_then(|sn| sn.subscriptions.get(idx))
                .cloned()
            {
                s.open_confirm(
                    ConfirmAction::DeleteSubscription {
                        id: sub.id,
                        name: sub.name,
                    },
                    Page::Profiles,
                );
            }
            Effect::None
        }
        x if (NODE_SELECT_BASE..NODE_PING_BASE).contains(&x) => {
            let filtered = s.profiles.filtered_nodes();
            let idx = clamp_offset(s.offset, filtered.len()) + (x - NODE_SELECT_BASE) as usize;
            if !s.profiles.snapshot.as_ref().is_some_and(|sn| sn.is_managed) {
                return Effect::None;
            }
            if let Some(node) = filtered.get(idx).cloned() {
                s.open_confirm(
                    ConfirmAction::Core(Job::ProfilesSwitchNode(Server {
                        id: node.id,
                        name: node.name,
                    })),
                    Page::Profiles,
                );
            }
            Effect::None
        }
        x if (NODE_PING_BASE..NODE_DELETE_BASE).contains(&x) => {
            let filtered = s.profiles.filtered_nodes();
            let idx = clamp_offset(s.offset, filtered.len()) + (x - NODE_PING_BASE) as usize;
            if s.profiles
                .snapshot
                .as_ref()
                .is_some_and(|sn| sn.ping_disabled_reason().is_some())
            {
                return Effect::None;
            }
            if let Some(node) = filtered.get(idx).cloned() {
                return s.start(Job::ProfilesPingNode(node.id));
            }
            Effect::None
        }
        x if x >= NODE_DELETE_BASE => {
            let filtered = s.profiles.filtered_nodes();
            let idx = clamp_offset(s.offset, filtered.len()) + (x - NODE_DELETE_BASE) as usize;
            if let Some(node) = filtered.get(idx).cloned() {
                s.open_confirm(
                    ConfirmAction::DeleteNode {
                        id: node.id,
                        name: node.name,
                    },
                    Page::Profiles,
                );
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn invoke_import(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Profiles;
            s.focus = OPEN_IMPORT;
            s.profiles.form_error = None;
            Effect::None
        }
        SUB_ADD => {
            let url = s.profiles.sub_url.trim().to_owned();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                s.profiles.form_error =
                    Some("Ссылка подписки должна начинаться с http:// или https://.".into());
                s.focus = SUB_URL;
                return Effect::None;
            }
            let name = {
                let n = s.profiles.sub_name.trim();
                (!n.is_empty()).then(|| n.to_owned())
            };
            s.profiles.form_error = None;
            s.start(Job::ProfilesAddSubscription { name, url })
        }
        IMPORT_TEXT => {
            let text = s.profiles.import_text.trim().to_owned();
            if text.is_empty() {
                s.profiles.form_error = Some("Вставьте ключ URI или текст конфигурации.".into());
                s.focus = RAW_TEXT;
                return Effect::None;
            }
            s.profiles.form_error = None;
            s.start(Job::ProfilesImportText(text))
        }
        IMPORT_FILE => Effect::PickFile(FilePickerKind::ProfileImport),
        IMPORT_V2RAYTUN => s.start(Job::ProfilesImportV2rayTun),
        IMPORT_MIXIN => {
            if let Some(reason) = s
                .data
                .as_ref()
                .and_then(crate::view::Connection::settings_disabled_reason)
            {
                s.profiles.form_error = Some(reason.into());
                return Effect::None;
            }
            s.start(Job::ProfilesImportMixin)
        }
        _ => Effect::None,
    }
}

pub fn on_toggle(s: &mut Screen, id: u32, on: bool) {
    match id {
        FILTER_ALIVE => {
            s.profiles.only_alive = on;
            s.offset = 0;
        }
        SORT_PING => {
            s.profiles.sort_by_ping = on;
            s.offset = 0;
        }
        _ => (),
    }
}

pub fn on_select(s: &mut Screen, id: u32, index: usize) {
    match id {
        TAB_SELECT => {
            s.profiles.tab = if index == 0 {
                ProfilesTab::Servers
            } else {
                ProfilesTab::Subscriptions
            };
            s.offset = 0;
        }
        FILTER_PROTOCOL => {
            s.profiles.protocol_index = index;
            s.offset = 0;
        }
        FILTER_SOURCE => {
            s.profiles.source_index = index;
            s.offset = 0;
        }
        _ => (),
    }
}

pub fn on_text(s: &mut Screen, id: u32, value: String) {
    if id == SEARCH {
        s.profiles.query = value;
        s.offset = 0;
    }
}

pub fn on_import_text(s: &mut Screen, id: u32, value: String) {
    match id {
        SUB_NAME => s.profiles.sub_name = value,
        SUB_URL => s.profiles.sub_url = value,
        RAW_TEXT => s.profiles.import_text = value,
        _ => (),
    }
}
