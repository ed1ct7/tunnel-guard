//! Stage 3B: Connection & Settings screen (strict lock when protection active, validation,
//! auto-detect, Mixin, core provision, updates, MCP).
use super::{
    widgets::{button, main_button, readonly_field, select, text_field, toggle},
    ConfirmAction, Effect, FilePickerKind, Page, Screen, BACK, REFRESH, SETTINGS,
};
use crate::view::{
    settings_editable, validate_settings, CoreLogLevelView, CoreModeView, DetectionResult,
    DnsModeView, Job, ProtectionBackendView, SettingsData, SettingsField, SettingsSnapshot,
    TunStackView, UpdateStatus,
};
use wskit_ui_win::controls::SettingRow;

pub const LOCK_BANNER: u32 = 300;
pub const CORE_MODE: u32 = 301;
pub const BACKEND: u32 = 302;
pub const CLIENT_PATH: u32 = 303;
pub const PICK_CLIENT: u32 = 304;
pub const CORE_PATH: u32 = 305;
pub const PICK_CORE: u32 = 306;
pub const ADAPTER: u32 = 307;
pub const PROXY_PORT: u32 = 308;
pub const CONTROLLER_PORT: u32 = 309;
pub const DNS_MODE: u32 = 310;
pub const TUN_STACK: u32 = 311;
pub const BYPASS_RU: u32 = 312;
pub const BYPASS_LAN: u32 = 313;
pub const LOG_LEVEL: u32 = 314;
pub const ROUTE_EXCLUDES: u32 = 315;
pub const SAVE: u32 = 316;
pub const DISCARD: u32 = 317;

pub const DETECT: u32 = 320;
pub const DETECT_NOTE: u32 = 321;
pub const PROVISION_CORE: u32 = 322;
pub const IMPORT_MIXIN: u32 = 323;
pub const PICK_MIXIN: u32 = 324;
pub const CHECK_UPDATE: u32 = 325;
pub const INSTALL_UPDATE: u32 = 326;
pub const UPDATE_INFO: u32 = 327;
pub const MCP_PATH: u32 = 328;
pub const MCP_COPY: u32 = 329;

pub const CANDIDATE_BASE: u32 = 3000;

#[derive(Default)]
pub struct SettingsState {
    pub snapshot: Option<SettingsSnapshot>,
    pub draft: SettingsData,
    pub proxy_port_text: String,
    pub controller_port_text: String,
    pub excludes_text: String,
    pub dirty: bool,
    pub detection: Option<DetectionResult>,
    pub update: Option<UpdateStatus>,
}

impl SettingsState {
    pub fn apply_snapshot(&mut self, snap: SettingsSnapshot) {
        self.draft = snap.settings.clone();
        self.proxy_port_text = snap.settings.proxy_port.to_string();
        self.controller_port_text = snap.settings.controller_port.to_string();
        self.excludes_text = snap.settings.route_exclude_addresses.join(", ");
        self.dirty = false;
        if let Some(u) = snap.update.clone() {
            self.update = Some(u);
        }
        self.snapshot = Some(snap);
    }

    pub fn reset_draft(&mut self) {
        if let Some(snap) = &self.snapshot {
            let s = snap.settings.clone();
            self.draft = s.clone();
            self.proxy_port_text = s.proxy_port.to_string();
            self.controller_port_text = s.controller_port.to_string();
            self.excludes_text = s.route_exclude_addresses.join(", ");
            self.dirty = false;
        }
    }

    pub fn is_locked(&self) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|s| !settings_editable(s.guard_state))
    }

    pub fn disabled_reason(&self) -> Option<&'static str> {
        self.is_locked().then_some("Сначала выключи защиту.")
    }

    pub fn apply_detection(&mut self, det: DetectionResult) {
        if !self.is_locked() {
            if let Some(path) = &det.client_path {
                self.draft.client_path = path.clone();
                self.dirty = true;
            }
            if let Some(adapter) = &det.adapter {
                self.draft.adapter = adapter.clone();
                self.dirty = true;
            }
            if let Some(port) = det.proxy_port {
                self.draft.proxy_port = port;
                self.proxy_port_text = port.to_string();
                self.dirty = true;
            }
        }
        self.detection = Some(det);
    }

    pub fn validation_problems(&self) -> Vec<(SettingsField, &'static str)> {
        let mut problems = validate_settings(&self.draft);
        if self.proxy_port_text.trim().parse::<u16>().is_err()
            && !problems.iter().any(|(f, _)| *f == SettingsField::ProxyPort)
        {
            problems.push((
                SettingsField::ProxyPort,
                "Порт прокси должен быть числом от 1 до 65529.",
            ));
        }
        if self.draft.core_mode == CoreModeView::ManagedMihomo
            && self.controller_port_text.trim().parse::<u16>().is_err()
            && !problems
                .iter()
                .any(|(f, _)| *f == SettingsField::ControllerPort)
        {
            problems.push((
                SettingsField::ControllerPort,
                "Порт контроллера: целое число 1..65535.",
            ));
        }
        problems
    }

    fn problem_for(&self, field: SettingsField) -> Option<&'static str> {
        self.validation_problems()
            .into_iter()
            .find(|(f, _)| *f == field)
            .map(|(_, msg)| msg)
    }
}

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        button(
            REFRESH,
            "Перечитать настройки",
            s.error
                .as_deref()
                .or(s.notice.as_deref())
                .unwrap_or("Загрузить актуальные settings.json и состояние защиты"),
            "Обновить",
        ),
    ];

    let Some(snap) = &s.settings.snapshot else {
        rows.push(readonly_field(
            LOCK_BANNER,
            "Загрузка настроек",
            "Читаем settings.json и состояние защиты…",
            "Загрузка",
        ));
        return rows;
    };

    let locked = s.settings.is_locked();
    let lock_reason = s.settings.disabled_reason();
    if let Some(reason) = lock_reason {
        rows.push(readonly_field(
            LOCK_BANNER,
            "Настройки заблокированы",
            reason,
            "Защита активна",
        ));
    }

    let editable = !locked;
    let d = &s.settings.draft;
    let managed = d.core_mode == CoreModeView::ManagedMihomo;

    rows.push(select(
        CORE_MODE,
        "Режим VPN-ядра",
        lock_reason.unwrap_or("Встроенное ядро Mihomo или внешний клиент v2rayN"),
        vec![
            CoreModeView::ManagedMihomo.label().into(),
            CoreModeView::ExternalV2rayn.label().into(),
        ],
        if managed { 0 } else { 1 },
        editable,
    ));

    rows.push(select(
        BACKEND,
        "Механизм защиты",
        lock_reason.unwrap_or("Групповая политика Windows или Windows Filtering Platform (WFP)"),
        vec![
            ProtectionBackendView::GroupPolicy.label().into(),
            ProtectionBackendView::Wfp.label().into(),
        ],
        if d.protection_backend == ProtectionBackendView::GroupPolicy {
            0
        } else {
            1
        },
        editable,
    ));

    if managed {
        let desc = lock_reason
            .or_else(|| s.settings.problem_for(SettingsField::CorePath))
            .unwrap_or("Пусто = автоматический путь %LOCALAPPDATA%\\TunnelGuard\\core\\mihomo.exe");
        rows.push(text_field(
            CORE_PATH,
            "Путь к mihomo.exe",
            desc,
            &d.core_path,
            false,
            editable,
        ));
        let mut pick = button(
            PICK_CORE,
            "Выбрать mihomo.exe",
            lock_reason.unwrap_or("Указать исполняемый файл ядра вручную"),
            "Обзор…",
        );
        pick.enabled = editable;
        rows.push(pick);
    } else {
        let desc = lock_reason
            .or_else(|| s.settings.problem_for(SettingsField::ClientPath))
            .unwrap_or("Полный путь к установленному v2rayN.exe");
        rows.push(text_field(
            CLIENT_PATH,
            "Путь к v2rayN.exe",
            desc,
            &d.client_path,
            false,
            editable,
        ));
        let mut pick = button(
            PICK_CLIENT,
            "Выбрать v2rayN.exe",
            lock_reason.unwrap_or("Найти исполняемый файл v2rayN на диске"),
            "Обзор…",
        );
        pick.enabled = editable;
        rows.push(pick);
    }

    rows.push(text_field(
        ADAPTER,
        "Имя TUN-адаптера",
        lock_reason
            .or_else(|| s.settings.problem_for(SettingsField::Adapter))
            .unwrap_or("Например TunnelGuard-TUN или Meta (без * и ?)"),
        &d.adapter,
        false,
        editable,
    ));

    rows.push(text_field(
        PROXY_PORT,
        "Порт прокси (1..65529)",
        lock_reason
            .or_else(|| s.settings.problem_for(SettingsField::ProxyPort))
            .unwrap_or("Локальный mixed-port / socks-port"),
        &s.settings.proxy_port_text,
        false,
        editable,
    ));

    if managed {
        rows.push(text_field(
            CONTROLLER_PORT,
            "Порт контроллера API",
            lock_reason
                .or_else(|| s.settings.problem_for(SettingsField::ControllerPort))
                .unwrap_or("Порт внешнего контроллера Mihomo (отличается от порта прокси)"),
            &s.settings.controller_port_text,
            false,
            editable,
        ));
        rows.push(select(
            DNS_MODE,
            "Режим DNS",
            lock_reason.unwrap_or("DoH + Fake-IP исключает утечки DNS мимо туннеля"),
            vec![
                DnsModeView::CleanDoh.label().into(),
                DnsModeView::System.label().into(),
            ],
            if d.dns_mode == DnsModeView::CleanDoh {
                0
            } else {
                1
            },
            editable,
        ));
        rows.push(select(
            TUN_STACK,
            "Стек TUN",
            lock_reason.unwrap_or("Mixed или gVisor"),
            vec![
                TunStackView::Mixed.label().into(),
                TunStackView::Gvisor.label().into(),
            ],
            if d.tun_stack == TunStackView::Mixed {
                0
            } else {
                1
            },
            editable,
        ));
        rows.push(toggle(
            BYPASS_RU,
            "Сайты РФ напрямую (.ru / .su / .рф)",
            lock_reason.unwrap_or("Автоматический обход VPN для российских доменов"),
            d.bypass_ru_direct,
            editable,
        ));
        rows.push(toggle(
            BYPASS_LAN,
            "Локальная сеть напрямую (LAN)",
            lock_reason.unwrap_or("Оставлять 192.168.x.x, 10.x.x.x и локальные сети без VPN"),
            d.bypass_lan_direct,
            editable,
        ));
        rows.push(text_field(
            ROUTE_EXCLUDES,
            "Исключения маршрутов TUN (CIDR через запятую)",
            lock_reason.unwrap_or("Пусто = стандартные локальные подсети"),
            &s.settings.excludes_text,
            false,
            editable,
        ));
    }

    rows.push(select(
        LOG_LEVEL,
        "Уровень журнала ядра",
        lock_reason.unwrap_or("Детализация записи в runtime/core.log"),
        CoreLogLevelView::ALL
            .iter()
            .map(|l| l.label().into())
            .collect(),
        d.log_level.index(),
        editable,
    ));

    let problems = s.settings.validation_problems();
    let save_reason = lock_reason
        .or_else(|| problems.first().map(|(_, m)| *m))
        .or_else(|| (!s.settings.dirty).then_some("Нет несохранённых изменений."));
    let mut save_btn = main_button(
        button(
            SAVE,
            "Сохранить настройки",
            save_reason.unwrap_or("Записать изменения в settings.json"),
            "Сохранить",
        ),
        false,
    );
    save_btn.enabled = save_reason.is_none();
    rows.push(save_btn);

    if s.settings.dirty && editable {
        rows.push(button(
            DISCARD,
            "Сбросить несохранённые изменения",
            "Вернуть значения из settings.json",
            "Сбросить",
        ));
    }

    // Auto-detection (Поиск v2rayN)
    let mut detect_btn = button(
        DETECT,
        "Поиск v2rayN",
        lock_reason.unwrap_or("Автоматически найти v2rayN.exe, адаптер и порт прокси"),
        "Найти",
    );
    detect_btn.enabled = editable;
    rows.push(detect_btn);

    if let Some(det) = &s.settings.detection {
        if let Some(note) = &det.note {
            rows.push(readonly_field(
                DETECT_NOTE,
                "Результат поиска v2rayN",
                note,
                if det.client_path.is_some() {
                    "Найден"
                } else {
                    "Не найден"
                },
            ));
        }
        for (i, cand) in det.candidates.iter().take(5).enumerate() {
            let mut row = button(
                CANDIDATE_BASE + i as u32,
                format!("Вариант v2rayN #{}", i + 1),
                cand,
                "Подставить",
            );
            row.enabled = editable;
            rows.push(row);
        }
    }

    // Core provision & Mixin import
    if managed {
        rows.push(button(
            PROVISION_CORE,
            "Подготовка встроенного ядра Mihomo",
            if snap.core_installed {
                "mihomo.exe уже установлен. Можно повторно скопировать ядро и wintun.dll."
            } else {
                "Найти и скопировать mihomo.exe и wintun.dll в папку TunDeck."
            },
            "Подготовить",
        ));
    }
    let mut import_mixin_btn = button(
        IMPORT_MIXIN,
        "Импорт Mixin.yaml из v2rayN",
        lock_reason.unwrap_or(if snap.mixin_available {
            "Перенести правила, исключения TUN и узлы из найденного Mixin.yaml"
        } else {
            "Автопоиск Mixin.yaml (или выберите файл вручную ниже)"
        }),
        "Импортировать",
    );
    import_mixin_btn.enabled = editable;
    rows.push(import_mixin_btn);

    let mut pick_mixin_btn = button(
        PICK_MIXIN,
        "Выбрать Mixin.yaml вручную…",
        lock_reason.unwrap_or("Импортировать правила и стек TUN из указанного файла Mixin.yaml"),
        "Выбрать файл…",
    );
    pick_mixin_btn.enabled = editable;
    rows.push(pick_mixin_btn);

    // Updates
    rows.push(button(
        CHECK_UPDATE,
        "Обновления TunDeck",
        "Проверить новые релизы на GitHub (ed1ct7/tunnel-guard)",
        "Проверить",
    ));
    if let Some(upd) = &s.settings.update {
        let ver_str = upd
            .latest_version
            .as_deref()
            .unwrap_or(&upd.current_version);
        let desc = if upd.update_available {
            format!(
                "Доступна версия {ver_str} (текущая {}). {}",
                upd.current_version,
                upd.notes.lines().next().unwrap_or("")
            )
        } else {
            format!(
                "Текущая версия: {}. {}",
                upd.current_version,
                upd.notes.lines().next().unwrap_or("Обновлений нет.")
            )
        };
        rows.push(readonly_field(
            UPDATE_INFO,
            "Статус версии",
            desc,
            if upd.update_available {
                format!("Доступна {ver_str}")
            } else {
                upd.current_version.clone()
            },
        ));
        if upd.update_available && upd.asset_url.is_some() && upd.asset_name.is_some() {
            rows.push(button(
                INSTALL_UPDATE,
                "Установить обновление",
                "Скачать установщик с GitHub Releases с проверкой SHA-256 (с подтверждением)",
                "Установить…",
            ));
        }
    }

    // MCP
    rows.push(readonly_field(
        MCP_PATH,
        "MCP-сервер (guardctl mcp)",
        "Путь к исполняемому файлу для интеграции AI-ассистентов по MCP",
        &snap.mcp.command_path,
    ));
    rows.push(button(
        MCP_COPY,
        "Конфигурация MCP (JSON)",
        "Скопировать готовый блок mcpServers.tundeck в буфер обмена",
        "Копировать MCP",
    ));

    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    let locked = s.settings.is_locked();
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = SETTINGS;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::SettingsLoad),
        PICK_CLIENT if !locked => Effect::PickFile(FilePickerKind::ClientExe),
        PICK_CORE if !locked => Effect::PickFile(FilePickerKind::CoreExe),
        SAVE if !locked && s.settings.dirty => {
            if !s.settings.validation_problems().is_empty() {
                return Effect::None;
            }
            let Some(original) = s.settings.snapshot.as_ref().map(|sn| sn.settings.clone()) else {
                return Effect::None;
            };
            let next = s.settings.draft.clone();
            s.start(Job::SettingsSave { next, original })
        }
        DISCARD if !locked => {
            s.settings.reset_draft();
            s.notice = Some("Несохранённые изменения сброшены.".into());
            Effect::None
        }
        DETECT if !locked => s.start(Job::SettingsDetectClient),
        PROVISION_CORE => {
            let path = s.settings.draft.core_path.trim();
            let override_path = (!path.is_empty()).then(|| path.to_owned());
            s.start(Job::ProfilesProvisionCore(override_path))
        }
        IMPORT_MIXIN if !locked => s.start(Job::SettingsImportMixin(None)),
        PICK_MIXIN if !locked => Effect::PickFile(FilePickerKind::MixinYaml),
        CHECK_UPDATE => s.start(Job::SettingsCheckUpdate),
        INSTALL_UPDATE => {
            if let Some(upd) = s.settings.update.clone() {
                if let (Some(asset_url), Some(asset_name)) = (upd.asset_url, upd.asset_name) {
                    s.open_confirm(
                        ConfirmAction::InstallUpdate {
                            version: upd.latest_version.unwrap_or(upd.current_version),
                            asset_url,
                            asset_name,
                            expected_sha256: upd.expected_sha256,
                        },
                        Page::Settings,
                    );
                }
            }
            Effect::None
        }
        MCP_COPY => {
            if let Some(snap) = &s.settings.snapshot {
                return Effect::CopyText(snap.mcp.snippet.clone());
            }
            Effect::None
        }
        x if !locked && x >= CANDIDATE_BASE => {
            let idx = (x - CANDIDATE_BASE) as usize;
            if let Some(path) = s
                .settings
                .detection
                .as_ref()
                .and_then(|d| d.candidates.get(idx))
                .cloned()
            {
                s.settings.draft.client_path = path;
                s.settings.dirty = true;
                s.focus = CLIENT_PATH;
            }
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn on_toggle(s: &mut Screen, id: u32, on: bool) {
    if s.settings.is_locked() {
        return;
    }
    match id {
        BYPASS_RU => {
            s.settings.draft.bypass_ru_direct = on;
            s.settings.dirty = true;
        }
        BYPASS_LAN => {
            s.settings.draft.bypass_lan_direct = on;
            s.settings.dirty = true;
        }
        _ => (),
    }
}

pub fn on_select(s: &mut Screen, id: u32, index: usize) {
    if s.settings.is_locked() {
        return;
    }
    match id {
        CORE_MODE => {
            let mode = if index == 0 {
                CoreModeView::ManagedMihomo
            } else {
                CoreModeView::ExternalV2rayn
            };
            if s.settings.draft.core_mode != mode {
                s.settings.draft.core_mode = mode;
                if mode == CoreModeView::ManagedMihomo {
                    if s.settings.draft.adapter.is_empty() || s.settings.draft.adapter == "Mihomo" {
                        s.settings.draft.adapter = "TunnelGuard-TUN".into();
                    }
                    if s.settings.draft.proxy_port == 10808 {
                        s.settings.draft.proxy_port = 17890;
                        s.settings.proxy_port_text = "17890".into();
                    }
                }
                s.settings.dirty = true;
            }
        }
        BACKEND => {
            s.settings.draft.protection_backend = if index == 0 {
                ProtectionBackendView::GroupPolicy
            } else {
                ProtectionBackendView::Wfp
            };
            s.settings.dirty = true;
        }
        DNS_MODE => {
            s.settings.draft.dns_mode = if index == 0 {
                DnsModeView::CleanDoh
            } else {
                DnsModeView::System
            };
            s.settings.dirty = true;
        }
        TUN_STACK => {
            s.settings.draft.tun_stack = if index == 0 {
                TunStackView::Mixed
            } else {
                TunStackView::Gvisor
            };
            s.settings.dirty = true;
        }
        LOG_LEVEL => {
            s.settings.draft.log_level = CoreLogLevelView::from_index(index);
            s.settings.dirty = true;
        }
        _ => (),
    }
}

pub fn on_text(s: &mut Screen, id: u32, value: String) {
    if s.settings.is_locked() {
        return;
    }
    match id {
        CLIENT_PATH => {
            s.settings.draft.client_path = value;
            s.settings.dirty = true;
        }
        CORE_PATH => {
            s.settings.draft.core_path = value;
            s.settings.dirty = true;
        }
        ADAPTER => {
            s.settings.draft.adapter = value;
            s.settings.dirty = true;
        }
        PROXY_PORT => {
            s.settings.proxy_port_text = value.clone();
            if let Ok(port) = value.trim().parse::<u16>() {
                s.settings.draft.proxy_port = port;
            }
            s.settings.dirty = true;
        }
        CONTROLLER_PORT => {
            s.settings.controller_port_text = value.clone();
            if let Ok(port) = value.trim().parse::<u16>() {
                s.settings.draft.controller_port = port;
            }
            s.settings.dirty = true;
        }
        ROUTE_EXCLUDES => {
            s.settings.excludes_text = value.clone();
            s.settings.draft.route_exclude_addresses = value
                .split([',', '\n'])
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect();
            s.settings.dirty = true;
        }
        _ => (),
    }
}
