//! Modular state machine for all Stages 1-4 TunDeck native screens.
mod home;
pub mod processes;
pub mod profiles;
pub mod protection;
pub mod routing;
pub mod settings;
pub mod traffic;
pub mod widgets;

use crate::view::{
    Connection, HealthSummary, Job, NodeDelay, ProcessGroupItem, ProgressEvent, ProtectionAction,
    Report, SettingsData,
};
use widgets::{button, clamp_offset, main_button, pager, readonly_field, NEXT, PAGE, PREVIOUS};
use wskit_ui_win::controls::{Control, Form};

// Stable Stage 1-2 IDs
pub const REFRESH: u32 = 1;
pub const TOGGLE: u32 = 2;
pub const SERVERS: u32 = 3;
pub const DIAGNOSE: u32 = 4;
pub const TRAFFIC: u32 = 5;
pub const ROUTES: u32 = 6;
pub const THEMES: u32 = 7;
pub const BACK: u32 = 8;
pub const CONFIRM: u32 = 9;
pub const IMPORT: u32 = 10;
pub const SHARED: u32 = 11;
pub const RESET: u32 = 12;

// Stage 3-4 Home navigation & protection IDs
pub const GUARD_ACTION: u32 = 20;
pub const GUARD_UPGRADE: u32 = 21;
pub const PROFILES: u32 = 22;
pub const SETTINGS: u32 = 23;
pub const HEALTH: u32 = 24;
pub const PROCESSES: u32 = 25;
pub const OPEN_CLIENT: u32 = 26;

pub const ITEM: u32 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilePickerKind {
    ProfileImport,
    ClientExe,
    CoreExe,
    MixinYaml,
    RoutingExe,
    ProcessExe,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmAction {
    Core(Job),
    Protection {
        action: ProtectionAction,
        upgrade: bool,
    },
    DeleteSubscription {
        id: String,
        name: String,
    },
    DeleteNode {
        id: String,
        name: String,
    },
    InstallUpdate {
        version: String,
        asset_url: String,
        asset_name: String,
        expected_sha256: Option<String>,
    },
    RoutingVpnOnlySave {
        rules: Vec<String>,
        original: Vec<String>,
        settings: SettingsData,
    },
    RoutingReloadCore,
    TrafficCloseAll,
    TrafficClearLog,
    ProcessStop {
        id: String,
        title: String,
        original: Vec<ProcessGroupItem>,
    },
    ProcessNetwork {
        id: String,
        title: String,
        blocked: bool,
        original: Vec<ProcessGroupItem>,
    },
    ProcessDeleteGroup {
        id: String,
        title: String,
    },
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Servers,
    Theme,
    Confirm(ConfirmAction),
    Details(Job),
    // Stage 3A
    Profiles,
    ProfilesImport,
    // Stage 3B
    Settings,
    // Stage 4A
    ProtectionProgress,
    Health,
    // Stage 4B
    Routing,
    RoutingHistory,
    // Stage 4C
    Traffic,
    // Stage 4D
    Processes,
    ProcessEdit,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Hide,
    Run(Job),
    Import,
    Shared,
    Reset,
    PickFile(FilePickerKind),
    CopyText(String),
}

#[derive(Default)]
pub struct Screen {
    pub page: Page,
    pub return_page: Page,
    pub data: Option<Connection>,
    pub busy: Option<Job>,
    pub error: Option<String>,
    pub notice: Option<String>,
    details: Vec<(String, String, String)>,
    pub offset: usize,
    pub focus: u32,

    // Stage 3A: Profiles
    pub profiles: profiles::ProfilesState,
    // Stage 3B: Settings
    pub settings: settings::SettingsState,
    // Stage 4A: Protection & Health
    pub protection_progress: Option<protection::ProtectionProgressState>,
    pub health: Option<HealthSummary>,
    // Stage 4B: Routing
    pub routing: routing::RoutingState,
    // Stage 4C: Traffic & Logs
    pub traffic: traffic::TrafficState,
    // Stage 4D: Process Groups
    pub processes: processes::ProcessesState,
}

fn report_name(job: &Job) -> &'static str {
    match job {
        Job::Diagnose => "Диагностика подключения",
        Job::Traffic => "Трафик",
        Job::Routes => "Правила маршрутизации",
        _ => "Подключение",
    }
}

impl Screen {
    pub fn heading(&self) -> &str {
        match &self.page {
            Page::Home if self.error.is_some() && self.data.is_none() => "Ошибка подключения",
            Page::Home => self
                .data
                .as_ref()
                .map_or("Проверка подключения", Connection::title),
            Page::Servers => "Выбор сервера",
            Page::Theme => "Оформление",
            Page::Confirm(_) => "Подтверждение",
            Page::Details(job) => report_name(job),
            Page::Profiles => "Профили и VPN",
            Page::ProfilesImport => "Импорт серверов и подписок",
            Page::Settings => "Настройки подключения",
            Page::ProtectionProgress => self
                .protection_progress
                .as_ref()
                .map_or("Изменение защиты", |p| p.action.running_title()),
            Page::Health => "Проверка IP, DNS и сайтов",
            Page::Routing => "Маршрутизация",
            Page::RoutingHistory => "История правил",
            Page::Traffic => "Трафик и журнал",
            Page::Processes => "Группы процессов",
            Page::ProcessEdit => "Редактор группы процессов",
        }
    }

    pub fn subtitle(&self) -> &str {
        match &self.page {
            Page::Home if self.error.is_some() && self.data.is_none() => "Статус недоступен",
            Page::Home => self.data.as_ref().map_or("TunDeck", |d| d.guard.as_str()),
            Page::Theme => "Eldis · appearance.json v1",
            Page::Confirm(_) => "Проверьте действие перед продолжением",
            Page::Profiles | Page::ProfilesImport => {
                if self.profiles.snapshot.as_ref().is_some_and(|s| s.is_managed) {
                    "Встроенное ядро Mihomo · серверы, подписки, пинг"
                } else {
                    "Внешний клиент v2rayN · подписки и импорт"
                }
            }
            Page::Settings => {
                if self
                    .settings
                    .snapshot
                    .as_ref()
                    .is_some_and(|s| !crate::view::settings_editable(s.guard_state))
                {
                    "Редактирование заблокировано, пока включена защита"
                } else {
                    "Ядро, адаптер, DNS, Mixin, обновления и MCP"
                }
            }
            Page::ProtectionProgress => "Этапы применения правил Windows",
            Page::Health => "Внешний IP, прокси, DNS, IPv6 и доступность сервисов",
            Page::Routing => "Редактор правил, конфликты и сверка с активным ядром",
            Page::RoutingHistory => "Сохранённые снимки prepend-rules",
            Page::Traffic => "Активные соединения, быстрые маршруты и журнал ядра",
            Page::Processes => "Поиск, завершение и блокировка сети групп процессов",
            Page::ProcessEdit => "Условия поиска и вложенные группы",
            _ => "TunDeck",
        }
    }

    pub fn is_attention(&self) -> bool {
        self.error.is_some()
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.warning.is_some())
            || (self.page == Page::Routing && !self.routing.conflicts().is_empty())
    }

    pub fn form(&self, theme_status: &str) -> Result<Form, String> {
        let back = || button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад");
        let mut rows = match &self.page {
            Page::Home => home::rows(self),
            Page::Confirm(action) => protection::confirm_rows(action),
            Page::Theme => vec![
                back(),
                main_button(
                    button(
                        IMPORT,
                        "Файл темы",
                        self.error.as_deref().unwrap_or(theme_status),
                        "Импортировать…",
                    ),
                    false,
                ),
                button(
                    SHARED,
                    "Общая тема Eldis",
                    "Скопировать текущий appearance.json из папки wskit.",
                    "Загрузить",
                ),
                button(
                    RESET,
                    "Штатная тема",
                    "Удалить только локальную копию оформления TunDeck.",
                    "Восстановить",
                ),
            ],
            Page::Servers => {
                let mut rows = vec![back()];
                if let Some(core) = self.data.as_ref().and_then(|d| d.managed.as_ref()) {
                    let offset = clamp_offset(self.offset, core.servers.len());
                    for (i, s) in core.servers.iter().skip(offset).take(PAGE).enumerate() {
                        let selected = Some(s) == core.selected.as_ref();
                        let mut row = button(
                            ITEM + i as u32,
                            &s.name,
                            if selected {
                                "Для следующего подключения"
                            } else {
                                ""
                            },
                            if selected { "Выбран" } else { "Выбрать" },
                        );
                        row.enabled = !selected;
                        rows.push(row);
                    }
                    pager(&mut rows, self.offset, core.servers.len());
                }
                rows
            }
            Page::Details(_) => {
                let mut rows = vec![
                    back(),
                    button(
                        REFRESH,
                        "Последняя проверка",
                        self.error.as_deref().unwrap_or(
                            if self.details.is_empty() && self.busy.is_none() {
                                "Нет записей."
                            } else {
                                "Данные только для чтения."
                            },
                        ),
                        "Обновить",
                    ),
                ];
                let offset = clamp_offset(self.offset, self.details.len());
                for (i, (name, detail, value)) in
                    self.details.iter().skip(offset).take(PAGE).enumerate()
                {
                    rows.push(readonly_field(ITEM + i as u32, name, detail, value));
                }
                pager(&mut rows, self.offset, self.details.len());
                rows
            }
            Page::Profiles => profiles::rows(self),
            Page::ProfilesImport => profiles::import_rows(self),
            Page::Settings => settings::rows(self),
            Page::ProtectionProgress => protection::progress_rows(self),
            Page::Health => protection::health_rows(self),
            Page::Routing => routing::rows(self),
            Page::RoutingHistory => routing::history_rows(self),
            Page::Traffic => traffic::rows(self),
            Page::Processes => processes::rows(self),
            Page::ProcessEdit => processes::edit_rows(self),
        };
        if let Some(job) = &self.busy {
            let active = match job {
                Job::Start(_) | Job::Stop | Job::Select(_) => CONFIRM,
                Job::ProfilesPingAll(_) => profiles::PING_ALL,
                Job::SettingsSave { .. } => settings::SAVE,
                Job::RoutingSave { .. } => routing::SAVE,
                Job::ProcessesSave { .. } => processes::EDIT_SAVE,
                _ => REFRESH,
            };
            for row in &mut rows {
                row.enabled = false;
                if row.id == active {
                    if let Control::Button(b) = &mut row.control {
                        b.busy = true;
                    }
                }
            }
        }
        let mut form = Form::new(rows)?;
        form.set_focus(self.focus);
        if form.focus().is_none() {
            if let Some(id) = form.rows().iter().find(|r| r.enabled).map(|r| r.id) {
                form.set_focus(id);
            }
        }
        Ok(form)
    }

    pub fn escape(&mut self) -> Effect {
        if self.busy.is_some() || self.page == Page::Home {
            Effect::Hide
        } else {
            self.invoke(BACK)
        }
    }

    pub(crate) fn start(&mut self, job: Job) -> Effect {
        self.busy = Some(job.clone());
        self.error = None;
        self.notice = None;
        Effect::Run(job)
    }

    pub(crate) fn open_confirm(&mut self, action: ConfirmAction, return_to: Page) {
        self.return_page = return_to;
        self.page = Page::Confirm(action);
        self.error = None;
        self.focus = BACK;
    }

    /// Open a confirmation for protection toggle directly (e.g. from Tray menu).
    pub fn open_protection_confirm(&mut self) -> bool {
        if self.busy.is_some() {
            return false;
        }
        let Some(data) = &self.data else {
            return false;
        };
        if data.protection_disabled_reason().is_some() {
            return false;
        }
        let plan = crate::view::primary_protection_action(data.guard_state);
        self.open_confirm(
            ConfirmAction::Protection {
                action: plan.action,
                upgrade: false,
            },
            Page::Home,
        );
        true
    }

    pub fn invoke(&mut self, id: u32) -> Effect {
        if self.busy.is_some() {
            return Effect::None;
        }
        match self.page.clone() {
            Page::Home => home::invoke(self, id),
            Page::Theme => match id {
                IMPORT => Effect::Import,
                SHARED => Effect::Shared,
                RESET => Effect::Reset,
                BACK => {
                    self.page = Page::Home;
                    self.focus = THEMES;
                    self.error = None;
                    if self.data.is_none() {
                        self.start(Job::Refresh)
                    } else {
                        Effect::None
                    }
                }
                _ => Effect::None,
            },
            Page::Servers => self.invoke_servers(id),
            Page::Details(job) => self.invoke_details(job, id),
            Page::Confirm(action) => protection::invoke_confirm(self, action, id),
            Page::ProtectionProgress => protection::invoke_progress(self, id),
            Page::Health => protection::invoke_health(self, id),
            Page::Profiles => profiles::invoke(self, id),
            Page::ProfilesImport => profiles::invoke_import(self, id),
            Page::Settings => settings::invoke(self, id),
            Page::Routing => routing::invoke(self, id),
            Page::RoutingHistory => routing::invoke_history(self, id),
            Page::Traffic => traffic::invoke(self, id),
            Page::Processes => processes::invoke(self, id),
            Page::ProcessEdit => processes::invoke_edit(self, id),
        }
    }

    fn invoke_servers(&mut self, id: u32) -> Effect {
        let core = self.data.as_ref().and_then(|d| d.managed.as_ref());
        match id {
            ITEM.. => {
                if let Some(n) = core
                    .and_then(|c| {
                        let offset = clamp_offset(self.offset, c.servers.len());
                        c.servers.get(offset + (id - ITEM) as usize)
                    })
                    .cloned()
                {
                    self.open_confirm(ConfirmAction::Core(Job::Select(n)), Page::Servers);
                }
            }
            PREVIOUS | NEXT => {
                self.offset = if id == NEXT {
                    self.offset + PAGE
                } else {
                    self.offset.saturating_sub(PAGE)
                };
                self.focus = BACK;
            }
            BACK => {
                self.page = Page::Home;
                self.focus = SERVERS;
                self.error = None;
            }
            _ => (),
        }
        Effect::None
    }

    fn invoke_details(&mut self, job: Job, id: u32) -> Effect {
        match id {
            REFRESH => self.start(job),
            PREVIOUS | NEXT => {
                self.offset = if id == NEXT {
                    self.offset + PAGE
                } else {
                    self.offset.saturating_sub(PAGE)
                };
                self.focus = BACK;
                Effect::None
            }
            BACK => {
                self.focus = match job {
                    Job::Diagnose => DIAGNOSE,
                    Job::Traffic => TRAFFIC,
                    _ => ROUTES,
                };
                self.page = Page::Home;
                self.error = None;
                Effect::None
            }
            _ => Effect::None,
        }
    }

    /// Handle Toggle / Select / TextField value updates coming from Form.
    pub fn changed(&mut self, id: u32, form: &Form) -> Effect {
        if self.busy.is_some() {
            return Effect::None;
        }
        let Some(row) = form.row(id) else {
            return Effect::None;
        };
        match &row.control {
            Control::Toggle(t) => self.on_toggle(id, t.on),
            Control::Select(s) => self.on_select(id, s.selected),
            Control::TextField(tf) => {
                self.edit_changed(id, tf.value.clone());
                Effect::None
            }
            _ => Effect::None,
        }
    }

    fn on_toggle(&mut self, id: u32, on: bool) -> Effect {
        match self.page {
            Page::Profiles => profiles::on_toggle(self, id, on),
            Page::Settings => settings::on_toggle(self, id, on),
            Page::ProcessEdit => processes::on_toggle(self, id, on),
            _ => (),
        }
        Effect::None
    }

    fn on_select(&mut self, id: u32, index: usize) -> Effect {
        match self.page {
            Page::Profiles => {
                profiles::on_select(self, id, index);
                Effect::None
            }
            Page::Settings => {
                settings::on_select(self, id, index);
                Effect::None
            }
            Page::Routing => {
                routing::on_select(self, id, index);
                Effect::None
            }
            Page::Traffic => traffic::on_select(self, id, index),
            Page::ProcessEdit => {
                processes::on_select(self, id, index);
                Effect::None
            }
            _ => Effect::None,
        }
    }

    pub fn edit_changed(&mut self, id: u32, value: String) {
        if self.busy.is_some() {
            return;
        }
        match self.page {
            Page::Profiles => profiles::on_text(self, id, value),
            Page::ProfilesImport => profiles::on_import_text(self, id, value),
            Page::Settings => settings::on_text(self, id, value),
            Page::Routing => routing::on_text(self, id, value),
            Page::Traffic => traffic::on_text(self, id, value),
            Page::ProcessEdit => processes::on_text(self, id, value),
            _ => (),
        }
    }

    pub fn file_picked(&mut self, kind: FilePickerKind, path: String) -> Effect {
        if self.busy.is_some() {
            return Effect::None;
        }
        match kind {
            FilePickerKind::ProfileImport => self.start(Job::ProfilesImportFile(path)),
            FilePickerKind::ClientExe => {
                self.settings.draft.client_path = path;
                self.settings.dirty = true;
                self.focus = settings::CLIENT_PATH;
                Effect::None
            }
            FilePickerKind::CoreExe => {
                self.settings.draft.core_path = path;
                self.settings.dirty = true;
                self.focus = settings::CORE_PATH;
                Effect::None
            }
            FilePickerKind::MixinYaml => self.start(Job::SettingsImportMixin(Some(path))),
            FilePickerKind::RoutingExe => {
                self.routing.new_value = path;
                self.routing.form_error = None;
                self.focus = routing::RULE_VALUE;
                Effect::None
            }
            FilePickerKind::ProcessExe => {
                self.processes.new_selector_value = path;
                self.processes.form_error = None;
                self.focus = processes::SEL_VALUE;
                Effect::None
            }
        }
    }

    pub fn progress(&mut self, event: ProgressEvent) {
        match event {
            ProgressEvent::ProtectionStage(stage) => {
                if let Some(run) = self.protection_progress.as_mut() {
                    run.advance(stage);
                }
            }
            ProgressEvent::PingProgress {
                done,
                total,
                node_id,
                delay,
            } => {
                self.profiles.delays.insert(node_id, delay);
                self.profiles.ping_progress = Some((done, total));
            }
        }
    }

    pub fn complete(&mut self, result: Result<Report, String>) {
        let job = self.busy.take();
        self.error = None;
        match result {
            Ok(Report::Connection(data)) => {
                if let Some(Job::ProtectionChange(action)) = &job {
                    if let Some(run) = self.protection_progress.as_mut() {
                        run.finish();
                    }
                    self.notice = Some(action.success_message().into());
                } else if !matches!(self.page, Page::ProtectionProgress) {
                    self.page = Page::Home;
                    self.focus = if matches!(job, Some(Job::Refresh)) && self.data.is_some() {
                        REFRESH
                    } else {
                        TOGGLE
                    };
                }
                self.data = Some(data);
            }
            Ok(Report::Details(entries)) => {
                self.details = entries;
                self.offset = 0;
                self.focus = BACK;
            }
            Ok(Report::Profiles {
                snapshot,
                notice,
                connection,
            }) => {
                if let Some(conn) = connection {
                    self.data = Some(conn);
                }
                if let Some(settings_snap) = self.settings.snapshot.as_mut() {
                    settings_snap.core_installed = snapshot.core_installed;
                }
                let node_len = snapshot.nodes.len();
                let sub_len = snapshot.subscriptions.len();
                self.profiles.apply_snapshot(snapshot);
                self.offset = clamp_offset(
                    self.offset,
                    if self.profiles.tab == profiles::ProfilesTab::Servers {
                        node_len
                    } else {
                        sub_len
                    },
                );
                self.notice = notice;
                if matches!(self.page, Page::Confirm(_) | Page::ProfilesImport) {
                    self.page = Page::Profiles;
                    self.profiles.import_text.clear();
                    self.profiles.sub_name.clear();
                    self.profiles.sub_url.clear();
                }
                self.focus = BACK;
            }
            Ok(Report::NodePing { node_id, delay }) => {
                self.profiles.delays.insert(node_id, delay);
                self.notice = Some(match delay {
                    NodeDelay::Ms(ms) => format!("Задержка сервера: {ms} мс."),
                    NodeDelay::Failed => "Сервер не ответил на проверку задержки.".into(),
                });
            }
            Ok(Report::PingAllDone { results }) => {
                let mut alive = 0usize;
                for (id, delay) in results {
                    if matches!(delay, NodeDelay::Ms(_)) {
                        alive += 1;
                    }
                    self.profiles.delays.insert(id, delay);
                }
                self.profiles.ping_progress = None;
                self.notice = Some(format!("Проверка завершена: откликнулось серверов {alive}."));
            }
            Ok(Report::Settings {
                snapshot,
                notice,
                connection,
            }) => {
                if let Some(conn) = connection {
                    self.data = Some(conn);
                }
                self.settings.apply_snapshot(snapshot);
                self.notice = notice;
                if matches!(self.page, Page::Confirm(_)) {
                    self.page = Page::Settings;
                }
                self.focus = BACK;
            }
            Ok(Report::Detected(det)) => {
                self.settings.apply_detection(det);
                self.notice = Some("Поиск клиента завершён.".into());
            }
            Ok(Report::UpdateChecked(info)) => {
                let msg = if info.update_available {
                    format!(
                        "Доступно обновление: {}.",
                        info.latest_version.as_deref().unwrap_or("новая версия")
                    )
                } else {
                    format!("Установлена актуальная версия ({}).", info.current_version)
                };
                self.settings.update = Some(info);
                self.notice = Some(msg);
            }
            Ok(Report::UpdateLaunched(msg)) => {
                self.page = Page::Settings;
                self.notice = Some(msg);
                self.focus = BACK;
            }
            Ok(Report::Health(summary)) => {
                self.health = Some(summary);
                self.page = Page::Health;
                self.focus = BACK;
            }
            Ok(Report::Routing { snapshot, notice }) => {
                self.routing.apply_snapshot(snapshot);
                self.offset = clamp_offset(self.offset, self.routing.filtered_rules().len());
                self.notice = notice;
                if matches!(self.page, Page::Confirm(_) | Page::RoutingHistory) {
                    self.page = Page::Routing;
                }
                self.focus = BACK;
            }
            Ok(Report::RoutingDraftRecovered(recovered)) => {
                if let Some(rules) = recovered {
                    self.routing.draft = rules;
                    self.routing.has_recovery_draft = false;
                    self.notice = Some("Черновик правил восстановлен. Проверьте и сохраните.".into());
                } else {
                    self.routing.has_recovery_draft = false;
                    self.notice = Some("Черновик правил не найден.".into());
                }
            }
            Ok(Report::Traffic { snapshot, notice }) => {
                let conn_len = snapshot.connections.len();
                self.traffic.snapshot = Some(snapshot);
                self.offset = clamp_offset(self.offset, conn_len);
                self.notice = notice;
                if matches!(self.page, Page::Confirm(_)) {
                    self.page = Page::Traffic;
                }
                self.focus = BACK;
            }
            Ok(Report::Processes {
                snapshot,
                outcome,
                notice,
            }) => {
                let group_len = snapshot.groups.len();
                self.processes.apply_snapshot(snapshot);
                self.offset = clamp_offset(self.offset, group_len);
                if outcome.is_some() {
                    self.processes.last_outcome = outcome;
                }
                self.notice = notice;
                if matches!(self.page, Page::Confirm(_) | Page::ProcessEdit) {
                    self.page = Page::Processes;
                }
                self.focus = BACK;
            }
            Err(error) => {
                self.error = Some(error.clone());
                self.profiles.ping_progress = None;
                if matches!(self.page, Page::ProtectionProgress) {
                    if let Some(run) = self.protection_progress.as_mut() {
                        run.fail(error);
                    }
                    self.focus = BACK;
                } else if matches!(self.page, Page::Confirm(_)) {
                    let ret = self.return_page.clone();
                    if ret == Page::Home {
                        self.page = Page::Home;
                        if matches!(job, Some(Job::Start(_) | Job::Stop | Job::Select(_))) {
                            self.data = None;
                        }
                        self.focus = REFRESH;
                    } else {
                        self.page = ret;
                        self.focus = BACK;
                    }
                } else if self.page == Page::Home {
                    self.data = None;
                    self.focus = REFRESH;
                } else {
                    self.focus = REFRESH;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
