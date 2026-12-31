use crate::view::{Connection, Job, Report};
use wskit_ui_win::controls::{Button, ButtonKind, Control, Form, SettingRow, TextField};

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
const PREVIOUS: u32 = 13;
const NEXT: u32 = 14;
pub const ITEM: u32 = 100;
const PAGE: usize = 20;

#[derive(Default, Debug, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Servers,
    Theme,
    Confirm(Job),
    Details(Job),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Hide,
    Run(Job),
    Import,
    Shared,
    Reset,
}

#[derive(Default)]
pub struct Screen {
    pub page: Page,
    pub data: Option<Connection>,
    pub busy: Option<Job>,
    pub error: Option<String>,
    details: Vec<(String, String, String)>,
    offset: usize,
    pub focus: u32,
}

fn button(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    caption: &str,
) -> SettingRow {
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled: true,
        control: Control::Button(Button {
            label: caption.into(),
            kind: ButtonKind::Secondary,
            busy: false,
        }),
    }
}
fn main_button(mut row: SettingRow, danger: bool) -> SettingRow {
    if let Control::Button(b) = &mut row.control {
        b.kind = if danger {
            ButtonKind::Danger
        } else {
            ButtonKind::Primary
        };
    }
    row
}

fn report_name(job: &Job) -> &'static str {
    match job {
        Job::Diagnose => "Проверка подключения",
        Job::Traffic => "Трафик",
        Job::Routes => "Правила маршрутизации",
        _ => "Подключение",
    }
}

impl Screen {
    pub fn heading(&self) -> &str {
        match &self.page {
            Page::Home if self.error.is_some() => "Ошибка подключения",
            Page::Home => self
                .data
                .as_ref()
                .map_or("Проверка подключения", Connection::title),
            Page::Servers => "Выбор сервера",
            Page::Theme => "Оформление",
            Page::Confirm(_) => "Подтверждение",
            Page::Details(job) => report_name(job),
        }
    }

    pub fn subtitle(&self) -> &str {
        match &self.page {
            Page::Home if self.error.is_some() => "Статус недоступен",
            Page::Home => self.data.as_ref().map_or("TunDeck", |d| d.guard.as_str()),
            Page::Theme => "Eldis · appearance.json v1",
            Page::Confirm(_) => "Проверьте действие перед продолжением",
            _ => "Подключение",
        }
    }

    fn home(&self) -> Vec<SettingRow> {
        let Some(data) = &self.data else {
            return vec![
                main_button(
                    button(
                        REFRESH,
                        "Статус VPN",
                        self.error
                            .as_deref()
                            .unwrap_or("Проверяем адаптер и защиту…"),
                        "Повторить",
                    ),
                    false,
                ),
                button(
                    THEMES,
                    "Оформление",
                    "Импорт или возврат к штатной теме",
                    "Настроить",
                ),
            ];
        };
        let mut rows = vec![];
        if let Some(core) = &data.managed {
            let name = if core.running {
                core.active.as_deref().unwrap_or("Сервер не определён")
            } else {
                core.selected
                    .as_ref()
                    .map_or("Сервер не выбран", |n| &n.name)
            };
            let reason = core.disabled_reason();
            let hint = match (reason, core.last_error.as_deref()) {
                (Some(why), Some(error)) => format!("{why}\n{error}"),
                (Some(why), None) => why.into(),
                (None, Some(error)) => error.into(),
                _ => "Встроенное ядро Mihomo".into(),
            };
            let mut toggle = main_button(
                button(
                    TOGGLE,
                    name,
                    hint,
                    if core.running {
                        "Отключить"
                    } else {
                        "Подключить"
                    },
                ),
                core.running,
            );
            toggle.enabled = reason.is_none();
            rows.push(toggle);
            if !core.running && !core.servers.is_empty() {
                rows.push(button(
                    SERVERS,
                    "Сервер для подключения",
                    "Выбор сохранится до следующего запуска.",
                    "Выбрать сервер",
                ));
            }
        }
        let label = if data.managed.is_some() {
            "Параметры туннеля"
        } else {
            "Подключением управляет v2rayN"
        };
        let mut info = data.parameters.clone();
        if let Some(warning) = &data.warning {
            info = format!("{warning}\n{info}");
        }
        let refresh = button(REFRESH, label, info, "Обновить");
        rows.push(if data.managed.is_none() {
            main_button(refresh, false)
        } else {
            refresh
        });
        rows.push(button(
            DIAGNOSE,
            "Диагностика",
            "Проверить клиент, порты и настройки TUN",
            "Проверить",
        ));
        rows.push(button(
            TRAFFIC,
            "Трафик",
            "Соединения, процессы и ошибки ядра",
            "Сводка",
        ));
        rows.push(button(
            ROUTES,
            "Маршрутизация",
            "Сохранённые правила в порядке применения",
            "Правила",
        ));
        rows.push(button(
            THEMES,
            "Оформление",
            "Импорт или возврат к штатной теме",
            "Настроить",
        ));
        rows
    }

    pub fn form(&self, theme_status: &str) -> Result<Form, String> {
        let back = || button(BACK, "Подключение", "Вернуться к состоянию VPN", "Назад");
        let mut rows = match &self.page {
            Page::Home => self.home(),
            Page::Confirm(job) => {
                let (title, hint, caption) = match job {
                    Job::Start(server) => (
                        format!("Подключиться к «{}»?", server.name),
                        "Mihomo запустит TUN. Windows может запросить права администратора.",
                        "Подключить",
                    ),
                    Job::Stop => (
                        "Отключить встроенный VPN?".into(),
                        "Туннель остановится. При включённой защите сеть может стать недоступна.",
                        "Отключить",
                    ),
                    Job::Select(server) => (
                        format!("Выбрать «{}»?", server.name),
                        "Сервер будет использован при следующем подключении.",
                        "Выбрать",
                    ),
                    _ => return Err("Недопустимое подтверждение.".into()),
                };
                vec![
                    main_button(button(CONFIRM, title, hint, caption), *job == Job::Stop),
                    button(
                        BACK,
                        "Оставить как есть",
                        "Изменения не будут внесены.",
                        "Отмена",
                    ),
                ]
            }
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
                    for (i, s) in core.servers.iter().skip(self.offset).take(PAGE).enumerate() {
                        let selected = Some(s) == core.selected.as_ref();
                        let mut row = button(
                            ITEM + i as u32,
                            &s.name,
                            if selected {
                                "Для следующего подключения"
                            } else {
                                ""
                            },
                            if selected {
                                "Выбран"
                            } else {
                                "Выбрать"
                            },
                        );
                        row.enabled = !selected;
                        rows.push(row);
                    }
                    self.pager(&mut rows, core.servers.len());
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
                for (i, (name, detail, value)) in
                    self.details.iter().skip(self.offset).take(PAGE).enumerate()
                {
                    let mut row = button(ITEM + i as u32, name, detail, "");
                    row.control = Control::TextField(TextField {
                        value: value.clone(),
                        readonly: true,
                        multiline: false,
                    });
                    rows.push(row);
                }
                self.pager(&mut rows, self.details.len());
                rows
            }
        };
        if let Some(job) = &self.busy {
            let active = match job {
                Job::Start(_) | Job::Stop | Job::Select(_) => CONFIRM,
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

    fn pager(&self, rows: &mut Vec<SettingRow>, count: usize) {
        if self.offset > 0 {
            rows.push(button(PREVIOUS, "Предыдущая страница", "", "Ранее"));
        }
        if self.offset + PAGE < count {
            rows.push(button(NEXT, "Следующая страница", "", "Далее"));
        }
    }

    pub fn escape(&mut self) -> Effect {
        if self.busy.is_some() || self.page == Page::Home {
            Effect::Hide
        } else {
            self.invoke(BACK)
        }
    }

    fn start(&mut self, job: Job) -> Effect {
        self.busy = Some(job.clone());
        self.error = None;
        Effect::Run(job)
    }

    pub fn invoke(&mut self, id: u32) -> Effect {
        if self.busy.is_some() {
            return Effect::None;
        }
        let core = self.data.as_ref().and_then(|d| d.managed.as_ref());
        match (&self.page, id) {
            (Page::Home, REFRESH) => return self.start(Job::Refresh),
            (Page::Home, THEMES) => {
                self.page = Page::Theme;
                self.error = None;
                self.focus = IMPORT;
            }
            (Page::Home, TOGGLE) => {
                let Some(c) = core.filter(|c| c.disabled_reason().is_none()) else {
                    return Effect::None;
                };
                let job = if c.running {
                    Job::Stop
                } else if let Some(n) = &c.selected {
                    Job::Start(n.clone())
                } else {
                    return Effect::None;
                };
                self.page = Page::Confirm(job);
                self.focus = BACK;
            }
            (Page::Home, SERVERS) if core.is_some_and(|c| !c.running) => {
                self.page = Page::Servers;
                self.focus = BACK;
                self.offset = 0;
            }
            (Page::Servers, ITEM..) => {
                if let Some(n) =
                    core.and_then(|c| c.servers.get(self.offset + (id - ITEM) as usize))
                {
                    self.page = Page::Confirm(Job::Select(n.clone()));
                    self.focus = BACK;
                }
            }
            (Page::Confirm(job), CONFIRM) => {
                let job = job.clone();
                if self.data.as_ref().is_some_and(|c| c.validate(&job).is_ok()) {
                    return self.start(job);
                }
            }
            (Page::Theme, IMPORT) => return Effect::Import,
            (Page::Theme, SHARED) => return Effect::Shared,
            (Page::Theme, RESET) => return Effect::Reset,
            (Page::Home, DIAGNOSE | TRAFFIC | ROUTES) if self.data.is_some() => {
                let job = match id {
                    DIAGNOSE => Job::Diagnose,
                    TRAFFIC => Job::Traffic,
                    _ => Job::Routes,
                };
                self.page = Page::Details(job.clone());
                self.focus = BACK;
                self.offset = 0;
                self.details.clear();
                return self.start(job);
            }
            (Page::Details(job), REFRESH) => return self.start(job.clone()),
            (Page::Details(_) | Page::Servers, PREVIOUS | NEXT) => {
                self.offset = if id == NEXT {
                    self.offset + PAGE
                } else {
                    self.offset.saturating_sub(PAGE)
                };
                self.focus = BACK;
            }
            (_, BACK) => {
                self.focus = match &self.page {
                    Page::Theme => THEMES,
                    Page::Servers => SERVERS,
                    Page::Confirm(Job::Select(n)) => core
                        .and_then(|c| c.servers.iter().skip(self.offset).position(|s| s == n))
                        .map_or(BACK, |i| ITEM + i as u32),
                    Page::Confirm(_) => TOGGLE,
                    Page::Details(Job::Diagnose) => DIAGNOSE,
                    Page::Details(Job::Traffic) => TRAFFIC,
                    _ => ROUTES,
                };
                self.page = if matches!(self.page, Page::Confirm(Job::Select(_))) {
                    Page::Servers
                } else {
                    Page::Home
                };
                self.error = None;
                if self.data.is_none() && self.page == Page::Home {
                    return self.start(Job::Refresh);
                }
            }
            _ => (),
        }
        Effect::None
    }

    pub fn complete(&mut self, result: Result<Report, String>) {
        let job = self.busy.take();
        self.error = None;
        match result {
            Ok(Report::Connection(data)) => {
                self.page = Page::Home;
                self.focus = if matches!(job, Some(Job::Refresh)) && self.data.is_some() {
                    REFRESH
                } else {
                    TOGGLE
                };
                self.data = Some(data);
            }
            Ok(Report::Details(entries)) => {
                self.details = entries;
                self.offset = 0;
                self.focus = BACK;
            }
            Err(error) => {
                self.error = Some(error);
                if !matches!(self.page, Page::Details(_)) {
                    self.page = Page::Home;
                    self.data = None;
                }
                self.focus = REFRESH;
            }
        }
    }
}

#[cfg(test)]
mod tests;
