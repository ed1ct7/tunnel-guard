//! Stage 4A: Protection progress, IP/DNS/site health check, and unified confirmation dialog.
use super::{
    widgets::{button, main_button, readonly_field},
    ConfirmAction, Effect, Page, Screen, BACK, CONFIRM, GUARD_ACTION, HEALTH, ITEM, REFRESH,
    TOGGLE,
};
use crate::view::{
    expected_stages, Job, ProgressStageView, ProtectionAction, ProtectionBackendView,
};
use wskit_ui_win::controls::SettingRow;

pub const HEALTH_SPEED: u32 = 410;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionProgressState {
    pub action: ProtectionAction,
    pub steps: Vec<ProgressStageView>,
    pub current: Option<ProgressStageView>,
    pub done: bool,
    pub failed: Option<String>,
}

impl ProtectionProgressState {
    pub fn start(action: ProtectionAction, backend: Option<ProtectionBackendView>) -> Self {
        Self {
            action,
            steps: expected_stages(action, backend).to_vec(),
            current: None,
            done: false,
            failed: None,
        }
    }

    pub fn advance(&mut self, stage: ProgressStageView) {
        if self.done || self.failed.is_some() {
            return;
        }
        match stage {
            ProgressStageView::Done => self.done = true,
            ProgressStageView::Failed => {}
            other => {
                if let Some(idx) = self.steps.iter().position(|s| *s == other) {
                    let from = self
                        .current
                        .and_then(|c| self.steps.iter().position(|s| *s == c));
                    if from.is_none_or(|f| idx >= f) {
                        self.current = Some(other);
                    }
                } else {
                    let after = self
                        .current
                        .and_then(|c| self.steps.iter().position(|s| *s == c))
                        .map_or(0, |i| i + 1);
                    self.steps.insert(after, other);
                    self.current = Some(other);
                }
            }
        }
    }

    pub fn finish(&mut self) {
        self.done = true;
    }

    pub fn fail(&mut self, err: String) {
        self.failed = Some(err);
    }

    pub fn step_status(&self, index: usize) -> &'static str {
        if self.done {
            return "Выполнено";
        }
        let current = self
            .current
            .and_then(|c| self.steps.iter().position(|s| *s == c))
            .unwrap_or(0);
        if index < current {
            "Выполнено"
        } else if index > current {
            "Ожидает"
        } else if self.failed.is_some() {
            "Ошибка"
        } else {
            "Выполняется…"
        }
    }
}

pub fn confirm_rows(action: &ConfirmAction) -> Vec<SettingRow> {
    let (title, hint, caption, danger) = match action {
        ConfirmAction::Core(Job::Start(server)) => (
            format!("Подключиться к «{}»?", server.name),
            "Mihomo запустит TUN. Windows может запросить права администратора.".into(),
            "Подключить",
            false,
        ),
        ConfirmAction::Core(Job::Stop) => (
            "Отключить встроенный VPN?".into(),
            "Туннель остановится. При включённой защите сеть может стать недоступна.".into(),
            "Отключить",
            true,
        ),
        ConfirmAction::Core(Job::Select(server))
        | ConfirmAction::Core(Job::ProfilesSwitchNode(server)) => (
            format!("Выбрать «{}»?", server.name),
            "Сервер будет использован для VPN-соединения.".into(),
            "Выбрать",
            false,
        ),
        ConfirmAction::Protection {
            action: ProtectionAction::Enable,
            upgrade: true,
        } => (
            "Обновить фильтры WFP на месте?".into(),
            "Windows запросит права администратора. Замена пройдёт без перерыва в защите.".into(),
            "Обновить фильтры",
            false,
        ),
        ConfirmAction::Protection {
            action: ProtectionAction::Enable,
            upgrade: false,
        } => (
            "Включить защиту от утечек?".into(),
            "Windows запросит права администратора и заблокирует прямой выход мимо VPN-туннеля."
                .into(),
            "Включить защиту",
            false,
        ),
        ConfirmAction::Protection {
            action: ProtectionAction::Disable,
            ..
        } => (
            "Выключить защиту и восстановить правила?".into(),
            "Windows запросит права администратора. Приложения снова смогут выходить в интернет напрямую."
                .into(),
            "Выключить защиту",
            true,
        ),
        ConfirmAction::Protection {
            action: ProtectionAction::CleanLegacy,
            ..
        } => (
            "Удалить правила старой версии?".into(),
            "Windows запросит права администратора и очистит неактивные правила предыдущего переключателя."
                .into(),
            "Удалить правила",
            false,
        ),
        ConfirmAction::DeleteSubscription { name, .. } => (
            format!("Удалить подписку «{name}»?"),
            "Подписка и все её серверы будут удалены из профиля TunDeck.".into(),
            "Удалить подписку",
            true,
        ),
        ConfirmAction::DeleteNode { name, .. } => (
            format!("Удалить сервер «{name}»?"),
            "Запись будет удалена из списка серверов TunDeck.".into(),
            "Удалить сервер",
            true,
        ),
        ConfirmAction::InstallUpdate {
            version,
            asset_name,
            ..
        } => (
            format!("Установить обновление {version}?"),
            format!("Скачает установщик {asset_name} с GitHub Releases и проверит SHA-256."),
            "Скачать и установить",
            false,
        ),
        ConfirmAction::RoutingVpnOnlySave { .. } => (
            "Включить режим «Только выбранное через VPN»?".into(),
            "Весь трафик вне списка пойдёт напрямую, даже при включённой защите.".into(),
            "Сохранить и включить",
            true,
        ),
        ConfirmAction::RoutingReloadCore => (
            "Применить правила в работающем ядре?".into(),
            "Активные соединения могут на мгновение переподключиться без перезапуска клиента."
                .into(),
            "Применить сейчас",
            false,
        ),
        ConfirmAction::TrafficCloseAll => (
            "Закрыть все активные соединения?".into(),
            "Текущие загрузки и сессии через ядро будут разорваны.".into(),
            "Закрыть все",
            true,
        ),
        ConfirmAction::TrafficClearLog => (
            "Очистить файл журнала ядра?".into(),
            "Содержимое runtime/core.log будет удалено.".into(),
            "Очистить журнал",
            true,
        ),
        ConfirmAction::ProcessStop { title, .. } => (
            format!("Завершить группу «{title}»?"),
            "Процессы и службы группы будут остановлены принудительно без сохранения данных."
                .into(),
            "Завершить",
            true,
        ),
        ConfirmAction::ProcessNetwork { title, blocked, .. } => {
            if *blocked {
                (
                    format!("Заблокировать сеть для «{title}»?"),
                    "Windows запросит права администратора (WFP). Блокировка действует до отмены."
                        .into(),
                    "Заблокировать сеть",
                    true,
                )
            } else {
                (
                    format!("Вернуть доступ к сети для «{title}»?"),
                    "Windows запросит права администратора и снимет WFP-блокировку группы.".into(),
                    "Вернуть сеть",
                    false,
                )
            }
        }
        ConfirmAction::ProcessDeleteGroup { title, .. } => (
            format!("Удалить группу «{title}»?"),
            "Группа будет удалена из process-groups.json.".into(),
            "Удалить группу",
            true,
        ),
        _ => (
            "Подтвердите действие".into(),
            "Проверьте параметры перед продолжением.".into(),
            "Продолжить",
            false,
        ),
    };
    vec![
        main_button(button(CONFIRM, title, hint, caption), danger),
        button(
            BACK,
            "Оставить как есть",
            "Изменения не будут внесены.",
            "Отмена",
        ),
    ]
}

pub fn invoke_confirm(s: &mut Screen, action: ConfirmAction, id: u32) -> Effect {
    match id {
        CONFIRM => match action {
            ConfirmAction::Core(job) => match s.data.as_ref() {
                Some(conn) => match conn.validate(&job) {
                    Ok(()) => s.start(job),
                    Err(err) => {
                        s.error = Some(err);
                        s.page = s.return_page.clone();
                        s.focus = BACK;
                        Effect::None
                    }
                },
                None => {
                    s.error = Some("Состояние подключения не загружено. Обновите данные.".into());
                    s.page = s.return_page.clone();
                    s.focus = BACK;
                    Effect::None
                }
            },
            ConfirmAction::Protection { action, .. } => {
                let job = Job::ProtectionChange(action);
                match s.data.as_ref() {
                    Some(conn) => match conn.validate(&job) {
                        Ok(()) => {
                            let backend = conn.active_backend.or(Some(conn.configured_backend));
                            s.protection_progress =
                                Some(ProtectionProgressState::start(action, backend));
                            s.page = Page::ProtectionProgress;
                            s.focus = BACK;
                            s.start(job)
                        }
                        Err(err) => {
                            s.error = Some(err);
                            s.page = s.return_page.clone();
                            s.focus = BACK;
                            Effect::None
                        }
                    },
                    None => {
                        s.error =
                            Some("Состояние защиты не загружено. Обновите данные.".into());
                        s.page = s.return_page.clone();
                        s.focus = BACK;
                        Effect::None
                    }
                }
            }
            ConfirmAction::DeleteSubscription { id, .. } => {
                s.start(Job::ProfilesDeleteSubscription(id))
            }
            ConfirmAction::DeleteNode { id, .. } => s.start(Job::ProfilesDeleteNode(id)),
            ConfirmAction::InstallUpdate {
                asset_url,
                asset_name,
                expected_sha256,
                ..
            } => s.start(Job::SettingsInstallUpdate {
                asset_url,
                asset_name,
                expected_sha256,
            }),
            ConfirmAction::RoutingVpnOnlySave {
                rules,
                original,
                settings,
            } => s.start(Job::RoutingSave {
                rules,
                original,
                settings,
            }),
            ConfirmAction::RoutingReloadCore => s.start(Job::RoutingReloadCore),
            ConfirmAction::TrafficCloseAll => s.start(Job::TrafficCloseAll),
            ConfirmAction::TrafficClearLog => s.start(Job::TrafficClearLog),
            ConfirmAction::ProcessStop { id, original, .. } => s.start(Job::ProcessesRun {
                id,
                stop: true,
                original,
            }),
            ConfirmAction::ProcessNetwork {
                id,
                blocked,
                original,
                ..
            } => s.start(Job::ProcessesSetNetwork {
                id,
                blocked,
                original,
            }),
            ConfirmAction::ProcessDeleteGroup { id, .. } => {
                let original = s.processes.original.clone();
                let mut next = original.clone();
                next.retain(|g| g.id != id);
                s.start(Job::ProcessesSave {
                    groups: next,
                    original,
                })
            }
        },
        BACK => {
            let ret = s.return_page.clone();
            s.focus = match &action {
                ConfirmAction::Core(Job::Select(n)) if ret == Page::Servers => s
                    .data
                    .as_ref()
                    .and_then(|d| d.managed.as_ref())
                    .and_then(|c| c.servers.iter().skip(s.offset).position(|srv| srv == n))
                    .map_or(BACK, |i| ITEM + i as u32),
                ConfirmAction::Core(_) if ret == Page::Home => TOGGLE,
                ConfirmAction::Protection { .. } => GUARD_ACTION,
                _ => BACK,
            };
            s.page = ret;
            s.error = None;
            Effect::None
        }
        _ => Effect::None,
    }
}

pub fn progress_rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = Vec::new();
    let Some(run) = &s.protection_progress else {
        rows.push(button(BACK, "Обзор", "Вернуться к состоянию защиты", "Назад"));
        return rows;
    };
    let summary_desc = if let Some(err) = &run.failed {
        err.clone()
    } else if run.done {
        run.action.success_message().into()
    } else {
        run.current
            .and_then(ProgressStageView::hint)
            .unwrap_or("Операция выполняется. Не закрывайте окно до завершения.")
            .into()
    };
    let status_val = if run.failed.is_some() {
        "Ошибка"
    } else if run.done {
        "Готово"
    } else {
        "Выполняется"
    };
    rows.push(readonly_field(
        ITEM,
        run.action.running_title(),
        summary_desc,
        status_val,
    ));
    for (i, stage) in run.steps.iter().enumerate() {
        rows.push(readonly_field(
            ITEM + 1 + i as u32,
            stage.label(),
            stage.hint().unwrap_or(""),
            run.step_status(i),
        ));
    }
    rows.push(main_button(
        button(
            BACK,
            "Обзор",
            "Вернуться к состоянию VPN и защиты",
            if run.done || run.failed.is_some() {
                "Готово"
            } else {
                "Назад"
            },
        ),
        false,
    ));
    rows
}

pub fn invoke_progress(s: &mut Screen, id: u32) -> Effect {
    if id == BACK {
        s.page = Page::Home;
        s.focus = GUARD_ACTION;
        s.error = None;
    }
    Effect::None
}

pub fn health_rows(s: &Screen) -> Vec<SettingRow> {
    let mut rows = vec![
        button(BACK, "Обзор", "Вернуться к состоянию VPN и защиты", "Назад"),
        main_button(
            button(
                REFRESH,
                "Быстрая проверка IP, DNS и сайтов",
                s.error
                    .as_deref()
                    .unwrap_or("Проверяет внешний IP, прокси, DNS, IPv6 и ключевые сервисы"),
                "Проверить",
            ),
            false,
        ),
        button(
            HEALTH_SPEED,
            "Проверка со скоростью канала",
            "Дополнительно замеряет скорость скачивания (2 МБ через Cloudflare)",
            "Со скоростью",
        ),
    ];
    let Some(h) = &s.health else {
        return rows;
    };
    let mut idx = 0u32;
    let mut next_id = || {
        let id = ITEM + idx;
        idx += 1;
        id
    };
    let egress_val = h
        .egress_ip
        .clone()
        .unwrap_or_else(|| "Не определён".into());
    rows.push(readonly_field(
        next_id(),
        "Системный выход (TUN)",
        &h.egress_geo,
        egress_val,
    ));
    let match_desc = match h.ip_matches {
        Some(true) => "Совпадает с локальным прокси — туннель работает корректно.",
        Some(false) => "IP туннеля и прокси различаются — возможен прямой выход мимо VPN.",
        None => "Сравнение с локальным прокси недоступно.",
    };
    rows.push(readonly_field(
        next_id(),
        "IP локального прокси",
        match_desc,
        h.proxy_ip.clone().unwrap_or_else(|| "Не определён".into()),
    ));
    if let Some(cf) = &h.cloudflare_trace {
        rows.push(readonly_field(
            next_id(),
            "Cloudflare Trace",
            "Регион и дата-центр глазами Cloudflare",
            cf,
        ));
    }
    rows.push(readonly_field(
        next_id(),
        "DNS-проверка",
        &h.dns_detail,
        h.dns_status.label(),
    ));
    rows.push(readonly_field(
        next_id(),
        "Проверка утечки IPv6",
        &h.ipv6_detail,
        if h.ipv6_leak {
            "Утечка IPv6"
        } else {
            "Нет утечки"
        },
    ));
    if let Some(speed) = &h.speed_detail {
        rows.push(readonly_field(
            next_id(),
            "Скорость скачивания",
            "Замер Cloudflare 2 МБ",
            speed,
        ));
    }
    for svc in &h.services {
        rows.push(readonly_field(
            next_id(),
            &svc.label,
            format!("{} · {} мс", svc.detail, svc.latency_ms),
            svc.status.label(),
        ));
    }
    rows
}

pub fn invoke_health(s: &mut Screen, id: u32) -> Effect {
    match id {
        BACK => {
            s.page = Page::Home;
            s.focus = HEALTH;
            s.error = None;
            Effect::None
        }
        REFRESH => s.start(Job::HealthCheck {
            include_speed: false,
        }),
        HEALTH_SPEED => s.start(Job::HealthCheck {
            include_speed: true,
        }),
        _ => Effect::None,
    }
}
