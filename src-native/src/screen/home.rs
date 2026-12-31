//! Home / Overview screen: VPN status, Protection status/actions/recovery, and section navigation.
use super::{
    widgets::{button, main_button},
    ConfirmAction, Effect, Page, Screen, DIAGNOSE, GUARD_ACTION, GUARD_UPGRADE, HEALTH,
    OPEN_CLIENT, PROCESSES, PROFILES, REFRESH, ROUTES, SERVERS, SETTINGS, THEMES, TOGGLE, TRAFFIC,
};
use crate::view::{primary_protection_action, Job, ProtectionAction};
use wskit_ui_win::controls::SettingRow;

pub fn rows(s: &Screen) -> Vec<SettingRow> {
    let Some(data) = &s.data else {
        return vec![
            main_button(
                button(
                    REFRESH,
                    "Статус VPN и защиты",
                    s.error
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

    let mut rows = Vec::new();
    let mut has_primary = false;

    if let Some(core) = &data.managed {
        let name = if core.running {
            super::widgets::safe_label(
                core.active.as_deref().unwrap_or(""),
                "Сервер не определён",
            )
        } else {
            super::widgets::safe_label(
                core.selected.as_ref().map_or("", |n| n.name.as_str()),
                "Сервер не выбран",
            )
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
        if !core.running {
            has_primary = true;
        }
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

    // Protection action & recovery row (Stage 4A)
    let guard_plan = primary_protection_action(data.guard_state);
    let guard_blocked = data.protection_disabled_reason();
    let guard_desc = match (guard_blocked, data.warning.as_deref(), s.notice.as_deref()) {
        (Some(why), _, _) => why.into(),
        (None, Some(warn), _) => warn.into(),
        (None, None, Some(note)) => note.into(),
        (None, None, None) => match data.guard_state {
            crate::view::GuardStateView::On => {
                "Трафик идёт только через VPN; при обрыве туннеля прямой выход блокируется.".into()
            }
            crate::view::GuardStateView::Off => {
                "Включите защиту, чтобы заблокировать прямой выход при обрыве VPN.".into()
            }
            crate::view::GuardStateView::Partial => {
                "Правила применены частично. Восстановите исходную политику Windows.".into()
            }
            crate::view::GuardStateView::LegacyInactive => {
                "Остались неактивные правила старой версии. Удалите их перед включением.".into()
            }
            _ => data.parameters.clone(),
        },
    };
    let mut guard_row = button(GUARD_ACTION, &data.guard, guard_desc, guard_plan.label);
    guard_row.enabled = guard_blocked.is_none();
    if guard_plan.danger {
        guard_row = main_button(guard_row, true);
    } else if !has_primary {
        guard_row = main_button(guard_row, false);
        has_primary = true;
    }
    rows.push(guard_row);

    if data.can_upgrade_policy && data.trusted {
        rows.push(button(
            GUARD_UPGRADE,
            "Фильтры защиты устарели",
            "Обновить набор фильтров WFP на месте без разрыва защиты.",
            "Обновить фильтры",
        ));
    }

    // Parameters & refresh row
    let label = if data.managed.is_some() {
        "Параметры туннеля"
    } else {
        "Подключением управляет v2rayN"
    };
    let mut info = data.parameters.clone();
    if let Some(error) = &s.error {
        info = format!("{error}\n{info}");
    } else if let Some(warning) = &data.warning {
        info = format!("{warning}\n{info}");
    }
    let refresh = button(REFRESH, label, info, "Обновить");
    rows.push(if !has_primary {
        main_button(refresh, false)
    } else {
        refresh
    });

    if data.managed.is_none() {
        rows.push(button(
            OPEN_CLIENT,
            "Внешний клиент v2rayN",
            "Запустить настроенный v2rayN.exe для управления туннелем",
            "Открыть v2rayN",
        ));
    }

    // Stage 3 & 4 full navigation
    rows.push(button(
        PROFILES,
        "Профили и VPN",
        "Импорт, подписки, подготовка ядра, пинг и фильтры серверов",
        "Открыть",
    ));
    rows.push(button(
        SETTINGS,
        "Настройки подключения",
        data.settings_disabled_reason()
            .unwrap_or("Режим ядра, адаптер, DNS, поиск v2rayN, Mixin, обновления и MCP"),
        "Настройки",
    ));
    rows.push(button(
        HEALTH,
        "Проверка IP, DNS и сайтов",
        "Внешний IP, сверка с прокси, утечки DNS/IPv6 и доступность сервисов",
        "Проверить",
    ));
    rows.push(button(
        DIAGNOSE,
        "Диагностика",
        "Проверить клиент, порты, Mixin и настройки TUN",
        "Проверить",
    ));
    rows.push(button(
        ROUTES,
        "Маршрутизация",
        "Редактор правил, конфликты, история и сверка с активным ядром",
        "Правила",
    ));
    rows.push(button(
        TRAFFIC,
        "Трафик и журнал",
        "Соединения, быстрые маршруты, история прямых выходов и логи ядра",
        "Открыть",
    ));
    rows.push(button(
        PROCESSES,
        "Процессы",
        "Группы процессов, поиск, завершение и блокировка сети (WFP)",
        "Группы",
    ));
    rows.push(button(
        THEMES,
        "Оформление",
        "Импорт или возврат к штатной теме Eldis",
        "Настроить",
    ));
    rows
}

pub fn invoke(s: &mut Screen, id: u32) -> Effect {
    let core = s.data.as_ref().and_then(|d| d.managed.as_ref());
    match id {
        REFRESH => s.start(Job::Refresh),
        THEMES => {
            s.page = Page::Theme;
            s.error = None;
            s.focus = super::IMPORT;
            Effect::None
        }
        TOGGLE => {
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
            s.open_confirm(ConfirmAction::Core(job), Page::Home);
            Effect::None
        }
        SERVERS if core.is_some_and(|c| !c.running) => {
            s.page = Page::Servers;
            s.focus = super::BACK;
            s.offset = 0;
            Effect::None
        }
        GUARD_ACTION => {
            let Some(data) = &s.data else {
                return Effect::None;
            };
            if data.protection_disabled_reason().is_some() {
                return Effect::None;
            }
            let plan = primary_protection_action(data.guard_state);
            s.open_confirm(
                ConfirmAction::Protection {
                    action: plan.action,
                    upgrade: false,
                },
                Page::Home,
            );
            Effect::None
        }
        GUARD_UPGRADE => {
            if s.data
                .as_ref()
                .is_some_and(|d| d.can_upgrade_policy && d.trusted)
            {
                s.open_confirm(
                    ConfirmAction::Protection {
                        action: ProtectionAction::Enable,
                        upgrade: true,
                    },
                    Page::Home,
                );
            }
            Effect::None
        }
        OPEN_CLIENT if s.data.as_ref().is_some_and(|d| d.managed.is_none()) => {
            s.start(Job::SettingsOpenClient)
        }
        PROFILES if s.data.is_some() => {
            s.page = Page::Profiles;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::ProfilesLoad)
        }
        SETTINGS if s.data.is_some() => {
            s.page = Page::Settings;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::SettingsLoad)
        }
        HEALTH if s.data.is_some() => {
            s.page = Page::Health;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::HealthCheck {
                include_speed: false,
            })
        }
        DIAGNOSE if s.data.is_some() => {
            s.page = Page::Details(Job::Diagnose);
            s.focus = super::BACK;
            s.offset = 0;
            s.details.clear();
            s.start(Job::Diagnose)
        }
        ROUTES if s.data.is_some() => {
            s.page = Page::Routing;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::RoutingLoad)
        }
        TRAFFIC if s.data.is_some() => {
            s.page = Page::Traffic;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::TrafficLoad)
        }
        PROCESSES if s.data.is_some() => {
            s.page = Page::Processes;
            s.offset = 0;
            s.focus = super::BACK;
            s.start(Job::ProcessesLoad)
        }
        _ => Effect::None,
    }
}
