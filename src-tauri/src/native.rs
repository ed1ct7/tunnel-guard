//! Small, typed surface for the opt-in Win32 host. No Tauri events or monitors.
pub mod view;

use crate::{
    diagnose::{self, CheckId, CheckStatus},
    managed_core, profiles, rules,
    settings::{self, CoreMode, DnsMode, ProtectionBackend},
    status::{self, GuardState, StatusWarning},
    traffic, windows, Result,
};
use view::{Connection, Job, Managed, Report, Server};

fn installed() -> bool {
    std::env::current_exe().is_ok_and(|exe| windows::installed_for_all_users(&exe))
}

fn usable(node: &profiles::ProxyNode) -> bool {
    let field = |key: &str| {
        node.proxy[key]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
    };
    // Check credentials only inside the service. They never enter a view or diagnostic.
    let complete = match node.proxy["type"].as_str() {
        Some("ss") => field("cipher") && field("password"),
        Some("vless" | "vmess") => field("uuid"),
        Some("trojan" | "hysteria2") => field("password"),
        Some("wireguard") => field("private-key") && field("public-key"),
        Some("tuic") => field("token") || (field("uuid") && field("password")),
        Some("direct" | "reject" | "dns" | "proxy") | None => false,
        Some(_) => field("type"),
    };
    complete
        && !node.id.is_empty()
        && node.id != profiles::AUTO_NODE_ID
        && !node.name.trim().is_empty()
        && !node.name.chars().any(char::is_control)
        && !profiles::is_info_dummy(&node.name)
        && field("server")
        && node.proxy["port"]
            .as_u64()
            .is_some_and(|n| (1..=65535).contains(&n))
}

fn servers(store: &profiles::ProfilesStore) -> (Vec<Server>, usize, Option<Server>) {
    let mut list: Vec<_> = store
        .nodes
        .iter()
        .filter(|n| usable(n))
        .map(|n| Server {
            id: n.id.clone(),
            name: n.name.clone(),
        })
        .collect();
    let invalid = store.nodes.len() - list.len();
    if invalid == 0 && !list.is_empty() {
        list.insert(
            0,
            Server {
                id: profiles::AUTO_NODE_ID.into(),
                name: "Автовыбор".into(),
            },
        );
    }
    let selected = list
        .iter()
        .find(|n| Some(&n.id) == store.active_node_id.as_ref())
        .cloned();
    (list, invalid, selected)
}

fn connection() -> Result<Connection> {
    let settings = settings::load_settings()?;
    settings::validate_connection(&settings)?;
    let status = status::read_status()?;
    let protection = match status.state {
        GuardState::On => "Защита включена",
        GuardState::Off => "Защита выключена",
        GuardState::Partial => "Защита действует частично",
        GuardState::LegacyActive => "Активны старые правила",
        GuardState::LegacyInactive => "Старые правила неактивны",
        GuardState::Unsupported | GuardState::Unknown => "Состояние защиты неизвестно",
    };
    let guard = match status.active_backend {
        Some(ProtectionBackend::GroupPolicy) => format!("{protection} · GPO"),
        Some(ProtectionBackend::Wfp) => format!("{protection} · WFP"),
        None => protection.into(),
    };
    let mut warnings: Vec<_> = status
        .warnings
        .iter()
        .map(|w| match w {
            StatusWarning::CoreRouting => "Проверьте режим Rule и устройство TUN.",
            StatusWarning::ForeignHardPermit => {
                "Стороннее разрешение WFP может обходить блокировку."
            }
            StatusWarning::OutdatedPolicy => "Обновите правила защиты в основном клиенте.",
            StatusWarning::Unknown => "Проверьте защиту в основном клиенте.",
        })
        .collect();
    if status.state == GuardState::On && !status.adapter_up {
        warnings.push("Без туннеля защита может блокировать доступ к сети.");
    }
    let mut parameters = format!("{} · прокси {}", settings.adapter, settings.proxy_port);
    let managed = if settings.core_mode == CoreMode::ManagedMihomo {
        let core = managed_core::status()?;
        let store = profiles::load_store()?;
        let (servers, invalid, selected) = servers(&store);
        if store
            .subscriptions
            .iter()
            .any(|s| s.enabled && s.last_error.is_some())
        {
            warnings.push(
                "Не удалось обновить одну из подписок. Проверьте источники в основном клиенте.",
            );
        }
        let dns = match settings.dns_mode {
            DnsMode::CleanDoh => "DoH",
            DnsMode::System => "системный DNS",
        };
        parameters.push_str(&format!(
            " · API {} · {} · {dns}",
            settings.controller_port,
            settings.tun_stack.as_mihomo_str()
        ));
        Some(Managed {
            running: core.running,
            installed: core.core_installed,
            trusted: installed(),
            active: core.active_proxy,
            selected,
            servers,
            invalid,
            last_error: core.last_error,
        })
    } else {
        None
    };
    if settings != settings::load_settings()? {
        return Err("Настройки изменились. Обновите подключение.".into());
    }
    Ok(Connection {
        indicator: match status.state {
            GuardState::On if status.adapter_up && warnings.is_empty() => view::Indicator::On,
            GuardState::Off | GuardState::LegacyInactive => view::Indicator::Off,
            _ => view::Indicator::Warning,
        },
        adapter_up: status.adapter_up,
        guard,
        warning: (!warnings.is_empty()).then(|| warnings.join(" ")),
        parameters,
        managed,
    })
}

fn diagnosis() -> Result<Report> {
    let checks = diagnose::diagnose()?
        .checks
        .into_iter()
        .map(|c| {
            let title = match c.id {
                CheckId::Client => "Клиент",
                CheckId::Core => "Ядро",
                CheckId::Mixin => "Mixin",
                CheckId::ClientRunning => "Процесс клиента",
                CheckId::Proxy => "Прокси",
                CheckId::Controller => "Контроллер",
                CheckId::Adapter => "Адаптер",
                CheckId::Tun => "Устройство TUN",
                CheckId::Mode => "Режим",
            };
            let outcome = match c.status {
                CheckStatus::Ok => "В порядке",
                CheckStatus::Fail => "Ошибка",
                CheckStatus::Warn => "Предупреждение",
                CheckStatus::Skip => "Пропущено",
            };
            (title.into(), c.detail.unwrap_or_default(), outcome.into())
        })
        .collect();
    Ok(Report::Details(checks))
}

fn traffic_summary() -> Result<Report> {
    let s = traffic::snapshot()?;
    if !s.controller_reachable {
        return Err("Контроллер недоступен. Проверьте подключение.".into());
    }
    let mut rows = vec![
        (
            "Соединения".into(),
            format!(
                "Прокси {} · напрямую в интернет {} · отклонено {}",
                s.proxy_count, s.direct_internet_count, s.reject_count
            ),
            format!("Всего {}", s.connections.len()),
        ),
        (
            "Получено".into(),
            format!("Передано {} Б", s.upload_total),
            format!("{} Б", s.download_total),
        ),
        (
            "Журнал ядра".into(),
            format!("Предупреждений {}", s.warn_count),
            format!("Ошибок {}", s.error_count),
        ),
    ];
    rows.extend(s.top_processes.into_iter().take(10).map(|p| {
        (
            if p.process.trim().is_empty() {
                "Процесс не определён".into()
            } else {
                p.process
            },
            format!("Прямых подключений {}", p.direct_count),
            format!("Соединений {}", p.connections),
        )
    }));
    Ok(Report::Details(rows))
}

/// Called on a worker thread. Only the two confirmed lifecycle operations can request UAC.
pub fn execute(job: Job, parent: isize) -> Result<Report> {
    match job {
        Job::Refresh => (),
        Job::Diagnose => return diagnosis(),
        Job::Traffic => return traffic_summary(),
        Job::Routes => {
            return Ok(Report::Details(
                rules::load_rules()?
                    .into_iter()
                    .enumerate()
                    .map(|(i, rule)| {
                        let kind = rule.split(',').next().unwrap_or_default().to_owned();
                        (format!("Правило {}", i + 1), rule, kind)
                    })
                    .collect(),
            ))
        }
        _ => {
            connection()?.validate(&job)?;
            match job {
                Job::Start(_) => {
                    let result = managed_core::start_core(parent)?;
                    if !result.running {
                        return Err(result.last_error.unwrap_or_else(|| {
                            "Ядро не подтвердило запуск. Повторите проверку.".into()
                        }));
                    }
                }
                Job::Stop => {
                    if managed_core::stop_core(parent)?.running {
                        return Err("Контроллер всё ещё активен. Проверьте состояние ядра.".into());
                    }
                }
                // A stopped core reads the selection from the store on next start.
                Job::Select(server) => {
                    profiles::select_node(&server.id)?;
                }
                _ => unreachable!(),
            }
        }
    }
    connection().map(Report::Connection)
}

/// Native entry point accepts only the existing core worker protocol, never a shell command.
pub fn core_worker(action: &str) -> i32 {
    if !matches!(action, "start" | "stop")
        || !installed()
        || !windows::is_admin()
        || !settings::load_settings().is_ok_and(|s| s.core_mode == CoreMode::ManagedMihomo)
    {
        return 1;
    }
    managed_core::core_worker(&[action.into()])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projections_exclude_placeholders_and_incomplete_servers() {
        let mut store = profiles::ProfilesStore { nodes:profiles::parse_import_text("proxies:\n - { name: West, type: ss, server: example.invalid, port: 443, cipher: aes-128-gcm, password: test-fixture }\n - { name: broken, type: ss }", "manual"), ..Default::default() };
        assert_eq!(store.nodes.len(), 2);
        store.active_node_id = Some(store.nodes[1].id.clone());
        let (list, invalid, selected) = servers(&store);
        assert_eq!(invalid, 1);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "West");
        assert!(selected.is_none());
        store.nodes[1].proxy =
            serde_json::json!({"type":"vless","server":"example.invalid","port":443});
        assert_eq!(servers(&store).1, 1);
        store.nodes[0].name = "Лимит исчерпан".into();
        assert!(servers(&store).0.is_empty());
    }
}
