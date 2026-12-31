//! Typed service surface for the opt-in Win32 host. No Tauri events or monitors.
pub mod view;

mod processes_ops;
mod profiles_ops;
mod protection_ops;
mod routing_ops;
mod settings_ops;
mod traffic_ops;

use crate::{
    managed_core, process_groups, profiles, rules,
    settings::{self, CoreMode, DnsMode, ProtectionBackend},
    status::{self, GuardState, StatusWarning},
    windows, Result,
};
use view::{
    Connection, GuardStateView, Indicator, Job, Managed, ProgressEvent, ProtectionBackendView,
    Report, Server,
};

pub(crate) fn installed() -> bool {
    std::env::current_exe().is_ok_and(|exe| windows::installed_for_all_users(&exe))
}

pub(crate) fn map_guard_state(state: GuardState) -> GuardStateView {
    match state {
        GuardState::On => GuardStateView::On,
        GuardState::Off => GuardStateView::Off,
        GuardState::Partial => GuardStateView::Partial,
        GuardState::LegacyActive => GuardStateView::LegacyActive,
        GuardState::LegacyInactive => GuardStateView::LegacyInactive,
        GuardState::Unsupported => GuardStateView::Unsupported,
        GuardState::Unknown => GuardStateView::Unknown,
    }
}

pub(crate) fn map_backend(b: ProtectionBackend) -> ProtectionBackendView {
    match b {
        ProtectionBackend::GroupPolicy => ProtectionBackendView::GroupPolicy,
        ProtectionBackend::Wfp => ProtectionBackendView::Wfp,
    }
}

pub(crate) fn usable(node: &profiles::ProxyNode) -> bool {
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

pub(crate) fn servers(store: &profiles::ProfilesStore) -> (Vec<Server>, usize, Option<Server>) {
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

pub(crate) fn connection() -> Result<Connection> {
    let settings = settings::load_settings()?;
    settings::validate_connection(&settings)?;
    let status = status::read_status()?;
    let trusted = installed();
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
    let can_upgrade_policy = status.state == GuardState::On
        && status.warnings.contains(&StatusWarning::OutdatedPolicy);
    let mut warnings: Vec<_> = status
        .warnings
        .iter()
        .map(|w| match w {
            StatusWarning::CoreRouting => "Проверьте режим Rule и устройство TUN.",
            StatusWarning::ForeignHardPermit => {
                "Стороннее разрешение WFP может обходить блокировку."
            }
            StatusWarning::OutdatedPolicy => "Фильтры защиты устарели. Можно обновить без разрыва.",
            StatusWarning::Unknown => "Проверьте состояние защиты.",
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
            warnings.push("Не удалось обновить одну из подписок. Проверьте «Профили и VPN».");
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
            trusted,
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
            GuardState::On if status.adapter_up && warnings.is_empty() => Indicator::On,
            GuardState::Off | GuardState::LegacyInactive => Indicator::Off,
            _ => Indicator::Warning,
        },
        adapter_up: status.adapter_up,
        guard,
        guard_state: map_guard_state(status.state),
        active_backend: status.active_backend.map(map_backend),
        configured_backend: map_backend(settings.protection_backend),
        can_upgrade_policy,
        trusted,
        warning: (!warnings.is_empty()).then(|| warnings.join(" ")),
        parameters,
        managed,
    })
}

/// Called on a worker thread. Elevated operations require explicit user confirmation in the UI.
pub fn execute<F>(job: Job, parent: isize, on_progress: F) -> Result<Report>
where
    F: Fn(ProgressEvent) + Sync,
{
    match job {
        Job::Refresh => connection().map(Report::Connection),
        Job::Diagnose => protection_ops::diagnosis(),
        Job::Traffic => traffic_ops::traffic_summary(),
        Job::Routes => Ok(Report::Details(
            rules::load_rules()?
                .into_iter()
                .enumerate()
                .map(|(i, rule)| {
                    let kind = rule.split(',').next().unwrap_or_default().to_owned();
                    (format!("Правило {}", i + 1), rule, kind)
                })
                .collect(),
        )),

        // Stage 2 confirmed managed core lifecycle
        Job::Start(_) | Job::Stop | Job::Select(_) => {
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
                Job::Select(server) => {
                    profiles::select_node(&server.id)?;
                }
                _ => unreachable!(),
            }
            connection().map(Report::Connection)
        }

        // Stage 3A: Profiles & VPN
        Job::ProfilesLoad => profiles_ops::load(None, true),
        Job::ProfilesImportText(text) => profiles_ops::import_text(&text),
        Job::ProfilesImportFile(path) => profiles_ops::import_file(&path),
        Job::ProfilesAddSubscription { name, url } => profiles_ops::add_subscription(name, url),
        Job::ProfilesRefreshSubscription(id) => profiles_ops::refresh_subscription(&id),
        Job::ProfilesDeleteSubscription(id) => profiles_ops::delete_subscription(&id),
        Job::ProfilesDeleteNode(id) => profiles_ops::delete_node(&id),
        Job::ProfilesSwitchNode(server) => {
            connection()?.validate(&Job::ProfilesSwitchNode(server.clone()))?;
            profiles_ops::switch_node(&server.id)
        }
        Job::ProfilesImportV2rayTun => profiles_ops::import_v2raytun(),
        Job::ProfilesImportMixin => profiles_ops::import_mixin(),
        Job::ProfilesProvisionCore(path) => profiles_ops::provision_core(path.as_deref()),
        Job::ProfilesPingNode(id) => profiles_ops::ping_node(&id),
        Job::ProfilesPingAll(ids) => profiles_ops::ping_all(&ids, &on_progress),

        // Stage 3B: Settings
        Job::SettingsLoad => settings_ops::load(None, true),
        Job::SettingsSave { next, original } => {
            if !settings::state_allows_settings_edit(status::read_status()?.state) {
                return Err("Сначала выключи защиту.".into());
            }
            settings_ops::save(next, original)
        }
        Job::SettingsDetectClient => settings_ops::detect_client(),
        Job::SettingsImportMixin(path) => settings_ops::import_mixin(path.as_deref()),
        Job::SettingsCheckUpdate => settings_ops::check_update(),
        Job::SettingsInstallUpdate {
            asset_url,
            asset_name,
            expected_sha256,
        } => settings_ops::install_update(&asset_url, &asset_name, expected_sha256.as_deref()),
        Job::SettingsOpenClient => {
            settings::open_client()?;
            connection().map(Report::Connection)
        }

        // Stage 4A: Protection & Health
        Job::ProtectionChange(action) => {
            connection()?.validate(&Job::ProtectionChange(action))?;
            protection_ops::change_protection(action, parent, &on_progress)?;
            connection().map(Report::Connection)
        }
        Job::HealthCheck { include_speed } => protection_ops::run_health_check(include_speed),

        // Stage 4B: Routing
        Job::RoutingLoad => routing_ops::load(None),
        Job::RoutingSave {
            rules: next_rules,
            original,
            settings,
        } => routing_ops::save(next_rules, original, settings),
        Job::RoutingReloadCore => routing_ops::reload_core(),
        Job::RoutingRecoverDraft => routing_ops::recover_draft(),

        // Stage 4C: Traffic & Logs
        Job::TrafficLoad => traffic_ops::load(None),
        Job::TrafficCloseConnection(id) => traffic_ops::close_connection(&id),
        Job::TrafficCloseAll => traffic_ops::close_all(),
        Job::TrafficQuickRoute {
            kind,
            value,
            target,
            close_id,
        } => traffic_ops::quick_route(&kind, &value, &target, close_id.as_deref()),
        Job::TrafficSetLogLevel(level) => traffic_ops::set_log_level(level),
        Job::TrafficClearLog => traffic_ops::clear_log(),
        Job::TrafficClearDirectHistory => traffic_ops::clear_direct_history(),

        // Stage 4D: Process Groups
        Job::ProcessesLoad => processes_ops::load(None, None),
        Job::ProcessesSave { groups, original } => processes_ops::save(groups, original),
        Job::ProcessesRun { id, stop, original } => processes_ops::run(&id, stop, original),
        Job::ProcessesSetNetwork {
            id,
            blocked,
            original,
        } => processes_ops::set_network(&id, blocked, original, parent),
    }
}

/// Native entry point accepts only the existing elevated worker protocols, never a shell command.
pub fn worker_exit_code(args: &[String]) -> Option<i32> {
    let flag = args.first().map(String::as_str)?;
    if !matches!(
        flag,
        "--core-worker" | "--firewall-worker" | "--wfp-worker" | "--process-network-worker"
    ) {
        return None;
    }
    let rest = &args[1..];
    if !installed() || !windows::is_admin() {
        return Some(1);
    }
    Some(match flag {
        "--core-worker" => {
            let [action] = rest else { return Some(1) };
            if !matches!(action.as_str(), "start" | "stop")
                || !settings::load_settings().is_ok_and(|s| s.core_mode == CoreMode::ManagedMihomo)
            {
                return Some(1);
            }
            managed_core::core_worker(rest)
        }
        "--firewall-worker" => windows::elevated_worker(rest),
        "--wfp-worker" => windows::wfp_worker(rest),
        "--process-network-worker" => process_groups::group_network_worker(rest),
        _ => unreachable!(),
    })
}

/// Backward-compatible single-action core worker entry point.
pub fn core_worker(action: &str) -> i32 {
    worker_exit_code(&["--core-worker".into(), action.into()]).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use view::{
        detect_conflicts, forbidden_includes, validate_group_draft, validate_settings,
        CoreModeView, GuardStateView, NetworkStateView, ProcessGroupItem, ProcessSelector,
        SelectorKind, SettingsData,
    };

    #[test]
    fn projections_exclude_placeholders_and_incomplete_servers() {
        let mut store = profiles::ProfilesStore {
            nodes: profiles::parse_import_text(
                "proxies:\n - { name: West, type: ss, server: example.invalid, port: 443, cipher: aes-128-gcm, password: test-fixture }\n - { name: broken, type: ss }",
                "manual",
            ),
            ..Default::default()
        };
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

    #[test]
    fn settings_validation_matches_backend_rules() {
        let mut s = SettingsData::default();
        assert!(!validate_settings(&s).is_empty()); // empty client_path
        s.client_path = r"C:\Apps\v2rayN\v2rayN.exe".into();
        assert!(validate_settings(&s).is_empty());
        s.proxy_port = 65530;
        assert!(!validate_settings(&s).is_empty());
        s.core_mode = CoreModeView::ManagedMihomo;
        s.proxy_port = 17890;
        s.controller_port = 17890;
        assert!(!validate_settings(&s).is_empty());
        s.controller_port = 19090;
        assert!(validate_settings(&s).is_empty());
    }

    #[test]
    fn routing_conflict_detector_catches_shadowing_duplicates_and_modes() {
        let rules = vec![
            "DOMAIN-SUFFIX,google.com,DIRECT".into(),
            "DOMAIN-SUFFIX,mail.google.com,PROXY".into(),
            "PROCESS-NAME,app.exe,DIRECT".into(),
            "PROCESS-PATH,C:\\Apps\\app.exe,PROXY".into(),
            "DOMAIN-SUFFIX,google.com,PROXY".into(),
        ];
        let conflicts = detect_conflicts(&rules, &["PROXY".into()]);
        assert!(conflicts.iter().any(|c| c.summary.contains("Перекрытие")));
        assert!(conflicts.iter().any(|c| c.summary.contains("Конфликт процесса")));
        assert!(conflicts.iter().any(|c| c.summary.contains("Противоречивый дубликат")));

        let bad_vpn_only = vec!["DOMAIN-SUFFIX,ru,DIRECT".into(), "MATCH,DIRECT".into()];
        let mode_conflicts = detect_conflicts(&bad_vpn_only, &["PROXY".into()]);
        assert!(mode_conflicts.iter().any(|c| c.summary.contains("без VPN-правил")));
    }

    #[test]
    fn process_group_validation_prevents_cycles() {
        let g1 = ProcessGroupItem {
            id: "a".into(),
            title: "A".into(),
            selectors: vec![ProcessSelector {
                kind: SelectorKind::Name,
                value: "a.exe".into(),
                image: String::new(),
            }],
            includes: vec!["b".into()],
            network_state: NetworkStateView::Off,
        };
        let g2 = ProcessGroupItem {
            id: "b".into(),
            title: "B".into(),
            selectors: vec![ProcessSelector {
                kind: SelectorKind::Name,
                value: "b.exe".into(),
                image: String::new(),
            }],
            includes: vec!["a".into()],
            network_state: NetworkStateView::Off,
        };
        assert!(forbidden_includes(&[g1.clone(), g2.clone()], "a").contains(&"b".to_string()));
        assert!(validate_group_draft(&g2, &[g1.clone(), g2.clone()], true).is_err());
        let dup_new = ProcessGroupItem {
            id: "a".into(),
            title: "Duplicate".into(),
            selectors: g1.selectors.clone(),
            includes: vec![],
            network_state: NetworkStateView::Off,
        };
        assert!(validate_group_draft(&dup_new, &[g1], false).is_err());
    }

    #[test]
    fn worker_dispatch_ignores_unknown_flags() {
        assert_eq!(worker_exit_code(&["--live".into()]), None);
        assert_eq!(worker_exit_code(&[]), None);
        assert_eq!(
            view::settings_editable(GuardStateView::On),
            false
        );
        assert_eq!(
            view::settings_editable(GuardStateView::Off),
            true
        );
    }
}
