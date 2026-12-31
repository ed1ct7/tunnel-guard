//! Stateful offline mock backend for the HiddenDesktop probe (zero network, zero real VPN/WFP).
use crate::{
    view::{
        Connection, ConnectionItem, CoreLogLevelView, CoreModeView, CoreRulesKind,
        CoreRulesStatusView, DetectionResult, DirectExitItem, DnsModeView, GuardStateView,
        HealthSummary, Indicator, Job, LogEntryItem, LogLevelView, Managed, MatchedProcess,
        MatchedService, McpInfo, NetworkStateView, NodeDelay, NodeItem, ProbeStatusView,
        ProcessGroupItem, ProcessGroupsSnapshot, ProcessRunOutcome, ProcessSelector,
        ProcessTrafficItem, ProfilesSnapshot, ProgressEvent, ProgressStageView, ProtectionAction,
        ProtectionBackendView, Report, RouteKindView, RoutingSnapshot, RuleHistoryEntry,
        SelectorKind, Server, ServiceProbeView, SettingsData, SettingsSnapshot, SubscriptionItem,
        TrafficData, TunStackView, UpdateStatus,
    },
    Result,
};
use std::sync::{Mutex, OnceLock};

struct State {
    core_running: bool,
    guard_state: GuardStateView,
    selected_id: String,
    nodes: Vec<NodeItem>,
    subs: Vec<SubscriptionItem>,
    settings: SettingsData,
    rules: Vec<String>,
    core_rules_state: CoreRulesKind,
    history: Vec<RuleHistoryEntry>,
    connections: Vec<ConnectionItem>,
    direct_history: Vec<DirectExitItem>,
    logs: Vec<LogEntryItem>,
    groups: Vec<ProcessGroupItem>,
}

impl Default for State {
    fn default() -> Self {
        let nodes = vec![
            NodeItem {
                id: "one".into(),
                name: "Хельсинки · Север".into(),
                source_id: "sub_1".into(),
                protocol: "vless".into(),
                server_hint: "hel.example.invalid:443".into(),
            },
            NodeItem {
                id: "two".into(),
                name: "Нидерланды · Амстердам".into(),
                source_id: "sub_1".into(),
                protocol: "hysteria2".into(),
                server_hint: "ams.example.invalid:443".into(),
            },
        ];
        let subs = vec![SubscriptionItem {
            id: "sub_1".into(),
            name: "Основная подписка".into(),
            host_hint: "sub.example.invalid".into(),
            enabled: true,
            updated_at: 1_700_000_000_000,
            node_count: 2,
            last_error: None,
        }];
        let settings = SettingsData {
            client_path: r"C:\Tools\v2rayN\v2rayN.exe".into(),
            adapter: "TunnelGuard-TUN".into(),
            proxy_port: 17890,
            protection_backend: ProtectionBackendView::Wfp,
            core_mode: CoreModeView::ManagedMihomo,
            core_path: r"C:\ProgramData\TunnelGuard\mihomo.exe".into(),
            controller_port: 19090,
            dns_mode: DnsModeView::CleanDoh,
            bypass_ru_direct: true,
            bypass_lan_direct: true,
            log_level: CoreLogLevelView::Warning,
            tun_stack: TunStackView::Mixed,
            route_exclude_addresses: vec!["10.0.0.0/8".into()],
        };
        let rules = vec![
            "DOMAIN-SUFFIX,openai.com,PROXY".into(),
            "PROCESS-NAME,steam.exe,DIRECT".into(),
        ];
        let history = vec![RuleHistoryEntry {
            at: 1_700_000_000_000,
            rules: vec!["DOMAIN-SUFFIX,example.org,DIRECT".into()],
        }];
        let connections = vec![
            ConnectionItem {
                id: "conn-1".into(),
                process: "browser.exe".into(),
                host: "api.openai.com".into(),
                destination_ip: "198.18.0.10".into(),
                destination_port: "443".into(),
                network: "tcp".into(),
                rule: "DOMAIN-SUFFIX".into(),
                chains: vec!["PROXY".into()],
                route_kind: RouteKindView::Proxy,
                direct_internet: false,
                upload: 12_400,
                download: 248_000,
            },
            ConnectionItem {
                id: "conn-2".into(),
                process: "updater.exe".into(),
                host: "leak.example.invalid".into(),
                destination_ip: "203.0.113.5".into(),
                destination_port: "443".into(),
                network: "tcp".into(),
                rule: "MATCH".into(),
                chains: vec!["DIRECT".into()],
                route_kind: RouteKindView::Direct,
                direct_internet: true,
                upload: 4_000,
                download: 18_000,
            },
        ];
        let direct_history = vec![DirectExitItem {
            key: "updater.exe|leak.example.invalid|443".into(),
            process: "updater.exe".into(),
            host: "leak.example.invalid".into(),
            destination_ip: "203.0.113.5".into(),
            destination_port: "443".into(),
            rule: "MATCH".into(),
            hits: 3,
            last_seen: 1_700_000_000_500,
        }];
        let logs = vec![
            LogEntryItem {
                level: LogLevelView::Warn,
                time: "12:00:01".into(),
                message: "TLS handshake timeout on test endpoint".into(),
            },
            LogEntryItem {
                level: LogLevelView::Error,
                time: "12:00:05".into(),
                message: "UDP relay fallback".into(),
            },
        ];
        let groups = vec![ProcessGroupItem {
            id: "browsers".into(),
            title: "Браузеры".into(),
            selectors: vec![ProcessSelector {
                kind: SelectorKind::Path,
                value: r"C:\Program Files\Example\browser.exe".into(),
                image: String::new(),
            }],
            includes: Vec::new(),
            network_state: NetworkStateView::Off,
        }];
        Self {
            core_running: false,
            guard_state: GuardStateView::Off,
            selected_id: "one".into(),
            nodes,
            subs,
            settings,
            rules,
            core_rules_state: CoreRulesKind::Pending,
            history,
            connections,
            direct_history,
            logs,
            groups,
        }
    }
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

pub fn sample() -> Connection {
    connection_from(&State::default())
}

fn connection_from(st: &State) -> Connection {
    let servers: Vec<Server> = st
        .nodes
        .iter()
        .map(|n| Server {
            id: n.id.clone(),
            name: n.name.clone(),
        })
        .collect();
    let selected = servers.iter().find(|s| s.id == st.selected_id).cloned();
    let guard = match st.guard_state {
        GuardStateView::On => "Защита включена · WFP".into(),
        GuardStateView::Off => "Защита выключена".into(),
        GuardStateView::Partial => "Защита действует частично".into(),
        _ => "Состояние защиты неизвестно".into(),
    };
    let indicator = match st.guard_state {
        GuardStateView::On if st.core_running => Indicator::On,
        GuardStateView::Off => Indicator::Off,
        _ => Indicator::Warning,
    };
    let managed = (st.settings.core_mode == CoreModeView::ManagedMihomo).then(|| Managed {
        running: st.core_running,
        installed: true,
        trusted: true,
        active: st
            .core_running
            .then(|| selected.as_ref().map(|s| s.name.clone()))
            .flatten(),
        selected,
        servers,
        invalid: 0,
        last_error: None,
    });
    Connection {
        indicator,
        adapter_up: st.core_running,
        guard,
        guard_state: st.guard_state,
        active_backend: (st.guard_state == GuardStateView::On)
            .then_some(st.settings.protection_backend),
        configured_backend: st.settings.protection_backend,
        can_upgrade_policy: false,
        trusted: true,
        warning: None,
        parameters: format!(
            "{} · прокси {} · API {} · mixed · DoH",
            st.settings.adapter, st.settings.proxy_port, st.settings.controller_port
        ),
        managed,
    }
}

fn profiles_from(st: &State) -> ProfilesSnapshot {
    ProfilesSnapshot {
        is_managed: st.settings.core_mode == CoreModeView::ManagedMihomo,
        core_running: st.core_running,
        core_installed: true,
        trusted: true,
        active_proxy: st.core_running.then(|| "Хельсинки · Север".into()),
        active_node_id: Some(st.selected_id.clone()),
        subscriptions: st.subs.clone(),
        nodes: st.nodes.clone(),
        invalid_count: 0,
        v2raytun_available: true,
        v2rayn_mixin_available: true,
        last_error: None,
    }
}

fn settings_from(st: &State) -> SettingsSnapshot {
    SettingsSnapshot {
        settings: st.settings.clone(),
        guard_state: st.guard_state,
        core_installed: true,
        mixin_available: true,
        mcp: McpInfo {
            command_path: r"C:\Program Files\TunDeck\guardctl.exe".into(),
            snippet: r#"{"mcpServers":{"tundeck":{"command":"guardctl.exe","args":["mcp"]}}}"#
                .into(),
        },
        update: None,
    }
}

fn routing_from(st: &State) -> RoutingSnapshot {
    RoutingSnapshot {
        settings: st.settings.clone(),
        rules: st.rules.clone(),
        vpn_targets: vec!["PROXY".into(), "AUTO".into()],
        core_rules: CoreRulesStatusView {
            state: st.core_rules_state,
            detail: None,
        },
        history: st.history.clone(),
        has_recovery_draft: false,
        mixin_warning: None,
    }
}

fn traffic_from(st: &State) -> TrafficData {
    let direct_count = st.connections.iter().filter(|c| c.direct_internet).count();
    let proxy_count = st
        .connections
        .iter()
        .filter(|c| c.route_kind == RouteKindView::Proxy)
        .count();
    TrafficData {
        controller_reachable: true,
        upload_total: 16_400,
        download_total: 266_000,
        connections: st.connections.clone(),
        direct_internet_count: direct_count,
        proxy_count,
        reject_count: 0,
        direct_history: st.direct_history.clone(),
        top_processes: vec![ProcessTrafficItem {
            process: "browser.exe".into(),
            connections: 1,
            direct_count: 0,
            upload: 12_400,
            download: 248_000,
        }],
        logs: st.logs.clone(),
        error_count: st
            .logs
            .iter()
            .filter(|l| l.level == LogLevelView::Error)
            .count(),
        warn_count: st
            .logs
            .iter()
            .filter(|l| l.level == LogLevelView::Warn)
            .count(),
        log_level: st.settings.log_level,
        log_file_bytes: 4096,
    }
}

fn processes_from(st: &State) -> ProcessGroupsSnapshot {
    ProcessGroupsSnapshot {
        groups: st.groups.clone(),
        trusted: true,
        network_error: None,
    }
}

pub fn execute<F: Fn(ProgressEvent)>(job: Job, on_progress: F) -> Result<Report> {
    let mut st = state().lock().unwrap();
    match job {
        Job::Refresh => Ok(Report::Connection(connection_from(&st))),
        Job::Start(server) => {
            st.core_running = true;
            st.selected_id = server.id;
            Ok(Report::Connection(connection_from(&st)))
        }
        Job::Stop => {
            st.core_running = false;
            Ok(Report::Connection(connection_from(&st)))
        }
        Job::Select(server) => {
            st.selected_id = server.id;
            Ok(Report::Connection(connection_from(&st)))
        }
        Job::Diagnose => Ok(Report::Details(vec![(
            "Адаптер".into(),
            "Изолированные тестовые данные".into(),
            "В порядке".into(),
        )])),
        Job::Routes => Ok(Report::Details(Vec::new())),
        Job::Traffic => Err("Контроллер недоступен. Проверьте подключение.".into()),

        // Stage 3A
        Job::ProfilesLoad => Ok(Report::Profiles {
            snapshot: profiles_from(&st),
            notice: None,
            connection: None,
        }),
        Job::ProfilesImportText(_) | Job::ProfilesImportFile(_) => {
            st.nodes.push(NodeItem {
                id: "imported".into(),
                name: "Франкфурт · Тест".into(),
                source_id: "manual".into(),
                protocol: "vless".into(),
                server_hint: "fra.example.invalid:443".into(),
            });
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Импортировано серверов: 1.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesAddSubscription { name, .. } => {
            st.subs.push(SubscriptionItem {
                id: "sub_2".into(),
                name: name.unwrap_or_else(|| "Новая подписка".into()),
                host_hint: "new.example.invalid".into(),
                enabled: true,
                updated_at: 1_700_000_001_000,
                node_count: 1,
                last_error: None,
            });
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Подписка добавлена.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesRefreshSubscription(_) => Ok(Report::Profiles {
            snapshot: profiles_from(&st),
            notice: Some("Подписка обновлена.".into()),
            connection: None,
        }),
        Job::ProfilesDeleteSubscription(id) => {
            st.subs.retain(|s| s.id != id);
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Подписка удалена.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesDeleteNode(id) => {
            st.nodes.retain(|n| n.id != id);
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Сервер удалён.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesSwitchNode(server) => {
            st.selected_id = server.id;
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Активный сервер обновлён.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesImportV2rayTun | Job::ProfilesProvisionCore(_) => Ok(Report::Profiles {
            snapshot: profiles_from(&st),
            notice: Some("Операция выполнена.".into()),
            connection: Some(connection_from(&st)),
        }),
        Job::ProfilesImportMixin => {
            if st.guard_state == GuardStateView::On {
                return Err("Сначала выключи защиту.".into());
            }
            Ok(Report::Profiles {
                snapshot: profiles_from(&st),
                notice: Some("Импорт Mixin.yaml выполнен.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::ProfilesPingNode(id) => Ok(Report::NodePing {
            node_id: id,
            delay: NodeDelay::Ms(42),
        }),
        Job::ProfilesPingAll(ids) => {
            let total = ids.len();
            let mut results = Vec::new();
            for (i, id) in ids.into_iter().enumerate() {
                let delay = if i == 0 {
                    NodeDelay::Ms(38)
                } else {
                    NodeDelay::Failed
                };
                on_progress(ProgressEvent::PingProgress {
                    done: i + 1,
                    total,
                    node_id: id.clone(),
                    delay,
                });
                results.push((id, delay));
            }
            Ok(Report::PingAllDone { results })
        }

        // Stage 3B
        Job::SettingsLoad => Ok(Report::Settings {
            snapshot: settings_from(&st),
            notice: None,
            connection: None,
        }),
        Job::SettingsSave { next, .. } => {
            if st.guard_state == GuardStateView::On {
                return Err("Сначала выключи защиту.".into());
            }
            st.settings = next;
            Ok(Report::Settings {
                snapshot: settings_from(&st),
                notice: Some("Настройки подключения сохранены.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::SettingsDetectClient => Ok(Report::Detected(DetectionResult {
            client_path: Some(r"C:\Tools\v2rayN\v2rayN.exe".into()),
            adapter: Some("Meta".into()),
            proxy_port: Some(10808),
            candidates: vec![r"D:\Apps\v2rayN\v2rayN.exe".into()],
            note: Some("Найден тестовый v2rayN.".into()),
        })),
        Job::SettingsImportMixin(_) => {
            if st.guard_state == GuardStateView::On {
                return Err("Сначала выключи защиту.".into());
            }
            Ok(Report::Settings {
                snapshot: settings_from(&st),
                notice: Some("Импорт Mixin.yaml выполнен.".into()),
                connection: Some(connection_from(&st)),
            })
        }
        Job::SettingsCheckUpdate => Ok(Report::UpdateChecked(UpdateStatus {
            current_version: "0.6.0-preview.4".into(),
            latest_version: Some("0.7.0".into()),
            update_available: true,
            notes: "Новый релиз TunDeck".into(),
            asset_name: Some("TunDeck_0.7.0_x64-setup.exe".into()),
            asset_url: Some(
                "https://github.com/ed1ct7/tunnel-guard/releases/download/v0.7.0/TunDeck_0.7.0_x64-setup.exe"
                    .into(),
            ),
            asset_size: Some(12_000_000),
            expected_sha256: None,
        })),
        Job::SettingsInstallUpdate { asset_name, .. } => {
            Ok(Report::UpdateLaunched(format!("Запущен {asset_name}")))
        }
        Job::SettingsOpenClient => Ok(Report::Connection(connection_from(&st))),

        // Stage 4A
        Job::ProtectionChange(action) => {
            for stage in [
                ProgressStageView::Preflight,
                ProgressStageView::Elevate,
                ProgressStageView::Apply,
                ProgressStageView::Verify,
                ProgressStageView::Done,
            ] {
                on_progress(ProgressEvent::ProtectionStage(stage));
            }
            st.guard_state = match action {
                ProtectionAction::Enable => GuardStateView::On,
                ProtectionAction::Disable | ProtectionAction::CleanLegacy => GuardStateView::Off,
            };
            Ok(Report::Connection(connection_from(&st)))
        }
        Job::HealthCheck { include_speed } => Ok(Report::Health(HealthSummary {
            egress_ip: Some("198.51.100.10".into()),
            egress_geo: "Finland · Helsinki · Example Net".into(),
            proxy_ip: Some("198.51.100.10".into()),
            ip_matches: Some(true),
            cloudflare_trace: Some("FI (HEL)".into()),
            dns_status: ProbeStatusView::Ok,
            dns_detail: "Чистый DoH + Fake-IP активен".into(),
            ipv6_leak: false,
            ipv6_detail: "Утечки IPv6 нет".into(),
            services: vec![ServiceProbeView {
                label: "OpenAI API".into(),
                status: ProbeStatusView::Ok,
                http_code: 200,
                latency_ms: 48,
                detail: "HTTP 200".into(),
            }],
            speed_detail: include_speed.then(|| "92.4 Мбит/с (2 МБ за 0.17 с)".into()),
        })),

        // Stage 4B
        Job::RoutingLoad => Ok(Report::Routing {
            snapshot: routing_from(&st),
            notice: None,
        }),
        Job::RoutingSave { rules, .. } => {
            let prev = st.rules.clone();
            st.history.insert(
                0,
                RuleHistoryEntry {
                    at: 1_700_000_002_000,
                    rules: prev,
                },
            );
            st.rules = rules;
            st.core_rules_state = CoreRulesKind::Pending;
            Ok(Report::Routing {
                snapshot: routing_from(&st),
                notice: Some("Правила маршрутизации сохранены.".into()),
            })
        }
        Job::RoutingReloadCore => {
            st.core_rules_state = CoreRulesKind::Applied;
            Ok(Report::Routing {
                snapshot: routing_from(&st),
                notice: Some("Готово: активное ядро использует сохранённые правила.".into()),
            })
        }
        Job::RoutingRecoverDraft => Ok(Report::RoutingDraftRecovered(None)),

        // Stage 4C
        Job::TrafficLoad => Ok(Report::Traffic {
            snapshot: traffic_from(&st),
            notice: None,
        }),
        Job::TrafficCloseConnection(id) => {
            st.connections.retain(|c| c.id != id);
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some("Соединение закрыто.".into()),
            })
        }
        Job::TrafficCloseAll => {
            st.connections.clear();
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some("Все соединения закрыты.".into()),
            })
        }
        Job::TrafficQuickRoute {
            kind,
            value,
            target,
            close_id,
        } => {
            st.rules.push(format!("{kind},{value},{target}"));
            if let Some(cid) = close_id {
                st.connections.retain(|c| c.id != cid);
            }
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some(format!("Быстрый маршрут добавлен: {kind},{value},{target}.")),
            })
        }
        Job::TrafficSetLogLevel(level) => {
            st.settings.log_level = level;
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some(format!("Уровень журнала: {}.", level.label())),
            })
        }
        Job::TrafficClearLog => {
            st.logs.clear();
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some("Журнал ядра очищен.".into()),
            })
        }
        Job::TrafficClearDirectHistory => {
            st.direct_history.clear();
            Ok(Report::Traffic {
                snapshot: traffic_from(&st),
                notice: Some("История прямых выходов очищена.".into()),
            })
        }

        // Stage 4D
        Job::ProcessesLoad => Ok(Report::Processes {
            snapshot: processes_from(&st),
            outcome: None,
            notice: None,
        }),
        Job::ProcessesSave { groups, .. } => {
            st.groups = groups;
            Ok(Report::Processes {
                snapshot: processes_from(&st),
                outcome: None,
                notice: Some("Группы процессов сохранены.".into()),
            })
        }
        Job::ProcessesRun { id, stop, .. } => {
            let title = st
                .groups
                .iter()
                .find(|g| g.id == id)
                .map(|g| g.title.clone())
                .unwrap_or(id.clone());
            let outcome = ProcessRunOutcome {
                group_id: id,
                group_title: title,
                stopped: stop,
                processes: vec![MatchedProcess {
                    pid: 4242,
                    name: "browser.exe".into(),
                    detail: if stop { "stopped" } else { "running" }.into(),
                }],
                services: vec![MatchedService {
                    name: "TestSvc".into(),
                    status: "Stopped".into(),
                }],
                note: if stop {
                    "Остановка выполнена: процессов 1, служб 1.".into()
                } else {
                    "Найдено: процессов 1, служб 1.".into()
                },
            };
            Ok(Report::Processes {
                snapshot: processes_from(&st),
                outcome: Some(outcome),
                notice: Some("Команда группы выполнена.".into()),
            })
        }
        Job::ProcessesSetNetwork { id, blocked, .. } => {
            if let Some(g) = st.groups.iter_mut().find(|g| g.id == id) {
                g.network_state = if blocked {
                    NetworkStateView::Blocked
                } else {
                    NetworkStateView::Off
                };
            }
            Ok(Report::Processes {
                snapshot: processes_from(&st),
                outcome: None,
                notice: Some(if blocked {
                    "Сеть группы заблокирована.".into()
                } else {
                    "Сеть группы восстановлена.".into()
                }),
            })
        }
    }
}
