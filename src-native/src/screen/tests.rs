use super::*;
use crate::view::{
    CoreLogLevelView, CoreModeView, CoreRulesKind, CoreRulesStatusView, GuardStateView, Indicator,
    Managed, McpInfo, NetworkStateView, NodeDelay, NodeItem, ProcessGroupItem,
    ProcessGroupsSnapshot, ProcessSelector, ProfilesSnapshot, ProgressEvent, ProgressStageView,
    ProtectionAction, ProtectionBackendView, RoutingSnapshot, RuleHistoryEntry, SelectorKind,
    Server, SettingsData, SettingsSnapshot, SubscriptionItem, TrafficData,
};

fn managed() -> Connection {
    let server = Server {
        id: "x".into(),
        name: "Север".into(),
    };
    Connection {
        indicator: Indicator::Off,
        adapter_up: false,
        guard: "Защита выключена".into(),
        guard_state: GuardStateView::Off,
        active_backend: None,
        configured_backend: ProtectionBackendView::Wfp,
        can_upgrade_policy: false,
        trusted: true,
        warning: None,
        parameters: "TUN".into(),
        managed: Some(Managed {
            running: false,
            trusted: true,
            installed: true,
            active: None,
            last_error: None,
            invalid: 0,
            selected: Some(server.clone()),
            servers: vec![server],
        }),
    }
}

fn loaded(data: Connection) -> Screen {
    let mut screen = Screen::default();
    screen.complete(Ok(Report::Connection(data)));
    screen
}

#[test]
fn external_never_dispatches_managed_jobs() {
    let mut data = managed();
    let node = data.managed.take().unwrap().selected.unwrap();
    let mut s = loaded(data.clone());
    for id in [TOGGLE, SERVERS, CONFIRM] {
        assert!(s.form("").unwrap().row(id).is_none());
        assert_eq!(s.invoke(id), Effect::None);
        assert!(s.busy.is_none());
    }
    for job in [
        Job::Start(node.clone()),
        Job::Stop,
        Job::Select(node.clone()),
        Job::ProfilesSwitchNode(node),
    ] {
        assert!(data.validate(&job).is_err());
    }
}

#[test]
fn safeguards_match_the_visible_reason() {
    for case in 0..5 {
        let mut d = managed();
        let core = d.managed.as_mut().unwrap();
        match case {
            0 => core.installed = false,
            1 => core.invalid = 1,
            2 => core.servers.clear(),
            3 => core.selected = None,
            _ => core.trusted = false,
        }
        let reason = core.disabled_reason().unwrap();
        let mut s = loaded(d);
        let form = s.form("").unwrap();
        let toggle = form.row(TOGGLE).unwrap();
        assert!(!toggle.enabled);
        assert_eq!(toggle.description, reason);
        assert_eq!(s.invoke(TOGGLE), Effect::None);
        assert_eq!(s.page, Page::Home);
    }
}

#[test]
fn explicit_confirmation_busy_and_retry() {
    let mut s = loaded(managed());
    assert_eq!(s.invoke(TOGGLE), Effect::None);
    assert_eq!(s.form("").unwrap().focus(), Some(BACK));
    assert_eq!(s.escape(), Effect::None);
    assert_eq!(s.form("").unwrap().focus(), Some(TOGGLE));
    s.invoke(TOGGLE);
    let Effect::Run(job) = s.invoke(CONFIRM) else {
        panic!()
    };
    assert!(matches!(job, Job::Start(_)));
    assert!(s.form("").unwrap().rows().iter().all(|r| !r.enabled));
    for id in [CONFIRM, REFRESH, TOGGLE, BACK] {
        assert_eq!(s.invoke(id), Effect::None);
    }
    s.complete(Err("Запрос администратора отменён.".into()));
    assert_eq!(s.form("").unwrap().focus(), Some(REFRESH));
    assert!(s
        .form("")
        .unwrap()
        .row(REFRESH)
        .unwrap()
        .description
        .contains("отменён"));
    assert_eq!(s.invoke(REFRESH), Effect::Run(Job::Refresh));
    s.complete(Ok(Report::Connection(managed())));
    assert!(s.error.is_none());
}

#[test]
fn stale_start_and_stale_stop_are_rejected() {
    let mut d = managed();
    let selected = d.managed.as_ref().unwrap().selected.clone().unwrap();
    let job = Job::Start(selected);
    assert!(d.validate(&job).is_ok());
    assert!(d.validate(&Job::Stop).is_err());
    d.managed.as_mut().unwrap().selected.as_mut().unwrap().name = "Другой".into();
    assert!(d.validate(&job).is_err());
    d.managed.as_mut().unwrap().running = true;
    assert!(d.validate(&Job::Stop).is_ok());
    assert_eq!(d.title(), "Ядро работает без туннеля");
    let mut s = loaded(d);
    s.invoke(TOGGLE);
    assert_eq!(s.page, Page::Confirm(ConfirmAction::Core(Job::Stop)));
    assert_eq!(s.form("").unwrap().focus(), Some(BACK));
}

#[test]
fn empty_and_failed_reports_retain_navigation() {
    let mut s = loaded(managed());
    assert_eq!(s.invoke(DIAGNOSE), Effect::Run(Job::Diagnose));
    s.complete(Ok(Report::Details(vec![])));
    assert_eq!(
        s.form("").unwrap().row(REFRESH).unwrap().description,
        "Нет записей."
    );
    s.invoke(REFRESH);
    s.complete(Err("Нет доступа".into()));
    assert_eq!(s.page, Page::Details(Job::Diagnose));
    assert_eq!(s.form("").unwrap().focus(), Some(REFRESH));
    s.escape();
    assert_eq!(s.form("").unwrap().focus(), Some(DIAGNOSE));
}

#[test]
fn stage3_profiles_filters_ping_progress_and_delete_confirm() {
    let mut s = loaded(managed());
    assert_eq!(s.invoke(PROFILES), Effect::Run(Job::ProfilesLoad));
    s.complete(Ok(Report::Profiles {
        snapshot: ProfilesSnapshot {
            is_managed: true,
            core_running: true,
            core_installed: true,
            trusted: true,
            active_proxy: Some("A".into()),
            active_node_id: Some("n1".into()),
            subscriptions: vec![SubscriptionItem {
                id: "s1".into(),
                name: "Sub".into(),
                host_hint: "example.invalid".into(),
                enabled: true,
                updated_at: 0,
                node_count: 2,
                last_error: None,
            }],
            nodes: vec![
                NodeItem {
                    id: "n1".into(),
                    name: "Helsinki".into(),
                    source_id: "s1".into(),
                    protocol: "vless".into(),
                    server_hint: "hel.example.invalid:443".into(),
                },
                NodeItem {
                    id: "n2".into(),
                    name: "Berlin".into(),
                    source_id: "manual".into(),
                    protocol: "hy2".into(),
                    server_hint: "ber.example.invalid:443".into(),
                },
            ],
            invalid_count: 1,
            v2raytun_available: false,
            v2rayn_mixin_available: false,
            last_error: None,
        },
        notice: None,
        connection: None,
    }));
    // Ping all & live progress
    assert!(matches!(
        s.invoke(profiles::PING_ALL),
        Effect::Run(Job::ProfilesPingAll(_))
    ));
    s.progress(ProgressEvent::PingProgress {
        done: 1,
        total: 2,
        node_id: "n1".into(),
        delay: NodeDelay::Ms(55),
    });
    assert_eq!(s.profiles.ping_progress, Some((1, 2)));
    s.complete(Ok(Report::PingAllDone {
        results: vec![
            ("n1".into(), NodeDelay::Ms(55)),
            ("n2".into(), NodeDelay::Failed),
        ],
    }));
    // Alive-only filter hides failed node
    profiles::on_toggle(&mut s, profiles::FILTER_ALIVE, true);
    assert_eq!(s.profiles.filtered_nodes().len(), 1);
    assert_eq!(s.profiles.filtered_nodes()[0].id, "n1");
    // Delete requires confirmation with focus on BACK
    assert_eq!(s.invoke(profiles::NODE_DELETE_BASE), Effect::None);
    assert!(matches!(
        s.page,
        Page::Confirm(ConfirmAction::DeleteNode { .. })
    ));
    assert_eq!(s.form("").unwrap().focus(), Some(BACK));
}

#[test]
fn stage3_settings_strict_lock_when_protection_active() {
    let mut d = managed();
    d.guard_state = GuardStateView::On;
    let mut s = loaded(d);
    assert_eq!(s.invoke(SETTINGS), Effect::Run(Job::SettingsLoad));
    s.complete(Ok(Report::Settings {
        snapshot: SettingsSnapshot {
            settings: SettingsData {
                core_mode: CoreModeView::ManagedMihomo,
                adapter: "TunnelGuard-TUN".into(),
                proxy_port: 17890,
                controller_port: 19090,
                ..SettingsData::default()
            },
            guard_state: GuardStateView::On,
            core_installed: true,
            mixin_available: false,
            mcp: McpInfo {
                command_path: "guardctl.exe".into(),
                snippet: "{}".into(),
            },
            update: None,
        },
        notice: None,
        connection: None,
    }));
    let form = s.form("").unwrap();
    assert!(!form.row(settings::ADAPTER).unwrap().enabled);
    assert!(!form.row(settings::SAVE).unwrap().enabled);
    assert!(!form.row(settings::IMPORT_MIXIN).unwrap().enabled);
    assert!(!form.row(settings::PICK_MIXIN).unwrap().enabled);
    assert_eq!(
        form.row(settings::SAVE).unwrap().description,
        "Сначала выключи защиту."
    );
    s.edit_changed(settings::ADAPTER, "AttemptedEdit".into());
    assert_eq!(s.settings.draft.adapter, "TunnelGuard-TUN");
    assert_eq!(s.invoke(settings::SAVE), Effect::None);
    assert_eq!(s.invoke(settings::IMPORT_MIXIN), Effect::None);
    assert_eq!(s.invoke(settings::PICK_MIXIN), Effect::None);
    assert!(s
        .data
        .as_ref()
        .unwrap()
        .validate(&Job::SettingsImportMixin(None))
        .is_err());
    assert!(s
        .data
        .as_ref()
        .unwrap()
        .validate(&Job::ProfilesImportMixin)
        .is_err());
}

#[test]
fn review_fixes_duplicate_group_id_offset_clamp_and_confirm_error() {
    // 1. Offset clamping prevents blank pages when list shrinks below offset
    assert_eq!(widgets::clamp_offset(15, 15), 0);
    assert_eq!(widgets::clamp_offset(30, 16), 15);
    assert_eq!(widgets::clamp_offset(15, 0), 0);

    // 2. New process group with duplicate ID is rejected, never silently overwrites
    let mut s = loaded(managed());
    s.invoke(PROCESSES);
    s.complete(Ok(Report::Processes {
        snapshot: ProcessGroupsSnapshot {
            groups: vec![ProcessGroupItem {
                id: "dup".into(),
                title: "Existing".into(),
                selectors: vec![ProcessSelector {
                    kind: SelectorKind::Name,
                    value: "app.exe".into(),
                    image: String::new(),
                }],
                includes: vec![],
                network_state: NetworkStateView::Off,
            }],
            trusted: true,
            network_error: None,
        },
        outcome: None,
        notice: None,
    }));
    s.invoke(processes::NEW_GROUP);
    s.edit_changed(processes::EDIT_ID, "dup".into());
    s.edit_changed(processes::EDIT_TITLE, "Clobber".into());
    s.edit_changed(processes::SEL_VALUE, "other.exe".into());
    s.invoke(processes::SEL_ADD);
    let form = s.form("").unwrap();
    assert!(!form.row(processes::EDIT_SAVE).unwrap().enabled);
    assert_eq!(s.invoke(processes::EDIT_SAVE), Effect::None);

    // 3. Stale confirm validation surfaces an explicit error instead of silently ignoring click
    let mut s = loaded(managed());
    s.open_confirm(
        ConfirmAction::Core(Job::Start(Server {
            id: "missing".into(),
            name: "Ghost".into(),
        })),
        Page::Profiles,
    );
    assert_eq!(s.invoke(CONFIRM), Effect::None);
    assert_eq!(s.page, Page::Profiles);
    assert!(s.error.is_some());
}

#[test]
fn stage4_protection_progress_routing_conflicts_traffic_and_processes() {
    let mut s = loaded(managed());
    // Protection confirm (including tray shortcut) + progress
    assert!(s.open_protection_confirm());
    assert!(matches!(
        s.page,
        Page::Confirm(ConfirmAction::Protection {
            action: ProtectionAction::Enable,
            ..
        })
    ));
    s.invoke(BACK);
    s.invoke(GUARD_ACTION);
    assert!(matches!(
        s.page,
        Page::Confirm(ConfirmAction::Protection {
            action: ProtectionAction::Enable,
            ..
        })
    ));
    assert_eq!(
        s.invoke(CONFIRM),
        Effect::Run(Job::ProtectionChange(ProtectionAction::Enable))
    );
    assert_eq!(s.page, Page::ProtectionProgress);
    s.progress(ProgressEvent::ProtectionStage(ProgressStageView::Elevate));
    assert_eq!(
        s.protection_progress.as_ref().unwrap().current,
        Some(ProgressStageView::Elevate)
    );
    let mut on = managed();
    on.guard_state = GuardStateView::On;
    on.active_backend = Some(ProtectionBackendView::Wfp);
    s.complete(Ok(Report::Connection(on)));
    assert!(s.protection_progress.as_ref().unwrap().done);
    s.invoke(BACK);

    // Routing conflict detection & VPN-only danger confirmation
    assert_eq!(s.invoke(ROUTES), Effect::Run(Job::RoutingLoad));
    s.complete(Ok(Report::Routing {
        snapshot: RoutingSnapshot {
            settings: SettingsData::default(),
            rules: vec!["DOMAIN-SUFFIX,google.com,DIRECT".into()],
            vpn_targets: vec!["PROXY".into()],
            core_rules: CoreRulesStatusView {
                state: CoreRulesKind::Pending,
                detail: None,
            },
            history: vec![RuleHistoryEntry {
                at: 1,
                rules: vec![],
            }],
            has_recovery_draft: false,
            mixin_warning: None,
        },
        notice: None,
    }));
    s.edit_changed(routing::RULE_VALUE, "mail.google.com".into());
    routing::on_select(&mut s, routing::RULE_TARGET, 2); // PROXY
    s.invoke(routing::ADD_RULE);
    assert!(!s.routing.conflicts().is_empty());
    routing::on_select(&mut s, routing::MODE_SELECT, 1); // VPN-only
    s.invoke(routing::SAVE);
    assert!(matches!(
        s.page,
        Page::Confirm(ConfirmAction::RoutingVpnOnlySave { .. })
    ));
    s.invoke(BACK);
    s.invoke(BACK);

    // Traffic log level change
    assert_eq!(s.invoke(TRAFFIC), Effect::Run(Job::TrafficLoad));
    s.complete(Ok(Report::Traffic {
        snapshot: TrafficData {
            controller_reachable: true,
            upload_total: 0,
            download_total: 0,
            connections: vec![],
            direct_internet_count: 0,
            proxy_count: 0,
            reject_count: 0,
            direct_history: vec![],
            top_processes: vec![],
            logs: vec![],
            error_count: 0,
            warn_count: 0,
            log_level: CoreLogLevelView::Warning,
            log_file_bytes: 0,
        },
        notice: None,
    }));
    assert_eq!(
        traffic::on_select(&mut s, traffic::LOG_LEVEL, 1),
        Effect::Run(Job::TrafficSetLogLevel(CoreLogLevelView::Error))
    );
    s.busy = None;
    s.invoke(BACK);

    // Processes: block disabled without Path selector
    assert_eq!(s.invoke(PROCESSES), Effect::Run(Job::ProcessesLoad));
    s.complete(Ok(Report::Processes {
        snapshot: ProcessGroupsSnapshot {
            groups: vec![ProcessGroupItem {
                id: "g1".into(),
                title: "NameOnly".into(),
                selectors: vec![ProcessSelector {
                    kind: SelectorKind::Name,
                    value: "app.exe".into(),
                    image: String::new(),
                }],
                includes: vec![],
                network_state: NetworkStateView::Off,
            }],
            trusted: true,
            network_error: None,
        },
        outcome: None,
        notice: None,
    }));
    let form = s.form("").unwrap();
    assert!(!form.row(processes::GROUP_NET_BASE).unwrap().enabled);
    assert_eq!(s.invoke(processes::GROUP_NET_BASE), Effect::None);
}
