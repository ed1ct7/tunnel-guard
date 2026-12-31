//! UI boundary shared verbatim with the offline window probe. No I/O, serde, or credentials.
pub mod processes;
pub mod profiles;
pub mod protection;
pub mod routing;
pub mod settings;
pub mod traffic;

pub use processes::*;
pub use profiles::*;
pub use protection::*;
pub use routing::*;
pub use settings::*;
pub use traffic::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Managed {
    pub running: bool,
    pub installed: bool,
    pub trusted: bool,
    pub active: Option<String>,
    pub selected: Option<Server>,
    pub servers: Vec<Server>,
    pub invalid: usize,
    pub last_error: Option<String>,
}

impl Managed {
    pub fn disabled_reason(&self) -> Option<&'static str> {
        if !self.running {
            if !self.installed {
                return Some("Подготовьте Mihomo в разделе «Профили и VPN» или «Настройки».");
            }
            if self.invalid > 0 {
                return Some("Исправьте неверные записи в подписках перед запуском.");
            }
            if self.servers.is_empty() {
                return Some("Добавьте сервер в разделе «Профили и VPN».");
            }
            if self.selected.is_none() {
                return Some("Сначала выберите доступный сервер.");
            }
        }
        if !self.trusted {
            return Some("Для управления VPN нужна установка в Program Files.");
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indicator {
    Off,
    On,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub indicator: Indicator,
    pub adapter_up: bool,
    pub guard: String,
    pub guard_state: GuardStateView,
    pub active_backend: Option<ProtectionBackendView>,
    pub configured_backend: ProtectionBackendView,
    pub can_upgrade_policy: bool,
    pub trusted: bool,
    pub warning: Option<String>,
    pub parameters: String,
    pub managed: Option<Managed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressEvent {
    ProtectionStage(ProgressStageView),
    PingProgress {
        done: usize,
        total: usize,
        node_id: String,
        delay: NodeDelay,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    // Stage 1-2
    Refresh,
    Start(Server),
    Stop,
    Select(Server),
    Diagnose,
    Traffic,
    Routes,

    // Stage 3A: Profiles & VPN
    ProfilesLoad,
    ProfilesImportText(String),
    ProfilesImportFile(String),
    ProfilesAddSubscription {
        name: Option<String>,
        url: String,
    },
    ProfilesRefreshSubscription(String),
    ProfilesDeleteSubscription(String),
    ProfilesDeleteNode(String),
    ProfilesSwitchNode(Server),
    ProfilesImportV2rayTun,
    ProfilesImportMixin,
    ProfilesProvisionCore(Option<String>),
    ProfilesPingNode(String),
    ProfilesPingAll(Vec<String>),

    // Stage 3B: Settings
    SettingsLoad,
    SettingsSave {
        next: SettingsData,
        original: SettingsData,
    },
    SettingsDetectClient,
    SettingsImportMixin(Option<String>),
    SettingsCheckUpdate,
    SettingsInstallUpdate {
        asset_url: String,
        asset_name: String,
        expected_sha256: Option<String>,
    },
    SettingsOpenClient,

    // Stage 4A: Protection & Health
    ProtectionChange(ProtectionAction),
    HealthCheck {
        include_speed: bool,
    },

    // Stage 4B: Routing
    RoutingLoad,
    RoutingSave {
        rules: Vec<String>,
        original: Vec<String>,
        settings: SettingsData,
    },
    RoutingReloadCore,
    RoutingRecoverDraft,

    // Stage 4C: Traffic & Logs
    TrafficLoad,
    TrafficCloseConnection(String),
    TrafficCloseAll,
    TrafficQuickRoute {
        kind: String,
        value: String,
        target: String,
        close_id: Option<String>,
    },
    TrafficSetLogLevel(CoreLogLevelView),
    TrafficClearLog,
    TrafficClearDirectHistory,

    // Stage 4D: Process Groups
    ProcessesLoad,
    ProcessesSave {
        groups: Vec<ProcessGroupItem>,
        original: Vec<ProcessGroupItem>,
    },
    ProcessesRun {
        id: String,
        stop: bool,
        original: Vec<ProcessGroupItem>,
    },
    ProcessesSetNetwork {
        id: String,
        blocked: bool,
        original: Vec<ProcessGroupItem>,
    },
}

#[derive(Debug)]
pub enum Report {
    Connection(Connection),
    /// Label, wrapped description and read-only value.
    Details(Vec<(String, String, String)>),
    Profiles {
        snapshot: ProfilesSnapshot,
        notice: Option<String>,
        connection: Option<Connection>,
    },
    NodePing {
        node_id: String,
        delay: NodeDelay,
    },
    PingAllDone {
        results: Vec<(String, NodeDelay)>,
    },
    Settings {
        snapshot: SettingsSnapshot,
        notice: Option<String>,
        connection: Option<Connection>,
    },
    Detected(DetectionResult),
    UpdateChecked(UpdateStatus),
    UpdateLaunched(String),
    Health(HealthSummary),
    Routing {
        snapshot: RoutingSnapshot,
        notice: Option<String>,
    },
    RoutingDraftRecovered(Option<Vec<String>>),
    Traffic {
        snapshot: TrafficData,
        notice: Option<String>,
    },
    Processes {
        snapshot: ProcessGroupsSnapshot,
        outcome: Option<ProcessRunOutcome>,
        notice: Option<String>,
    },
}

impl Connection {
    /// Never infer a connected VPN from a listening port alone.
    pub fn title(&self) -> &'static str {
        match (&self.managed, self.adapter_up) {
            (None, true) => "Внешний туннель активен",
            (None, false) => "Внешний туннель не активен",
            (Some(core), true) if core.running => "Туннель активен",
            (Some(core), false) if core.running => "Ядро работает без туннеля",
            (Some(_), true) => "Туннель активен, ядро недоступно",
            (Some(_), false) => "Нет подключения",
        }
    }

    pub fn protection_disabled_reason(&self) -> Option<&'static str> {
        if !self.trusted {
            return Some("Для управления защитой нужна установка в Program Files.");
        }
        primary_protection_action(self.guard_state).blocked
    }

    pub fn settings_disabled_reason(&self) -> Option<&'static str> {
        if !settings_editable(self.guard_state) {
            return Some("Сначала выключи защиту.");
        }
        None
    }

    pub fn validate(&self, job: &Job) -> Result<(), String> {
        let changed = "Состояние изменилось. Обновите подключение.";
        match job {
            Job::Start(_) | Job::Stop | Job::Select(_) | Job::ProfilesSwitchNode(_) => {
                let core = self.managed.as_ref().ok_or("VPN управляет v2rayN.")?;
                match job {
                    Job::Select(server) if !core.running && core.servers.contains(server) => Ok(()),
                    Job::ProfilesSwitchNode(server) if core.servers.contains(server) => Ok(()),
                    Job::Start(server)
                        if !core.running
                            && core.selected.as_ref() == Some(server)
                            && core.servers.contains(server) =>
                    {
                        core.disabled_reason().map_or(Ok(()), |s| Err(s.into()))
                    }
                    Job::Stop if core.running => {
                        core.disabled_reason().map_or(Ok(()), |s| Err(s.into()))
                    }
                    _ => Err(changed.into()),
                }
            }
            Job::ProtectionChange(action) => {
                if !self.trusted {
                    return Err("Для управления защитой нужна установка в Program Files.".into());
                }
                let expected = primary_protection_action(self.guard_state);
                let allowed_upgrade =
                    self.can_upgrade_policy && *action == ProtectionAction::Enable;
                if let Some(reason) = expected.blocked {
                    return Err(reason.into());
                }
                if expected.action == *action || allowed_upgrade {
                    Ok(())
                } else {
                    Err(changed.into())
                }
            }
            Job::SettingsSave { .. }
            | Job::SettingsImportMixin(_)
            | Job::ProfilesImportMixin => self
                .settings_disabled_reason()
                .map_or(Ok(()), |s| Err(s.into())),
            _ => Ok(()),
        }
    }
}
