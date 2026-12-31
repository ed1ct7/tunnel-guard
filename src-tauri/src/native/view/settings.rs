//! View types and pure validation for Stage 3B: Connection & Settings.
use super::GuardStateView;

pub const MAX_PROXY_PORT: u16 = 65529;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionBackendView {
    GroupPolicy,
    Wfp,
}

impl ProtectionBackendView {
    pub fn label(self) -> &'static str {
        match self {
            Self::GroupPolicy => "Локальная групповая политика",
            Self::Wfp => "Windows Filtering Platform (WFP)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreModeView {
    ExternalV2rayn,
    ManagedMihomo,
}

impl CoreModeView {
    pub fn label(self) -> &'static str {
        match self {
            Self::ManagedMihomo => "Встроенное ядро TunDeck (Mihomo)",
            Self::ExternalV2rayn => "Внешний клиент v2rayN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsModeView {
    CleanDoh,
    System,
}

impl DnsModeView {
    pub fn label(self) -> &'static str {
        match self {
            Self::CleanDoh => "Чистый DoH + Fake-IP (без утечек)",
            Self::System => "Обычный DNS (redir-host)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunStackView {
    Mixed,
    Gvisor,
}

impl TunStackView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Mixed => "Mixed (системный TCP + gVisor UDP)",
            Self::Gvisor => "gVisor (стабильный UDP для игр и звонков)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreLogLevelView {
    Silent,
    Error,
    Warning,
    Info,
    Debug,
}

impl CoreLogLevelView {
    pub const ALL: [Self; 5] = [
        Self::Silent,
        Self::Error,
        Self::Warning,
        Self::Info,
        Self::Debug,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Silent => "Выкл (без записи)",
            Self::Error => "Только ошибки",
            Self::Warning => "Предупреждения и ошибки",
            Self::Info => "Подробно (info)",
            Self::Debug => "Отладка (debug)",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|v| *v == self).unwrap_or(2)
    }

    pub fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::Warning)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsData {
    pub client_path: String,
    pub adapter: String,
    pub proxy_port: u16,
    pub protection_backend: ProtectionBackendView,
    pub core_mode: CoreModeView,
    pub core_path: String,
    pub controller_port: u16,
    pub dns_mode: DnsModeView,
    pub bypass_ru_direct: bool,
    pub bypass_lan_direct: bool,
    pub log_level: CoreLogLevelView,
    pub tun_stack: TunStackView,
    pub route_exclude_addresses: Vec<String>,
}

impl Default for SettingsData {
    fn default() -> Self {
        Self {
            client_path: String::new(),
            adapter: "Mihomo".into(),
            proxy_port: 10808,
            protection_backend: ProtectionBackendView::GroupPolicy,
            core_mode: CoreModeView::ExternalV2rayn,
            core_path: String::new(),
            controller_port: 19090,
            dns_mode: DnsModeView::CleanDoh,
            bypass_ru_direct: true,
            bypass_lan_direct: true,
            log_level: CoreLogLevelView::Warning,
            tun_stack: TunStackView::Mixed,
            route_exclude_addresses: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionResult {
    pub client_path: Option<String>,
    pub adapter: Option<String>,
    pub proxy_port: Option<u16>,
    pub candidates: Vec<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub notes: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub expected_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpInfo {
    pub command_path: String,
    pub snippet: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsSnapshot {
    pub settings: SettingsData,
    pub guard_state: GuardStateView,
    pub core_installed: bool,
    pub mixin_available: bool,
    pub mcp: McpInfo,
    pub update: Option<UpdateStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsField {
    ClientPath,
    CorePath,
    Adapter,
    ProxyPort,
    ControllerPort,
}

pub fn settings_editable(state: GuardStateView) -> bool {
    matches!(state, GuardStateView::Off | GuardStateView::LegacyInactive)
}

fn ends_with_exe(path: &str) -> bool {
    path.len() > 4 && path[path.len() - 4..].eq_ignore_ascii_case(".exe")
}

fn is_v2rayn_exe(path: &str) -> bool {
    let trimmed = path.trim();
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    name.eq_ignore_ascii_case("v2rayN.exe")
}

pub fn validate_settings(s: &SettingsData) -> Vec<(SettingsField, &'static str)> {
    let mut problems = Vec::new();
    match s.core_mode {
        CoreModeView::ExternalV2rayn => {
            let p = s.client_path.trim();
            if p.is_empty() {
                problems.push((SettingsField::ClientPath, "Укажи путь к v2rayN.exe."));
            } else if !is_v2rayn_exe(p) {
                problems.push((
                    SettingsField::ClientPath,
                    "Путь должен заканчиваться на v2rayN.exe.",
                ));
            }
        }
        CoreModeView::ManagedMihomo => {
            let p = s.core_path.trim();
            if !p.is_empty() && !ends_with_exe(p) {
                problems.push((
                    SettingsField::CorePath,
                    "Путь к ядру должен заканчиваться на .exe.",
                ));
            }
            if s.controller_port == 0 || s.controller_port == s.proxy_port {
                problems.push((
                    SettingsField::ControllerPort,
                    "Порт контроллера: 1..65535 и не равен порту прокси.",
                ));
            }
        }
    }
    let adapter = s.adapter.trim();
    if adapter.is_empty() {
        problems.push((
            SettingsField::Adapter,
            "Укажи имя TUN-адаптера (например TunnelGuard-TUN или Meta).",
        ));
    } else if adapter.contains(['*', '?', '[', ']']) || adapter.chars().any(char::is_control) {
        problems.push((
            SettingsField::Adapter,
            "Нужно точное имя адаптера без *, ?, [ и ].",
        ));
    }
    if s.proxy_port == 0 || s.proxy_port > MAX_PROXY_PORT {
        problems.push((
            SettingsField::ProxyPort,
            "Порт прокси должен быть числом от 1 до 65529.",
        ));
    }
    problems
}
