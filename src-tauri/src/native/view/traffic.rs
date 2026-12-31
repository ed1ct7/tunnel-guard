//! View types for Stage 4C: Live traffic, quick routes, direct history, and core logs.
use super::CoreLogLevelView;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKindView {
    Direct,
    Proxy,
    Reject,
}

impl RouteKindView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "Напрямую",
            Self::Proxy => "Через VPN",
            Self::Reject => "Отклонено",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionItem {
    pub id: String,
    pub process: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub rule: String,
    pub chains: Vec<String>,
    pub route_kind: RouteKindView,
    pub direct_internet: bool,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectExitItem {
    pub key: String,
    pub process: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub rule: String,
    pub hits: u32,
    pub last_seen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessTrafficItem {
    pub process: String,
    pub connections: usize,
    pub direct_count: usize,
    pub upload: u64,
    pub download: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevelView {
    Error,
    Warn,
    Info,
}

impl LogLevelView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "Ошибка",
            Self::Warn => "Предупреждение",
            Self::Info => "Инфо",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntryItem {
    pub level: LogLevelView,
    pub time: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficData {
    pub controller_reachable: bool,
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionItem>,
    pub direct_internet_count: usize,
    pub proxy_count: usize,
    pub reject_count: usize,
    pub direct_history: Vec<DirectExitItem>,
    pub top_processes: Vec<ProcessTrafficItem>,
    pub logs: Vec<LogEntryItem>,
    pub error_count: usize,
    pub warn_count: usize,
    pub log_level: CoreLogLevelView,
    pub log_file_bytes: u64,
}
