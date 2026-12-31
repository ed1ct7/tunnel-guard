//! View types for Stage 3A: Profiles, subscriptions, import, latency, and filters.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeDelay {
    Ms(u64),
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionItem {
    pub id: String,
    pub name: String,
    pub host_hint: String,
    pub enabled: bool,
    pub updated_at: u64,
    pub node_count: usize,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeItem {
    pub id: String,
    pub name: String,
    pub source_id: String,
    pub protocol: String,
    pub server_hint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilesSnapshot {
    pub is_managed: bool,
    pub core_running: bool,
    pub core_installed: bool,
    pub trusted: bool,
    pub active_proxy: Option<String>,
    pub active_node_id: Option<String>,
    pub subscriptions: Vec<SubscriptionItem>,
    pub nodes: Vec<NodeItem>,
    pub invalid_count: usize,
    pub v2raytun_available: bool,
    pub v2rayn_mixin_available: bool,
    pub last_error: Option<String>,
}

impl ProfilesSnapshot {
    pub fn ping_disabled_reason(&self) -> Option<&'static str> {
        if !self.is_managed {
            return Some("Замер задержки доступен во встроенном ядре.");
        }
        if !self.core_running {
            return Some("Сначала подключите встроенное ядро для замера задержки.");
        }
        if self.nodes.is_empty() {
            return Some("Нет доступных серверов для проверки.");
        }
        None
    }

    pub fn prepare_disabled_reason(&self) -> Option<&'static str> {
        if !self.is_managed {
            return Some("Переключите режим на «Встроенное ядро» в Настройках.");
        }
        if self.core_installed {
            return Some("Встроенное ядро уже подготовлено.");
        }
        None
    }
}
