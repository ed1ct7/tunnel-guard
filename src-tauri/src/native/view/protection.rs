//! View types for Stage 4A: Protection lifecycle, stage progress, recovery, and health checks.
use super::ProtectionBackendView;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardStateView {
    On,
    Off,
    Partial,
    LegacyActive,
    LegacyInactive,
    Unsupported,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionAction {
    Enable,
    Disable,
    CleanLegacy,
}

impl ProtectionAction {
    pub fn running_title(self) -> &'static str {
        match self {
            Self::Enable => "Включаем защиту",
            Self::Disable => "Выключаем защиту",
            Self::CleanLegacy => "Удаляем старые правила",
        }
    }

    pub fn success_message(self) -> &'static str {
        match self {
            Self::Enable => {
                "Проверено: через TUN HTTPS работает, прямой выход через обычный адаптер заблокирован."
            }
            Self::Disable => {
                "Правила Windows восстановлены. Приложения снова могут подключаться напрямую."
            }
            Self::CleanLegacy => {
                "Правила предыдущего переключателя удалены. Теперь можно включить защиту."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionActionPlan {
    pub action: ProtectionAction,
    pub label: &'static str,
    pub danger: bool,
    pub blocked: Option<&'static str>,
}

pub fn primary_protection_action(state: GuardStateView) -> ProtectionActionPlan {
    match state {
        GuardStateView::Off => ProtectionActionPlan {
            action: ProtectionAction::Enable,
            label: "Включить защиту",
            danger: false,
            blocked: None,
        },
        GuardStateView::On => ProtectionActionPlan {
            action: ProtectionAction::Disable,
            label: "Выключить защиту",
            danger: true,
            blocked: None,
        },
        GuardStateView::Partial => ProtectionActionPlan {
            action: ProtectionAction::Disable,
            label: "Восстановить правила",
            danger: true,
            blocked: None,
        },
        GuardStateView::LegacyInactive => ProtectionActionPlan {
            action: ProtectionAction::CleanLegacy,
            label: "Удалить старые правила",
            danger: false,
            blocked: None,
        },
        GuardStateView::LegacyActive => ProtectionActionPlan {
            action: ProtectionAction::Enable,
            label: "Включить защиту",
            danger: false,
            blocked: Some("Сначала отключите старую защиту тем способом, которым её включали."),
        },
        GuardStateView::Unsupported => ProtectionActionPlan {
            action: ProtectionAction::Enable,
            label: "Включить защиту",
            danger: false,
            blocked: Some("Системный kill switch поддерживается только на Windows."),
        },
        GuardStateView::Unknown => ProtectionActionPlan {
            action: ProtectionAction::Enable,
            label: "Включить защиту",
            danger: false,
            blocked: Some("Состояние защиты не прочитано. Нажмите «Обновить»."),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressStageView {
    Preflight,
    Elevate,
    Settings,
    Tun,
    Egress,
    Backup,
    Apply,
    Policy,
    Verify,
    Restore,
    Cleanup,
    Done,
    Failed,
}

impl ProgressStageView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Preflight => "Проверяем VPN и туннель",
            Self::Elevate => "Подтвердите запрос администратора Windows",
            Self::Settings => "Передаём настройки подключения",
            Self::Tun => "Проверяем TUN-адаптер",
            Self::Egress => "Находим прямой выход в интернет",
            Self::Backup => "Сохраняем текущую политику брандмауэра",
            Self::Apply => "Применяем правила защиты",
            Self::Policy => "Обновляем групповую политику Windows",
            Self::Verify => "Проверяем: HTTPS через TUN работает, прямой выход закрыт",
            Self::Restore => "Откатываем изменения защиты",
            Self::Cleanup => "Удаляем правила старой версии",
            Self::Done => "Готово",
            Self::Failed => "Операция завершилась с ошибкой",
        }
    }

    pub fn hint(self) -> Option<&'static str> {
        match self {
            Self::Elevate => Some(
                "Окно контроля учётных записей может открыться позади окна или мигать на панели задач.",
            ),
            Self::Policy => Some("gpupdate — самый долгий шаг, иногда занимает до минуты."),
            _ => None,
        }
    }
}

pub fn expected_stages(
    action: ProtectionAction,
    backend: Option<ProtectionBackendView>,
) -> &'static [ProgressStageView] {
    use ProgressStageView::*;
    let wfp = backend == Some(ProtectionBackendView::Wfp);
    match (action, wfp) {
        (ProtectionAction::Enable, true) => {
            &[Preflight, Elevate, Settings, Tun, Egress, Apply, Verify]
        }
        (ProtectionAction::Enable, false) => &[
            Preflight, Elevate, Settings, Tun, Egress, Backup, Apply, Policy, Verify,
        ],
        (ProtectionAction::Disable, true) => &[Elevate, Restore],
        (ProtectionAction::Disable, false) => &[Elevate, Restore, Policy],
        (ProtectionAction::CleanLegacy, _) => &[Elevate, Cleanup, Policy],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStatusView {
    Ok,
    Warn,
    Fail,
}

impl ProbeStatusView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "В порядке",
            Self::Warn => "Предупреждение",
            Self::Fail => "Ошибка",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceProbeView {
    pub label: String,
    pub status: ProbeStatusView,
    pub http_code: u16,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthSummary {
    pub egress_ip: Option<String>,
    pub egress_geo: String,
    pub proxy_ip: Option<String>,
    pub ip_matches: Option<bool>,
    pub cloudflare_trace: Option<String>,
    pub dns_status: ProbeStatusView,
    pub dns_detail: String,
    pub ipv6_leak: bool,
    pub ipv6_detail: String,
    pub services: Vec<ServiceProbeView>,
    pub speed_detail: Option<String>,
}
