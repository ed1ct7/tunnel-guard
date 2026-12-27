use crate::{settings::ProtectionBackend, Result};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Firewall state as reported by the PowerShell script. Serialized names are
/// part of the CLI JSON and script contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum GuardState {
    On,
    Off,
    Partial,
    LegacyActive,
    LegacyInactive,
    Unsupported,
    #[serde(other)]
    Unknown,
}

/// Reasons why an active guard may not hold as expected. Serialized names are
/// part of the CLI JSON and panel contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StatusWarning {
    /// Mihomo left Rule mode or its TUN, so traffic may not use the tunnel.
    CoreRouting,
    /// Another program has a WFP permit that can override the block.
    ForeignHardPermit,
    /// The filters predate the current set and can be updated in place.
    OutdatedPolicy,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Status {
    pub state: GuardState,
    pub adapter_up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_backend: Option<ProtectionBackend>,
    /// Unix ms of the read; set in Rust, absent in the script output.
    #[serde(default)]
    pub checked_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<StatusWarning>,
}

impl Status {
    /// What the tray shows. `checked_at` is deliberately ignored.
    pub(crate) fn view(&self) -> (GuardState, bool, bool) {
        (self.state, self.adapter_up, !self.warnings.is_empty())
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn unknown() -> Self {
        Self {
            state: GuardState::Unknown,
            adapter_up: false,
            active_backend: None,
            checked_at: now_ms(),
            warnings: Vec::new(),
        }
    }
}

/// Whether Mihomo's live `/configs` still routes through the guarded TUN in
/// Rule mode — the state the guard was verified in.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn core_routes_tunnel(configs: &serde_json::Value, adapter: &str) -> bool {
    let tun = &configs["tun"];
    configs["mode"]
        .as_str()
        .is_some_and(|mode| mode.eq_ignore_ascii_case("rule"))
        && tun["enable"].as_bool() == Some(true)
        && tun["device"]
            .as_str()
            .is_some_and(|device| device.to_lowercase() == adapter.to_lowercase())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Enable,
    Disable,
    CleanLegacy,
}

impl Action {
    #[cfg(windows)]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Enable => "Enable",
            Self::Disable => "Disable",
            Self::CleanLegacy => "CleanLegacy",
        }
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(not(windows))]
pub(crate) fn unsupported_status() -> Status {
    Status {
        state: GuardState::Unsupported,
        adapter_up: false,
        active_backend: None,
        checked_at: now_ms(),
        warnings: Vec::new(),
    }
}

/// Serialises status reads inside one process, so two PowerShell status
/// scripts never run at the same time.
static READ: Mutex<()> = Mutex::new(());

pub(crate) fn read_status() -> Result<Status> {
    let _read = READ.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    #[cfg(windows)]
    let status = crate::windows::status();
    #[cfg(not(windows))]
    let status = Ok(unsupported_status());
    status.map(|status| Status {
        checked_at: now_ms(),
        ..status
    })
}

pub(crate) fn active_rules() -> Result<serde_json::Value> {
    #[cfg(windows)]
    return crate::windows::active_rules();
    #[cfg(not(windows))]
    Err("Чтение правил активного Mihomo пока реализовано для Windows.".into())
}

pub(crate) fn read_vpn_targets() -> Result<Vec<String>> {
    if let Ok(settings) = crate::settings::load_settings() {
        if settings.core_mode == crate::settings::CoreMode::ManagedMihomo {
            let mut targets = vec!["PROXY".to_string(), "AUTO".to_string()];
            if let Ok(store) = crate::profiles::load_store() {
                for node in store.nodes {
                    if !targets.iter().any(|t| t == &node.name) {
                        targets.push(node.name);
                    }
                }
            }
            return Ok(targets);
        }
    }
    #[cfg(windows)]
    return crate::windows::targets();
    #[cfg(not(windows))]
    Err("Чтение маршрутов Mihomo пока реализовано для Windows.".into())
}

pub(crate) fn apply_protection_headless(action: Action) -> Result<Status> {
    #[cfg(windows)]
    {
        crate::windows::worker_result(crate::windows::worker(&[action.name().to_owned()]) as u32)?;
        read_status()
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err("Системный kill switch для этой ОС пока не реализован.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_names_round_trip() {
        for (state, name) in [
            (GuardState::On, "On"),
            (GuardState::Off, "Off"),
            (GuardState::Partial, "Partial"),
            (GuardState::LegacyActive, "LegacyActive"),
            (GuardState::LegacyInactive, "LegacyInactive"),
            (GuardState::Unsupported, "Unsupported"),
            (GuardState::Unknown, "Unknown"),
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<GuardState>(&json).unwrap(), state);
        }
    }

    #[test]
    fn unknown_string_becomes_unknown() {
        let state: GuardState = serde_json::from_str("\"SomethingNew\"").unwrap();
        assert_eq!(state, GuardState::Unknown);
    }

    #[test]
    fn status_from_script_output_defaults_checked_at() {
        let status: Status = serde_json::from_str(r#"{"state":"On","adapter_up":true}"#).unwrap();
        assert_eq!(
            status,
            Status {
                state: GuardState::On,
                adapter_up: true,
                active_backend: None,
                checked_at: 0,
                warnings: Vec::new(),
            }
        );
    }

    #[test]
    fn status_serializes_with_snake_case_fields() {
        let value = serde_json::to_value(Status {
            state: GuardState::Partial,
            adapter_up: false,
            active_backend: None,
            checked_at: 42,
            warnings: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({"state": "Partial", "adapter_up": false, "checked_at": 42})
        );
    }

    #[test]
    fn view_ignores_checked_at() {
        let a = Status {
            state: GuardState::On,
            adapter_up: true,
            active_backend: None,
            checked_at: 1,
            warnings: Vec::new(),
        };
        let b = Status {
            checked_at: 2,
            ..a.clone()
        };
        assert_eq!(a.view(), b.view());
        assert_ne!(a, b);
    }

    #[test]
    fn action_round_trips_snake_case() {
        let action: Action = serde_json::from_str("\"clean_legacy\"").unwrap();
        assert_eq!(action, Action::CleanLegacy);
        assert_eq!(
            serde_json::to_string(&Action::Enable).unwrap(),
            "\"enable\""
        );
    }

    #[test]
    fn warnings_serialize_in_snake_case_and_tolerate_new_names() {
        let value = serde_json::to_value(Status {
            state: GuardState::On,
            adapter_up: true,
            active_backend: None,
            checked_at: 1,
            warnings: vec![StatusWarning::CoreRouting, StatusWarning::OutdatedPolicy],
        })
        .unwrap();
        assert_eq!(
            value["warnings"],
            serde_json::json!(["core_routing", "outdated_policy"])
        );
        let warning: StatusWarning = serde_json::from_str("\"something_new\"").unwrap();
        assert_eq!(warning, StatusWarning::Unknown);
    }

    #[test]
    fn core_routing_requires_rule_mode_and_the_guarded_tun() {
        let configs = |mode: &str, enable: bool, device: &str| serde_json::json!({"mode": mode, "tun": {"enable": enable, "device": device}});
        assert!(core_routes_tunnel(
            &configs("rule", true, "Mihomo"),
            "mihomo"
        ));
        assert!(core_routes_tunnel(
            &configs("Rule", true, "Mihomo"),
            "Mihomo"
        ));
        assert!(!core_routes_tunnel(
            &configs("global", true, "Mihomo"),
            "Mihomo"
        ));
        assert!(!core_routes_tunnel(
            &configs("direct", true, "Mihomo"),
            "Mihomo"
        ));
        assert!(!core_routes_tunnel(
            &configs("rule", false, "Mihomo"),
            "Mihomo"
        ));
        assert!(!core_routes_tunnel(
            &configs("rule", true, "Other"),
            "Mihomo"
        ));
        assert!(!core_routes_tunnel(&serde_json::json!({}), "Mihomo"));
    }

    #[test]
    fn now_is_unix_millis() {
        assert!(now_ms() > 1_700_000_000_000);
    }
}
