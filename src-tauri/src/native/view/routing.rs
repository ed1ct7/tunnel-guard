//! View types and pure rule/conflict logic for Stage 4B: Routing.
use super::SettingsData;

pub const DIRECT_DEFAULT: &str = "MATCH,DIRECT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    DomainSuffix,
    ProcessName,
    ProcessPath,
}

impl RuleKind {
    pub const ALL: [Self; 3] = [Self::DomainSuffix, Self::ProcessName, Self::ProcessPath];

    pub fn code(self) -> &'static str {
        match self {
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::ProcessName => "PROCESS-NAME",
            Self::ProcessPath => "PROCESS-PATH",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DomainSuffix => "Домен",
            Self::ProcessName => "Имя процесса",
            Self::ProcessPath => "Путь к программе",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|k| *k == self).unwrap_or(0)
    }

    pub fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::DomainSuffix)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreRulesKind {
    Applied,
    Pending,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreRulesStatusView {
    pub state: CoreRulesKind,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleHistoryEntry {
    pub at: u64,
    pub rules: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleConflict {
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingSnapshot {
    pub settings: SettingsData,
    pub rules: Vec<String>,
    pub vpn_targets: Vec<String>,
    pub core_rules: CoreRulesStatusView,
    pub history: Vec<RuleHistoryEntry>,
    pub has_recovery_draft: bool,
    pub mixin_warning: Option<String>,
}

pub fn is_vpn_only(rules: &[String]) -> bool {
    rules.last().is_some_and(|r| r.trim() == DIRECT_DEFAULT)
}

pub fn with_vpn_only_mode(rules: &[String], vpn_only: bool) -> Vec<String> {
    let mut next: Vec<String> = rules
        .iter()
        .filter(|r| r.trim() != DIRECT_DEFAULT)
        .cloned()
        .collect();
    if vpn_only {
        next.push(DIRECT_DEFAULT.into());
    }
    next
}

pub fn validate_rule_value(kind: RuleKind, raw: &str) -> Result<String, &'static str> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("Укажи домен или программу.");
    }
    if value.contains(',') || value.chars().any(char::is_control) {
        return Err("Укажи один домен или процесс без запятых.");
    }
    match kind {
        RuleKind::DomainSuffix => {
            if value.contains([' ', '\t', '/', ':', '*'])
                || !value.contains('.')
                || value.starts_with('.')
                || value.ends_with('.')
            {
                return Err("Нужен домен без https://, пути и звёздочек, например example.org.");
            }
        }
        RuleKind::ProcessName => {
            if !value.to_ascii_lowercase().ends_with(".exe")
                || value.contains(['\\', '/', ':', '*', '?', '<', '>', '"', '|'])
            {
                return Err("Нужно имя файла с .exe без пути, например program.exe.");
            }
        }
        RuleKind::ProcessPath => {
            let bytes = value.as_bytes();
            let win_abs = (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\')
                || value.starts_with("\\\\");
            if !win_abs || !value.to_ascii_lowercase().ends_with(".exe") {
                return Err("Нужен полный путь к .exe, например C:\\Folder\\program.exe.");
            }
        }
    }
    Ok(value.to_owned())
}

pub fn parse_rule_parts(rule: &str) -> Option<(&str, &str, &str)> {
    let mut parts = rule.split(',');
    let kind = parts.next()?.trim();
    let value = parts.next()?.trim();
    let target = parts.next()?.trim();
    if parts.next().is_some() || kind.is_empty() || value.is_empty() || target.is_empty() {
        return None;
    }
    Some((kind, value, target))
}

pub fn upsert_rule_list(
    rules: &[String],
    kind: RuleKind,
    value: &str,
    target: &str,
) -> Vec<String> {
    let mut next = rules.to_vec();
    let entry = format!("{},{},{}", kind.code(), value.trim(), target.trim());
    let prefix = format!("{},{},", kind.code(), value.trim()).to_ascii_lowercase();
    if let Some(pos) = next
        .iter()
        .position(|r| r.to_ascii_lowercase().starts_with(&prefix))
    {
        next[pos] = entry;
    } else {
        let insert_at = next
            .iter()
            .position(|r| r.trim() == DIRECT_DEFAULT)
            .unwrap_or(next.len());
        next.insert(insert_at, entry);
    }
    next
}

pub fn count_rule_changes(saved: &[String], draft: &[String]) -> usize {
    if saved == draft {
        return 0;
    }
    let key_of = |rule: &str| -> String {
        if rule.trim() == DIRECT_DEFAULT {
            return DIRECT_DEFAULT.into();
        }
        let parts: Vec<&str> = rule.split(',').collect();
        if parts.len() >= 3 {
            parts[..parts.len() - 1].join(",").to_ascii_lowercase()
        } else {
            rule.to_ascii_lowercase()
        }
    };
    let mut changes = 0usize;
    for r in draft {
        let k = key_of(r);
        if !saved.iter().any(|s| key_of(s) == k && s == r) {
            changes += 1;
        }
    }
    for s in saved {
        let k = key_of(s);
        if !draft.iter().any(|r| key_of(r) == k) {
            changes += 1;
        }
    }
    changes.max(1)
}

/// Detect ordering, shadowing, duplicate, mode, and unknown-target conflicts.
pub fn detect_conflicts(rules: &[String], vpn_targets: &[String]) -> Vec<RuleConflict> {
    let mut conflicts = Vec::new();
    let direct_positions: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.trim() == DIRECT_DEFAULT)
        .map(|(i, _)| i)
        .collect();
    if direct_positions.len() > 1
        || direct_positions
            .first()
            .is_some_and(|&pos| pos + 1 != rules.len())
    {
        conflicts.push(RuleConflict {
            summary: "Неверная позиция MATCH,DIRECT".into(),
            detail: "Маршрут по умолчанию должен быть единственным и стоять последним.".into(),
        });
    }
    if is_vpn_only(rules) {
        let has_vpn_rule = rules.iter().any(|r| {
            parse_rule_parts(r)
                .is_some_and(|(_, _, target)| !target.eq_ignore_ascii_case("DIRECT"))
        });
        if !has_vpn_rule {
            conflicts.push(RuleConflict {
                summary: "Режим «Только выбранное через VPN» без VPN-правил".into(),
                detail: "Добавьте хотя бы один сайт или программу с маршрутом через VPN.".into(),
            });
        }
        if rules
            .iter()
            .any(|r| r.starts_with("MATCH,") && r.trim() != DIRECT_DEFAULT)
        {
            conflicts.push(RuleConflict {
                summary: "Конфликт правил MATCH".into(),
                detail: "В списке уже есть другой маршрут по умолчанию.".into(),
            });
        }
    }

    let parsed: Vec<(usize, &str, &str, &str)> = rules
        .iter()
        .enumerate()
        .filter_map(|(i, r)| parse_rule_parts(r).map(|(k, v, t)| (i, k, v, t)))
        .collect();

    for (idx_a, kind_a, val_a, target_a) in &parsed {
        // Unknown VPN target check (when targets list is available)
        if !vpn_targets.is_empty()
            && !target_a.eq_ignore_ascii_case("DIRECT")
            && !target_a.eq_ignore_ascii_case("REJECT")
            && !vpn_targets.iter().any(|t| t == target_a)
        {
            conflicts.push(RuleConflict {
                summary: format!("Неизвестный маршрут «{target_a}»"),
                detail: format!("Правило #{}: маршрут отсутствует в списке ядра.", idx_a + 1),
            });
        }

        for (idx_b, kind_b, val_b, target_b) in &parsed {
            if idx_b <= idx_a {
                continue;
            }
            // Exact duplicate (same kind + value)
            if kind_a.eq_ignore_ascii_case(kind_b) && val_a.eq_ignore_ascii_case(val_b) {
                let kind_desc = if target_a.eq_ignore_ascii_case(target_b) {
                    "Дубликат правила"
                } else {
                    "Противоречивый дубликат"
                };
                conflicts.push(RuleConflict {
                    summary: format!("{kind_desc}: {val_a}"),
                    detail: format!(
                        "Правило #{} ({target_a}) перекрывает правило #{} ({target_b}).",
                        idx_a + 1,
                        idx_b + 1
                    ),
                });
                continue;
            }
            // Broader earlier DOMAIN-SUFFIX shadows narrower later DOMAIN-SUFFIX
            if kind_a.eq_ignore_ascii_case("DOMAIN-SUFFIX")
                && kind_b.eq_ignore_ascii_case("DOMAIN-SUFFIX")
                && !target_a.eq_ignore_ascii_case(target_b)
            {
                let a = val_a.to_ascii_lowercase();
                let b = val_b.to_ascii_lowercase();
                if b.ends_with(&format!(".{a}")) {
                    conflicts.push(RuleConflict {
                        summary: format!("Перекрытие домена {val_b}"),
                        detail: format!(
                            "Более широкое правило #{} ({val_a} → {target_a}) стоит раньше #{} ({val_b} → {target_b}) и перекроет его.",
                            idx_a + 1,
                            idx_b + 1
                        ),
                    });
                }
            }
            // PROCESS-NAME vs PROCESS-PATH targeting same exe with different targets
            if ((kind_a.eq_ignore_ascii_case("PROCESS-NAME")
                && kind_b.eq_ignore_ascii_case("PROCESS-PATH"))
                || (kind_a.eq_ignore_ascii_case("PROCESS-PATH")
                    && kind_b.eq_ignore_ascii_case("PROCESS-NAME")))
                && !target_a.eq_ignore_ascii_case(target_b)
            {
                let exe_a = val_a.rsplit(['\\', '/']).next().unwrap_or(val_a);
                let exe_b = val_b.rsplit(['\\', '/']).next().unwrap_or(val_b);
                if exe_a.eq_ignore_ascii_case(exe_b) {
                    conflicts.push(RuleConflict {
                        summary: format!("Конфликт процесса {exe_a}"),
                        detail: format!(
                            "Правило #{} ({kind_a} → {target_a}) и #{} ({kind_b} → {target_b}) задают разные маршруты.",
                            idx_a + 1,
                            idx_b + 1
                        ),
                    });
                }
            }
        }
    }

    conflicts
}
