//! View types and pure validation for Stage 4D: Process groups & WFP network blocking.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkStateView {
    Off,
    Blocked,
    Partial,
}

impl NetworkStateView {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Сеть открыта",
            Self::Blocked => "Сеть заблокирована",
            Self::Partial => "Блокировка частична",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorKind {
    Name,
    Path,
    PackageFamily,
    Argument,
    Service,
}

impl SelectorKind {
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::Path,
        Self::PackageFamily,
        Self::Argument,
        Self::Service,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Имя .exe",
            Self::Path => "Полный путь к .exe",
            Self::PackageFamily => "Семейство пакета Windows",
            Self::Argument => "Фрагмент аргументов",
            Self::Service => "Служба Windows",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|k| *k == self).unwrap_or(0)
    }

    pub fn from_index(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::Name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSelector {
    pub kind: SelectorKind,
    pub value: String,
    pub image: String,
}

impl ProcessSelector {
    pub fn summary(&self) -> String {
        match self.kind {
            SelectorKind::Argument => format!("{} · {}", self.image, self.value),
            _ => self.value.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessGroupItem {
    pub id: String,
    pub title: String,
    pub selectors: Vec<ProcessSelector>,
    pub includes: Vec<String>,
    pub network_state: NetworkStateView,
}

impl ProcessGroupItem {
    pub fn has_network_paths(&self) -> bool {
        self.selectors
            .iter()
            .any(|s| s.kind == SelectorKind::Path && !s.value.trim().is_empty())
    }

    pub fn block_disabled_reason(&self, trusted: bool) -> Option<&'static str> {
        if !trusted {
            return Some("Для блокировки сети нужна установка в Program Files.");
        }
        if !self.has_network_paths() {
            return Some("Добавьте в группу хотя бы один полный путь к .exe.");
        }
        None
    }

    pub fn edit_disabled_reason(&self) -> Option<&'static str> {
        if self.network_state != NetworkStateView::Off {
            return Some("Сначала верните доступ к сети этой группе.");
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedProcess {
    pub pid: u32,
    pub name: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedService {
    pub name: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRunOutcome {
    pub group_id: String,
    pub group_title: String,
    pub stopped: bool,
    pub processes: Vec<MatchedProcess>,
    pub services: Vec<MatchedService>,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessGroupsSnapshot {
    pub groups: Vec<ProcessGroupItem>,
    pub trusted: bool,
    pub network_error: Option<String>,
}

fn valid_exe_name(value: &str) -> bool {
    value.to_ascii_lowercase().ends_with(".exe")
        && !value.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !value.chars().any(char::is_control)
}

fn valid_atom(value: &str, allowed: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || allowed.contains(&b))
}

pub fn validate_selector(sel: &ProcessSelector) -> Result<(), &'static str> {
    let value = sel.value.trim();
    if value.is_empty() {
        return Err("Укажи значение условия.");
    }
    match sel.kind {
        SelectorKind::Name => {
            if !valid_exe_name(value) {
                return Err("Нужно имя файла с .exe без пути, например program.exe.");
            }
        }
        SelectorKind::Path => {
            let bytes = value.as_bytes();
            let win_abs = (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\')
                || value.starts_with("\\\\");
            let file = value.rsplit('\\').next().unwrap_or("");
            if !win_abs || !valid_exe_name(file) {
                return Err("Нужен полный путь к .exe, например C:\\Apps\\program.exe.");
            }
        }
        SelectorKind::PackageFamily => {
            if !value.contains('_') || !valid_atom(value, b"._-") {
                return Err("Формат семейства пакета: Publisher.App_hash.");
            }
        }
        SelectorKind::Argument => {
            if !valid_exe_name(sel.image.trim()) {
                return Err("Укажи имя .exe, в аргументах которого искать.");
            }
            if value.chars().any(char::is_control) {
                return Err("Аргумент содержит недопустимые символы.");
            }
        }
        SelectorKind::Service => {
            if !valid_atom(value, b"._-$") {
                return Err("Нужно точное имя службы Windows (латиница, цифры, . _ - $).");
            }
        }
    }
    Ok(())
}

/// Returns IDs of groups that directly or transitively include `target_id` (plus `target_id` itself).
pub fn forbidden_includes(groups: &[ProcessGroupItem], target_id: &str) -> Vec<String> {
    let mut blocked = vec![target_id.to_owned()];
    let mut changed = true;
    while changed {
        changed = false;
        for g in groups {
            if blocked.iter().any(|b| b == &g.id) {
                continue;
            }
            if g.includes
                .iter()
                .any(|inc| blocked.iter().any(|b| b == inc))
            {
                blocked.push(g.id.clone());
                changed = true;
            }
        }
    }
    blocked
}

pub fn validate_group_draft(
    group: &ProcessGroupItem,
    all_groups: &[ProcessGroupItem],
    editing_existing: bool,
) -> Result<(), &'static str> {
    if !valid_atom(&group.id, b"_-") || group.title.trim().is_empty() {
        return Err("Укажите ID (латиница/цифры/_/-) и название группы.");
    }
    if !editing_existing && all_groups.iter().any(|g| g.id == group.id.trim()) {
        return Err("Группа с таким ID уже существует. Укажите уникальный ID.");
    }
    if group.selectors.is_empty() && group.includes.is_empty() {
        return Err("Добавьте хотя бы одно условие поиска или вложенную группу.");
    }
    for sel in &group.selectors {
        validate_selector(sel)?;
    }
    let blocked = forbidden_includes(all_groups, &group.id);
    if group
        .includes
        .iter()
        .any(|inc| blocked.iter().any(|b| b == inc))
    {
        return Err("Нельзя включать группу саму в себя (обнаружен цикл).");
    }
    Ok(())
}
