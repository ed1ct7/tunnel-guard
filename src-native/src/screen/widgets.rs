//! Reusable SettingRow builders and formatting helpers for Eldis native forms.
use wskit_ui_win::controls::{Button, ButtonKind, Control, Select, SettingRow, TextField, Toggle};

pub const PAGE: usize = 15;
pub const PREVIOUS: u32 = 13;
pub const NEXT: u32 = 14;

pub fn button(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    caption: &str,
) -> SettingRow {
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled: true,
        control: Control::Button(Button {
            label: caption.into(),
            kind: ButtonKind::Secondary,
            busy: false,
        }),
    }
}

pub fn main_button(mut row: SettingRow, danger: bool) -> SettingRow {
    if let Control::Button(b) = &mut row.control {
        b.kind = if danger {
            ButtonKind::Danger
        } else {
            ButtonKind::Primary
        };
    }
    row
}

pub fn danger_button(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    caption: &str,
) -> SettingRow {
    main_button(button(id, label, description, caption), true)
}

pub fn toggle(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    on: bool,
    enabled: bool,
) -> SettingRow {
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled,
        control: Control::Toggle(Toggle { on }),
    }
}

pub fn select(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    options: Vec<String>,
    selected: usize,
    enabled: bool,
) -> SettingRow {
    let clamped = if options.is_empty() {
        0
    } else {
        selected.min(options.len() - 1)
    };
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled: enabled && !options.is_empty(),
        control: Control::Select(Select {
            options,
            selected: clamped,
        }),
    }
}

pub fn text_field(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    value: impl Into<String>,
    multiline: bool,
    enabled: bool,
) -> SettingRow {
    let mut text = value.into().replace('\0', "");
    if !multiline {
        text = text.replace(['\r', '\n'], " ");
    }
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled,
        control: Control::TextField(TextField {
            value: text,
            readonly: false,
            multiline,
        }),
    }
}

pub fn readonly_field(
    id: u32,
    label: impl Into<String>,
    description: impl Into<String>,
    value: impl Into<String>,
) -> SettingRow {
    let text = value.into().replace(['\0', '\r', '\n'], " ");
    SettingRow {
        id,
        label: label.into(),
        description: description.into(),
        enabled: true,
        control: Control::TextField(TextField {
            value: text,
            readonly: true,
            multiline: false,
        }),
    }
}

pub fn clamp_offset(offset: usize, count: usize) -> usize {
    if count == 0 {
        0
    } else if offset >= count {
        ((count - 1) / PAGE) * PAGE
    } else {
        offset
    }
}

pub fn pager(rows: &mut Vec<SettingRow>, offset: usize, count: usize) {
    let offset = clamp_offset(offset, count);
    if offset > 0 {
        rows.push(button(
            PREVIOUS,
            "Предыдущая страница",
            format!("Показаны с {} из {}", offset + 1, count),
            "Ранее",
        ));
    }
    if offset + PAGE < count {
        rows.push(button(
            NEXT,
            "Следующая страница",
            format!(
                "Показаны {}–{} из {}",
                offset + 1,
                (offset + PAGE).min(count),
                count
            ),
            "Далее",
        ));
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} Б")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} КиБ", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} МиБ", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} ГиБ", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn safe_label(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.into()
    } else {
        trimmed.into()
    }
}
