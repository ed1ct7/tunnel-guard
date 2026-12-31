//! Lifecycle host for Win32 NativeEdit child controls synchronized with wskit Form.
use std::collections::HashMap;
use windows::Win32::{
    Foundation::*,
    Graphics::Gdi::{HBRUSH, HDC},
    UI::WindowsAndMessaging::*,
};
use wskit_ui_win::{
    controls::{Action, Control, Form, Frame, NativeEdit, Part, Target},
    scale_px, NativeTheme, TextFormats,
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct PlacedRect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    visible: bool,
    enabled: bool,
}

struct Entry {
    edit: NativeEdit,
    multiline: bool,
    placed: Option<PlacedRect>,
}

#[derive(Default)]
pub struct EditHost {
    entries: HashMap<u32, Entry>,
    syncing: bool,
}

impl EditHost {
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn contains(&self, id: u32) -> bool {
        self.entries.contains_key(&id)
    }

    pub fn focus(&self, id: u32) {
        if let Some(entry) = self.entries.get(&id) {
            let _ = entry.edit.focus();
        }
    }

    #[cfg(feature = "probe")]
    pub fn hwnd(&self, id: u32) -> Option<HWND> {
        self.entries.get(&id).map(|e| e.edit.hwnd())
    }

    /// Reconcile NativeEdit children with editable TextField rows in `form`, keeping existing
    /// HWNDs alive so caret, selection, and IME composition survive rebuilds.
    pub fn reconcile(
        &mut self,
        parent: HWND,
        form: &Form,
        dpi: u32,
        theme: &NativeTheme,
        fonts: &TextFormats,
    ) -> Result<(), String> {
        let mut desired: HashMap<u32, (bool, &wskit_ui_win::controls::TextField)> = HashMap::new();
        for row in form.rows() {
            if let Control::TextField(tf) = &row.control {
                if !tf.readonly {
                    desired.insert(row.id, (tf.multiline, tf));
                }
            }
        }
        self.entries.retain(|id, entry| {
            desired
                .get(id)
                .is_some_and(|(multi, _)| *multi == entry.multiline)
        });
        self.syncing = true;
        let res = (|| {
            for (&id, &(multiline, tf)) in &desired {
                if let Some(entry) = self.entries.get_mut(&id) {
                    if entry.edit.value().ok().as_deref() != Some(tf.value.as_str()) {
                        let _ = entry.edit.set_value(&tf.value);
                    }
                    entry.placed = None;
                } else {
                    let edit = NativeEdit::new(parent, id, tf, dpi, theme, fonts)
                        .map_err(|e| e.to_string())?;
                    self.entries.insert(
                        id,
                        Entry {
                            edit,
                            multiline,
                            placed: None,
                        },
                    );
                }
            }
            Ok(())
        })();
        self.syncing = false;
        res
    }

    pub fn restyle(&mut self, dpi: u32, theme: &NativeTheme, fonts: &TextFormats) {
        for entry in self.entries.values_mut() {
            let _ = entry.edit.restyle(dpi, theme, fonts);
            entry.placed = None;
        }
    }

    pub fn place_all(&mut self, form: &Form, frame: &Frame, origin: (i32, i32)) {
        for (&id, entry) in &mut self.entries {
            let enabled = form.row(id).is_some_and(|r| r.enabled);
            let placement = frame.placement(Target {
                id,
                part: Part::Value,
            });
            let covered_by_popup = placement.is_some_and(|p| {
                frame.items.iter().any(|other| {
                    matches!(other.target.part, Part::Option(_))
                        && other.visible.right > p.visible.left
                        && other.visible.left < p.visible.right
                        && other.visible.bottom > p.visible.top
                        && other.visible.top < p.visible.bottom
                })
            });
            let next = match placement {
                Some(p) if !covered_by_popup => {
                    let r = p.bounds;
                    let pad = scale_px(6., frame.dpi);
                    let height = if entry.multiline {
                        (r.height() - 2 * pad).max(1)
                    } else {
                        scale_px(20., frame.dpi)
                    };
                    PlacedRect {
                        x: r.left + pad + origin.0,
                        y: r.top + (r.height() - height) / 2 + origin.1,
                        w: (r.width() - 2 * pad).max(1),
                        h: height,
                        visible: true,
                        enabled,
                    }
                }
                _ => PlacedRect {
                    x: 0,
                    y: 0,
                    w: 0,
                    h: 0,
                    visible: false,
                    enabled,
                },
            };
            if entry.placed == Some(next) {
                continue;
            }
            if entry.edit.place(frame).is_ok() && next.visible {
                let _ = unsafe {
                    SetWindowPos(
                        entry.edit.hwnd(),
                        None,
                        next.x,
                        next.y,
                        next.w,
                        next.h,
                        SWP_NOACTIVATE | SWP_NOZORDER | SWP_SHOWWINDOW,
                    )
                };
            }
            entry.placed = Some(next);
        }
    }

    pub fn colors(&self, child: HWND, dc: HDC) -> Option<HBRUSH> {
        self.entries
            .values()
            .find(|e| e.edit.hwnd() == child)
            .and_then(|e| e.edit.colors(dc).ok())
    }

    pub fn handle_en_change(&self, child: HWND, form: &mut Form) -> Option<(u32, String)> {
        if self.syncing {
            return None;
        }
        let (&id, entry) = self
            .entries
            .iter()
            .find(|(_, e)| e.edit.hwnd() == child)?;
        let value = entry.edit.value().ok()?;
        let _ = entry.edit.sync(form);
        Some((id, value))
    }

    pub fn translate(&mut self, msg: &MSG, form: &mut Form, frame: &Frame) -> Option<Action> {
        for entry in self.entries.values_mut() {
            if let Some(action) = entry.edit.translate(msg, form, frame) {
                return Some(action);
            }
        }
        None
    }
}
