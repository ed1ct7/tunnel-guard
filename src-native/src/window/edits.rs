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
    pending_focus: Option<u32>,
}

impl EditHost {
    pub fn clear(&mut self) {
        self.entries.clear();
        self.pending_focus = None;
    }

    pub fn contains(&self, id: u32) -> bool {
        self.entries.contains_key(&id)
    }

    pub fn id_for_hwnd(&self, child: HWND) -> Option<u32> {
        self.entries
            .iter()
            .find(|(_, e)| e.edit.hwnd() == child)
            .map(|(&id, _)| id)
    }

    /// Focus an editable child HWND. If the child is currently hidden (e.g. off-screen before
    /// the next layout/paint scrolls it into view), remember it and focus once shown.
    pub fn focus(&mut self, id: u32) {
        if let Some(entry) = self.entries.get(&id) {
            if unsafe { IsWindowVisible(entry.edit.hwnd()) }.as_bool() && entry.edit.focus().is_ok()
            {
                self.pending_focus = None;
            } else {
                self.pending_focus = Some(id);
            }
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
        if self
            .pending_focus
            .is_some_and(|id| !desired.contains_key(&id))
        {
            self.pending_focus = None;
        }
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
        let min_visible_h = scale_px(20., frame.dpi);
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
            // Keep child EDIT strictly inside the clipped visible rect so scrolled fields
            // never paint over the window header.
            let next = match placement {
                Some(p) if !covered_by_popup && p.visible.height() >= min_visible_h => {
                    let r = p.visible;
                    let pad = scale_px(6., frame.dpi);
                    let height = if entry.multiline {
                        (r.height() - 2 * pad).max(min_visible_h)
                    } else {
                        min_visible_h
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
            if entry.placed != Some(next) {
                if next.visible {
                    if entry.edit.place(frame).is_ok() {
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
                        entry.placed = Some(next);
                    }
                } else {
                    let _ = entry.edit.place(frame);
                    let _ = unsafe {
                        SetWindowPos(
                            entry.edit.hwnd(),
                            None,
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER | SWP_HIDEWINDOW,
                        )
                    };
                    entry.placed = Some(next);
                }
            }
            if self.pending_focus == Some(id)
                && next.visible
                && next.enabled
                && entry.edit.focus().is_ok()
            {
                self.pending_focus = None;
            }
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
