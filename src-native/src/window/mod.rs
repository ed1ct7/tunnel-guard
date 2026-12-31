//! Main Win32 window host: Direct2D rendering, UIA, NativeEdit sync, live worker progress.
pub mod edits;

use crate::{
    eldis::{self, Source, Themes},
    screen::{Effect, Page, Screen},
    view::{Job, ProgressEvent, Report},
    Result,
};
use edits::EditHost;
use std::{
    cell::RefCell,
    path::Path,
    sync::mpsc::{self, Receiver, Sender},
};
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::*,
        Graphics::{Direct2D::Common::D2D_RECT_F as Rect, DirectWrite::IDWriteFactory, Gdi::*},
        System::{Com::*, LibraryLoader::GetModuleHandleW},
        UI::{Controls::WM_MOUSELEAVE, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
};
use windows_numerics::Matrix3x2;
use wskit_contracts::layout_config::Renderer;
use wskit_ui_win::{
    controls::{Action, Automation, Form, Frame, Key, Request},
    get_window_dpi, handle_wm_getobject, scale_px, D2dContext as Draw, NativeTheme, TextFormats,
    WindowRenderer,
};

pub const CLASS: PCWSTR = w!("TunDeck.Native.UI0.1");
pub const OPEN: u32 = WM_APP + 1;
pub const TRAY: u32 = WM_APP + 2;
const DONE: u32 = WM_APP + 3;
const AUTOMATION: u32 = WM_APP + 4;
const PROGRESS: u32 = WM_APP + 5;
const EN_SETFOCUS: u32 = 0x0100;
const EN_CHANGE: u32 = 0x0300;

thread_local! {
    static WINDOW: RefCell<Option<Window>> = const { RefCell::new(None) };
}

pub fn with<T>(f: impl FnOnce(&mut Window) -> T) -> Option<T> {
    WINDOW.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

/// Intercept Tab / Shift+Tab / Escape / Ctrl+A on focused NativeEdit children before TranslateMessage.
pub fn translate_edit(msg: &MSG) -> bool {
    let handled = with(|s| {
        let frame = s.frame.as_ref()?;
        let action = s.edits.translate(msg, &mut s.form, frame)?;
        let op = s.handle_action(action);
        Some((s.hwnd, op))
    })
    .flatten();
    if let Some((hwnd, op)) = handled {
        effect(hwnd, op);
        true
    } else {
        false
    }
}

pub struct Window {
    pub hwnd: HWND,
    pub screen: Screen,
    pub form: Form,
    pub frame: Option<Frame>,
    pub edits: EditHost,
    pub dpi: u32,
    pub theme: NativeTheme,
    pub themes: Themes,
    pub origin: (i32, i32),
    factory: IDWriteFactory,
    fonts: TextFormats,
    pub renderer: Option<WindowRenderer>,
    pub automation: Automation,
    requests: Receiver<Request>,
    results: Receiver<(bool, Result<Report>)>,
    sender: Sender<(bool, Result<Report>)>,
    progress_rx: Receiver<ProgressEvent>,
    progress_tx: Sender<ProgressEvent>,
    pub polling: bool,
    discard_poll: bool,
    pub paint_count: u64,
    pub paint_error: Option<String>,
    #[cfg(feature = "live")]
    pub tray: crate::live::Tray,
}

fn win<T>(r: windows::core::Result<T>) -> Result<T> {
    r.map_err(|e| e.to_string())
}

pub fn create(root: &Path) -> Result<HWND> {
    wskit_ui_win::enable_per_monitor_dpi_v2();
    unsafe {
        win(CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok())?;
        let instance: HINSTANCE = win(GetModuleHandleW(None))?.into();
        let wc = WNDCLASSW {
            hInstance: instance,
            lpfnWndProc: Some(proc),
            lpszClassName: CLASS,
            hCursor: win(LoadCursorW(None, IDC_ARROW))?,
            hIcon: app_icon()?,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            return Err(windows::core::Error::from_thread().to_string());
        }
        let dpi = windows::Win32::UI::HiDpi::GetDpiForSystem();
        let hwnd = win(CreateWindowExW(
            Default::default(),
            CLASS,
            w!("TunDeck  ·  Подключение"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            scale_px(640., dpi),
            scale_px(600., dpi),
            None,
            None,
            Some(instance),
            None,
        ))?;
        let themes = Themes::load(root);
        let theme = eldis::resolve(themes.current)?;
        let factory = win(TextFormats::create_factory())?;
        let fonts = win(TextFormats::new(&factory, theme.density))?;
        let screen = Screen::default();
        let form = screen.form(&themes.message)?;
        let (send, requests) = mpsc::channel();
        let handle = hwnd.0 as isize;
        let automation = Automation::new(hwnd, "TunDeck · Подключение", move |req| {
            send.send(req)
                .map_err(|_| windows::core::Error::from_hresult(E_FAIL))?;
            PostMessageW(Some(HWND(handle as _)), AUTOMATION, WPARAM(0), LPARAM(0))
        });
        let (sender, results) = mpsc::channel();
        let (progress_tx, progress_rx) = mpsc::channel();
        let state = Window {
            hwnd,
            screen,
            form,
            frame: None,
            edits: EditHost::default(),
            dpi: get_window_dpi(hwnd),
            theme,
            themes,
            origin: (0, 0),
            factory,
            fonts,
            renderer: None,
            automation,
            requests,
            results,
            sender,
            progress_rx,
            progress_tx,
            polling: false,
            discard_poll: false,
            paint_count: 0,
            paint_error: None,
            #[cfg(feature = "live")]
            tray: crate::live::Tray::new(hwnd, wc.hIcon)?,
        };
        WINDOW.with(|slot| *slot.borrow_mut() = Some(state));
        with(|s| s.theme.apply(hwnd));
        Ok(hwnd)
    }
}

pub fn app_icon() -> Result<HICON> {
    let ico = include_bytes!("../../../src-tauri/icons/icon.ico");
    unsafe {
        let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        let entry = ico[6..]
            .chunks_exact(16)
            .take(count)
            .min_by_key(|e| (i32::from(e[0]) - 32).abs())
            .ok_or("Пустой значок.")?;
        let pos = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        win(CreateIconFromResourceEx(
            &ico[pos..pos + size],
            true,
            0x00030000,
            32,
            32,
            LR_DEFAULTCOLOR,
        ))
    }
}

impl Window {
    pub fn invalidate(&mut self) {
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    pub fn rebuild(&mut self) {
        let status = if self.theme.palette.is_high_contrast {
            "Высокая контрастность Windows имеет приоритет."
        } else {
            self.theme.warnings.first().unwrap_or(&self.themes.message)
        };
        match self.screen.form(status) {
            Ok(form) => {
                self.form = form;
                self.frame = None;
                if let Err(e) =
                    self.edits
                        .reconcile(self.hwnd, &self.form, self.dpi, &self.theme, &self.fonts)
                {
                    self.paint_error = Some(e);
                }
            }
            Err(e) => self.paint_error = Some(e),
        }
        self.invalidate();
    }

    pub fn apply(&mut self, source: Source<'_>) {
        self.screen.focus = self.form.focus().unwrap_or_default();
        match self
            .themes
            .apply(source)
            .and_then(|theme| self.set_theme(theme))
        {
            Ok(()) => self.screen.error = None,
            Err(e) => self.screen.error = Some(format!("{e} Прежняя тема сохранена.")),
        }
        self.rebuild();
    }

    pub fn set_theme(&mut self, theme: NativeTheme) -> Result<()> {
        self.fonts = win(TextFormats::new(&self.factory, theme.density))?;
        self.theme = theme;
        self.edits.restyle(self.dpi, &self.theme, &self.fonts);
        self.frame = None;
        self.invalidate();
        Ok(())
    }

    pub fn paint(&mut self, dc: HDC) -> Result<()> {
        let mut r = RECT::default();
        unsafe {
            win(GetClientRect(self.hwnd, &mut r))?;
        }
        let dpi = self.dpi;
        let gutter = self.theme.tokens.spacing.xl;
        let left = scale_px(gutter, dpi);
        let top = scale_px(self.theme.density.row_height_dp + 24., dpi);
        let w = r.right - left * 2;
        let h = r.bottom - top - scale_px(12., dpi);
        if w < scale_px(96., dpi) || h < scale_px(44., dpi) {
            return Ok(());
        }
        self.origin = (left, top);
        let frame = self
            .form
            .layout(w, h, dpi, &self.theme, &self.factory, &self.fonts)?;
        self.edits.place_all(&self.form, &frame, self.origin);
        let mut origin = POINT { x: left, y: top };
        unsafe {
            win(ClientToScreen(self.hwnd, &mut origin).ok())?;
        }
        win(self
            .automation
            .publish(&self.form, &frame, (origin.x, origin.y)))?;
        let dx = left as f32 * 96. / dpi as f32;
        let dy = top as f32 * 96. / dpi as f32;
        let width = r.right as f32 * 96. / dpi as f32;
        if self.renderer.is_none() {
            self.renderer = Some(win(WindowRenderer::new(self.hwnd, Renderer::D2dSw))?);
        }
        let heading = self.screen.heading().to_owned();
        let subtitle = self.screen.subtitle().to_owned();
        let attention = self.screen.is_attention();
        win(self
            .renderer
            .as_mut()
            .unwrap()
            .paint(dc, dpi, &self.theme, |rt, b| {
                let stripe = if attention { &b.warning } else { &b.accent };
                Draw::fill_round(
                    rt,
                    Rect {
                        left: dx,
                        top: 16.,
                        right: dx + 4.,
                        bottom: dy - 16.,
                    },
                    2.,
                    stripe,
                );
                Draw::draw_text_clipped(
                    rt,
                    &heading,
                    &self.fonts.heading,
                    Rect {
                        left: dx + 16.,
                        top: 8.,
                        right: width - dx,
                        bottom: dy * 0.60,
                    },
                    &b.text_primary,
                );
                Draw::draw_text_clipped(
                    rt,
                    &subtitle,
                    &self.fonts.body,
                    Rect {
                        left: dx + 16.,
                        top: dy * 0.49,
                        right: width - dx,
                        bottom: dy - 6.,
                    },
                    &b.text_secondary,
                );
                unsafe {
                    rt.SetTransform(&Matrix3x2::translation(dx, dy));
                }
                let result =
                    self.form
                        .paint(&frame, rt, b, &self.theme, &self.factory, &self.fonts);
                unsafe {
                    rt.SetTransform(&Matrix3x2::identity());
                }
                result
            }))?;
        self.frame = Some(frame);
        self.paint_count += 1;
        self.paint_error = None;
        Ok(())
    }

    fn handle_action(&mut self, action: Action) -> Effect {
        self.invalidate();
        match action {
            Action::Invoke(id) => {
                let effect = self.screen.invoke(id);
                if !matches!(
                    effect,
                    Effect::Import
                        | Effect::Shared
                        | Effect::Reset
                        | Effect::PickFile(_)
                        | Effect::CopyText(_)
                ) {
                    self.rebuild();
                }
                effect
            }
            Action::Changed(id) => {
                self.screen.focus = id;
                let effect = self.screen.changed(id, &self.form);
                self.rebuild();
                effect
            }
            Action::Focus(id) => {
                if self.edits.contains(id) {
                    self.edits.focus(id);
                } else {
                    unsafe {
                        let _ = SetFocus(Some(self.hwnd));
                    }
                }
                Effect::None
            }
            Action::Dismiss => {
                let effect = self.screen.escape();
                if effect != Effect::Hide {
                    self.rebuild();
                }
                effect
            }
            Action::None => Effect::None,
        }
    }

    fn input(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Effect {
        let Some(frame) = &self.frame else {
            return Effect::None;
        };
        let x = (lp.0 as i16) as i32 - self.origin.0;
        let y = ((lp.0 >> 16) as i16) as i32 - self.origin.1;
        let action = match msg {
            WM_KEYDOWN => {
                if lp.0 & (1 << 30) != 0 && matches!(wp.0, 13 | 32 | 27) {
                    return Effect::None;
                }
                let key = match VIRTUAL_KEY(wp.0 as u16) {
                    VK_TAB if unsafe { GetKeyState(VK_SHIFT.0.into()) } < 0 => Key::BackTab,
                    VK_TAB => Key::Tab,
                    VK_RETURN => Key::Enter,
                    VK_SPACE => Key::Space,
                    VK_ESCAPE => Key::Escape,
                    VK_UP => Key::Up,
                    VK_DOWN => Key::Down,
                    VK_LEFT => Key::Left,
                    VK_RIGHT => Key::Right,
                    VK_NEXT => Key::PageDown,
                    VK_PRIOR => Key::PageUp,
                    _ => return Effect::None,
                };
                self.form.key(key, frame)
            }
            WM_LBUTTONDOWN => self.form.pointer_down(x, y, frame),
            WM_LBUTTONUP => self.form.pointer_up(x, y, frame),
            WM_MOUSEMOVE => {
                self.form.pointer_move(x, y, frame);
                Action::None
            }
            WM_MOUSELEAVE => {
                self.form.pointer_move(-1, -1, frame);
                Action::None
            }
            WM_MOUSEWHEEL => {
                self.form.wheel(
                    -scale_px(((wp.0 >> 16) as i16) as f32 * 0.6, self.dpi),
                    frame,
                );
                Action::None
            }
            WM_CAPTURECHANGED | WM_CANCELMODE => {
                self.form.cancel_pointer();
                Action::None
            }
            AUTOMATION => self
                .requests
                .try_recv()
                .ok()
                .and_then(|r| self.form.automation(r).ok())
                .unwrap_or(Action::None),
            _ => Action::None,
        };
        self.handle_action(action)
    }

    pub fn poll(&mut self) {
        if self.polling || self.screen.busy.is_some() {
            return;
        }
        self.polling = true;
        self.discard_poll = false;
        self.spawn(Job::Refresh, true);
    }

    pub fn run(&mut self, job: Job) {
        self.discard_poll = self.polling;
        self.spawn(job, false);
    }

    fn spawn(&mut self, job: Job, passive: bool) {
        let tx = self.sender.clone();
        let ptx = self.progress_tx.clone();
        let handle = self.hwnd.0 as isize;
        let result = std::thread::Builder::new()
            .name("tundeck-job".into())
            .spawn(move || {
                let on_progress = move |ev: ProgressEvent| {
                    if ptx.send(ev).is_ok() {
                        unsafe {
                            let _ = PostMessageW(
                                Some(HWND(handle as _)),
                                PROGRESS,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                    }
                };
                let report = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(feature = "live")]
                    return tunnel_guard::native::execute(job, handle, on_progress);
                    #[cfg(feature = "probe")]
                    return crate::probe::execute(job, on_progress);
                }))
                .unwrap_or_else(|_| Err("Сбой операции. Повторите попытку.".into()));
                if tx.send((passive, report)).is_ok() {
                    unsafe {
                        let _ = PostMessageW(Some(HWND(handle as _)), DONE, WPARAM(0), LPARAM(0));
                    }
                }
            });
        if let Err(e) = result {
            if passive {
                self.polling = false;
                return;
            }
            self.screen.complete(Err(e.to_string()));
            self.rebuild();
        }
    }

    pub fn refresh(&mut self) {
        if let Effect::Run(job) = self.screen.invoke(crate::screen::REFRESH) {
            self.run(job);
            self.rebuild();
        }
    }
}

pub fn reveal(hwnd: HWND) {
    unsafe {
        let _ = ShowWindow(
            hwnd,
            if IsIconic(hwnd).as_bool() {
                SW_RESTORE
            } else {
                SW_SHOW
            },
        );
        #[cfg(feature = "live")]
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(Some(hwnd));
        let _ = UpdateWindow(hwnd);
    }
}

pub fn dispatch_effect(hwnd: HWND, op: Effect) {
    effect(hwnd, op);
}

fn effect(hwnd: HWND, op: Effect) {
    let theme_changed = matches!(op, Effect::Import | Effect::Shared | Effect::Reset);
    match op {
        Effect::None => (),
        Effect::Hide => unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        },
        Effect::Run(job) => {
            with(|s| s.run(job));
        }
        Effect::Import => {
            #[cfg(feature = "live")]
            crate::live::import(hwnd);
            #[cfg(feature = "probe")]
            crate::probe::import();
        }
        Effect::Shared => {
            with(|s| s.apply(Source::Shared));
        }
        Effect::Reset => {
            with(|s| s.apply(Source::Reset));
        }
        Effect::PickFile(kind) => {
            #[cfg(feature = "live")]
            crate::live::pick_file(hwnd, kind);
            #[cfg(feature = "probe")]
            crate::probe::pick_file(kind);
        }
        Effect::CopyText(text) => {
            #[cfg(feature = "live")]
            crate::live::copy_text(hwnd, &text);
            #[cfg(feature = "probe")]
            crate::probe::copy_text(&text);
        }
    }
    if theme_changed {
        with(|s| s.theme.apply(hwnd));
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            with(|s| {
                if let Err(e) = s.paint(dc) {
                    s.renderer = None;
                    s.paint_error = Some(e.clone());
                    let mut msg: Vec<u16> = format!("Не удалось отрисовать окно. {e}")
                        .encode_utf16()
                        .collect();
                    DrawTextW(dc, &mut msg, &mut ps.rcPaint, DT_WORDBREAK);
                }
            });
            let _ = EndPaint(hwnd, &ps);
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_GETMINMAXINFO => {
            let m = &mut *(lp.0 as *mut MINMAXINFO);
            let dpi = get_window_dpi(hwnd);
            m.ptMinTrackSize = POINT {
                x: scale_px(360., dpi),
                y: scale_px(320., dpi),
            };
        }
        WM_DPICHANGED => {
            let rect = *(lp.0 as *const RECT);
            with(|s| {
                s.dpi = (wp.0 & 0xffff) as u32;
                s.edits.restyle(s.dpi, &s.theme, &s.fonts);
                s.frame = None;
                s.invalidate();
            });
            let _ = SetWindowPos(
                hwnd,
                None,
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            with(
                |s| match eldis::resolve(s.themes.current).and_then(|t| s.set_theme(t)) {
                    Ok(()) => s.rebuild(),
                    Err(e) => s.paint_error = Some(e),
                },
            );
            with(|s| s.theme.apply(hwnd));
        }
        WM_MOVE | WM_SIZE => {
            with(|s| {
                s.frame = None;
                s.invalidate();
            });
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            if let Some(Some(brush)) =
                with(|s| s.edits.colors(HWND(lp.0 as _), HDC(wp.0 as _)))
            {
                return LRESULT(brush.0 as isize);
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        WM_COMMAND if ((wp.0 >> 16) as u32) == EN_SETFOCUS => {
            with(|s| {
                if let Some(id) = s.edits.id_for_hwnd(HWND(lp.0 as _)) {
                    s.form.set_focus(id);
                    s.screen.focus = id;
                    s.invalidate();
                }
            });
        }
        WM_COMMAND if ((wp.0 >> 16) as u32) == EN_CHANGE => {
            with(|s| {
                if let Some((id, value)) = s.edits.handle_en_change(HWND(lp.0 as _), &mut s.form) {
                    s.screen.focus = id;
                    s.screen.edit_changed(id, value);
                    s.rebuild();
                }
            });
        }
        WM_GETOBJECT => {
            if let Some(Some(v)) =
                with(|s| handle_wm_getobject(hwnd, wp, lp, s.automation.provider()))
            {
                return v;
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
        WM_KEYDOWN | WM_LBUTTONDOWN | WM_LBUTTONUP | WM_MOUSEMOVE | WM_MOUSELEAVE
        | WM_CAPTURECHANGED | WM_CANCELMODE | WM_MOUSEWHEEL | AUTOMATION => {
            if msg == WM_LBUTTONDOWN {
                let _ = SetFocus(Some(hwnd));
                SetCapture(hwnd);
            }
            if msg == WM_MOUSEMOVE {
                let mut event = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    ..Default::default()
                };
                let _ = TrackMouseEvent(&mut event);
            }
            let op = with(|s| s.input(msg, wp, lp)).unwrap_or(Effect::None);
            if msg == WM_LBUTTONUP {
                let _ = ReleaseCapture();
            }
            effect(hwnd, op);
        }
        PROGRESS => {
            with(|s| {
                let mut updated = false;
                while let Ok(ev) = s.progress_rx.try_recv() {
                    s.screen.progress(ev);
                    updated = true;
                }
                if updated {
                    s.rebuild();
                }
            });
        }
        DONE => {
            with(|s| {
                while let Ok((passive, result)) = s.results.try_recv() {
                    if passive {
                        s.polling = false;
                        if s.discard_poll {
                            continue;
                        }
                        let snapshot = match &result {
                            Ok(Report::Connection(data)) => Some(data),
                            _ => None,
                        };
                        #[cfg(feature = "live")]
                        s.tray.update(snapshot);
                        if s.screen.page != Page::Home
                            || s.screen.error.is_some()
                            || snapshot == s.screen.data.as_ref()
                        {
                            continue;
                        }
                        let focus = s.form.focus();
                        s.screen.complete(result);
                        if let Some(id) = focus {
                            s.screen.focus = id;
                        }
                    } else {
                        s.screen.complete(result);
                        #[cfg(feature = "live")]
                        s.tray.update(s.screen.data.as_ref());
                    }
                    s.rebuild();
                }
            });
        }
        OPEN => reveal(hwnd),
        TRAY if lp.0 as u32 == WM_LBUTTONUP => reveal(hwnd),
        WM_CLOSE => effect(hwnd, Effect::Hide),
        WM_SHOWWINDOW => {
            #[cfg(feature = "live")]
            crate::live::schedule(hwnd, wp.0 != 0);
            if wp.0 == 0 {
                with(|s| {
                    s.renderer = None;
                    s.frame = None;
                    s.form.cancel_pointer();
                });
            }
        }
        WM_DESTROY => {
            WINDOW.with(|slot| {
                if let Some(mut win) = slot.borrow_mut().take() {
                    win.edits.clear();
                }
            });
            wskit_ui_win::clear_recorded_strategy(hwnd);
            PostQuitMessage(0);
        }
        _ => {
            #[cfg(feature = "live")]
            if crate::live::message(hwnd, msg, wp, lp) {
                return LRESULT(0);
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
    }
    LRESULT(0)
}
