//! The only host that talks to Explorer, enforces single instance or starts real jobs.
use crate::{
    eldis::Source,
    screen::FilePickerKind,
    view::{primary_protection_action, Connection},
    window::{self, CLASS, OPEN, TRAY},
    Result,
};
use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, sync::OnceLock};
use windows::{
    core::{w, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::*,
        System::{
            Com::CoUninitialize,
            DataExchange::*,
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
            Threading::CreateMutexW,
        },
        UI::{Controls::Dialogs::*, Shell::*, WindowsAndMessaging::*},
    },
};

static TASKBAR: OnceLock<u32> = OnceLock::new();
const POLL: usize = 71;

pub struct Tray {
    icon: NOTIFYICONDATAW,
    images: [HICON; 3],
}

impl Tray {
    pub fn new(hwnd: HWND, fallback: HICON) -> Result<Self> {
        let images = [
            include_bytes!("../../src-tauri/icons/off.png").as_slice(),
            include_bytes!("../../src-tauri/icons/on.png").as_slice(),
            include_bytes!("../../src-tauri/icons/waiting.png").as_slice(),
        ]
        .map(|bytes| unsafe {
            CreateIconFromResourceEx(bytes, true, 0x00030000, 32, 32, LR_DEFAULTCOLOR)
                .unwrap_or_default()
        });
        let mut tray = Self {
            images,
            icon: NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
                uCallbackMessage: TRAY,
                hIcon: fallback,
                ..Default::default()
            },
        };
        tray.label("TunDeck · проверяем подключение");
        if !unsafe { Shell_NotifyIconW(NIM_ADD, &tray.icon) }.as_bool() {
            return Err("Не удалось добавить значок TunDeck в область уведомлений.".into());
        }
        Ok(tray)
    }

    fn label(&mut self, text: &str) {
        self.icon.szTip = [0; 128];
        for (c, v) in self
            .icon
            .szTip
            .iter_mut()
            .take(127)
            .zip(text.encode_utf16())
        {
            *c = v;
        }
    }

    pub fn update(&mut self, snapshot: Option<&Connection>) {
        let (index, text) = match snapshot {
            Some(data) => (
                data.indicator as usize,
                format!("TunDeck · {} · {}", data.title(), data.guard),
            ),
            None => (2, "TunDeck · статус недоступен".into()),
        };
        if !self.images[index].0.is_null() {
            self.icon.hIcon = self.images[index];
        }
        self.label(&text);
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &self.icon);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &self.icon);
            for icon in self.images {
                if !icon.0.is_null() {
                    let _ = DestroyIcon(icon);
                }
            }
        }
    }
}

fn open_file_dialog(hwnd: HWND, filter: PCWSTR) -> Option<Result<PathBuf>> {
    let mut buf = vec![0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: filter,
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as u32,
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_FILEMUSTEXIST
            | OFN_DONTADDTORECENT
            | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut dialog) }.as_bool() {
        let len = buf.iter().position(|v| *v == 0).unwrap_or(buf.len());
        Some(Ok(PathBuf::from(OsString::from_wide(&buf[..len]))))
    } else {
        let error = unsafe { CommDlgExtendedError() };
        (error.0 != 0).then(|| Err(format!("Не удалось открыть файл ({}).", error.0)))
    }
}

pub fn import(hwnd: HWND) {
    match open_file_dialog(hwnd, w!("Тема Eldis (*.json)\0*.json\0")) {
        Some(Ok(path)) => {
            window::with(|s| s.apply(Source::File(&path)));
        }
        Some(Err(err)) => {
            window::with(|s| {
                s.screen.error = Some(err);
                s.rebuild();
            });
        }
        None => (),
    }
}

pub fn pick_file(hwnd: HWND, kind: FilePickerKind) {
    let filter = match kind {
        FilePickerKind::ProfileImport => {
            w!("Профили VPN (*.yaml;*.yml;*.json;*.conf;*.txt)\0*.yaml;*.yml;*.json;*.conf;*.txt\0Все файлы (*.*)\0*.*\0")
        }
        FilePickerKind::ClientExe
        | FilePickerKind::CoreExe
        | FilePickerKind::RoutingExe
        | FilePickerKind::ProcessExe => w!("Программы (*.exe)\0*.exe\0"),
        FilePickerKind::MixinYaml => w!("Mixin YAML (*.yaml;*.yml)\0*.yaml;*.yml\0"),
    };
    match open_file_dialog(hwnd, filter) {
        Some(Ok(path)) => {
            let op = window::with(|s| {
                let op = s
                    .screen
                    .file_picked(kind, path.to_string_lossy().into_owned());
                s.rebuild();
                op
            })
            .unwrap_or(crate::screen::Effect::None);
            window::dispatch_effect(hwnd, op);
        }
        Some(Err(err)) => {
            window::with(|s| {
                s.screen.error = Some(err);
                s.rebuild();
            });
        }
        None => (),
    }
}

pub fn copy_text(hwnd: HWND, text: &str) {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();
    let ok = unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            false
        } else {
            let _ = EmptyClipboard();
            let copied = GlobalAlloc(GMEM_MOVEABLE, bytes).ok().is_some_and(|mem| {
                let ptr = GlobalLock(mem);
                if ptr.is_null() {
                    let _ = GlobalFree(Some(mem));
                    false
                } else {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr.cast::<u16>(), wide.len());
                    let _ = GlobalUnlock(mem);
                    if SetClipboardData(13 /* CF_UNICODETEXT */, Some(HANDLE(mem.0))).is_ok() {
                        true
                    } else {
                        let _ = GlobalFree(Some(mem));
                        false
                    }
                }
            });
            let _ = CloseClipboard();
            copied
        }
    };
    window::with(|s| {
        if ok {
            s.screen.notice = Some("Конфигурация MCP скопирована в буфер обмена.".into());
            s.screen.error = None;
        } else {
            s.screen.error = Some("Не удалось скопировать текст в буфер обмена.".into());
        }
        s.rebuild();
    });
}

unsafe fn menu(hwnd: HWND) -> windows::core::Result<()> {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt)?;
    let menu = CreatePopupMenu()?;
    let result = (|| {
        let (busy, status_line, guard_label, can_guard) = window::with(|s| {
            let busy = s.screen.busy.is_some();
            let (status_line, guard_label, can_guard) = match &s.screen.data {
                Some(d) => {
                    let plan = primary_protection_action(d.guard_state);
                    (
                        format!("{} · {}", d.title(), d.guard),
                        plan.label.to_owned(),
                        !busy && d.protection_disabled_reason().is_none(),
                    )
                }
                None => ("Статус не загружен".into(), "Управление защитой".into(), false),
            };
            (busy, status_line, guard_label, can_guard)
        })
        .unwrap_or((false, "TunDeck".into(), "Управление защитой".into(), false));

        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, &HSTRING::from(status_line))?;
        AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null())?;
        AppendMenuW(menu, MF_STRING, 1, w!("Открыть TunDeck"))?;
        AppendMenuW(
            menu,
            if can_guard { MF_STRING } else { MF_GRAYED },
            3,
            &HSTRING::from(format!("{guard_label}…")),
        )?;
        AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null())?;
        AppendMenuW(
            menu,
            if busy { MF_GRAYED } else { MF_STRING },
            2,
            w!("Закрыть панель"),
        )?;
        let _ = SetForegroundWindow(hwnd);
        let id = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            None,
            hwnd,
            None,
        )
        .0;
        match id {
            1 => window::reveal(hwnd),
            3 if can_guard => {
                // Always open explicit confirmation in the UI; never fire UAC silently from tray.
                let opened = window::with(|s| {
                    let ok = s.screen.open_protection_confirm();
                    if ok {
                        s.rebuild();
                    }
                    ok
                })
                .unwrap_or(false);
                if opened {
                    window::reveal(hwnd);
                }
            }
            2 if !busy => DestroyWindow(hwnd)?,
            _ => (),
        }
        Ok(())
    })();
    let _ = DestroyMenu(menu);
    result
}

pub unsafe fn schedule(hwnd: HWND, visible: bool) {
    SetTimer(Some(hwnd), POLL, if visible { 4_000 } else { 20_000 }, None);
}

pub unsafe fn message(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> bool {
    match msg {
        TRAY if lp.0 as u32 == WM_RBUTTONUP => {
            let _ = menu(hwnd);
        }
        WM_TIMER if wp.0 == POLL => {
            window::with(|s| s.poll());
        }
        _ if TASKBAR.get() == Some(&msg) => {
            window::with(|s| {
                let _ = Shell_NotifyIconW(NIM_ADD, &s.tray.icon);
            });
        }
        _ => return false,
    }
    true
}

pub fn run(tray_only: bool) -> Result<()> {
    let root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("Недоступен профиль Windows.")?;
    unsafe {
        let mutex = CreateMutexW(None, false, w!("Local\\TunDeck.Native.UI0.1"))
            .map_err(|e| e.to_string())?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(mutex);
            let hwnd = FindWindowW(CLASS, PCWSTR::null()).map_err(|_| "Панель уже запускается.")?;
            return PostMessageW(Some(hwnd), OPEN, WPARAM(0), LPARAM(0)).map_err(|e| e.to_string());
        }
        let _ = TASKBAR.set(RegisterWindowMessageW(w!("TaskbarCreated")));
        let hwnd = window::create(&root)?;
        window::with(|s| s.refresh());
        schedule(hwnd, !tray_only);
        if !tray_only {
            window::reveal(hwnd);
        }
        let mut msg = MSG::default();
        loop {
            match GetMessageW(&mut msg, None, 0, 0).0 {
                -1 => return Err(windows::core::Error::from_thread().to_string()),
                0 => break,
                _ => {
                    if window::translate_edit(&msg) {
                        continue;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        CoUninitialize();
        let _ = CloseHandle(mutex);
    }
    Ok(())
}
