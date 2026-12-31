//! The only host that talks to Explorer, enforces single instance or starts real jobs.
use crate::{
    eldis::Source,
    view::Connection,
    window::{self, CLASS, OPEN, TRAY},
    Result,
};
use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, sync::OnceLock};
use windows::{
    core::{w, PCWSTR, PWSTR},
    Win32::{
        Foundation::*,
        System::{Com::CoUninitialize, Threading::CreateMutexW},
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

pub fn import(hwnd: HWND) {
    let mut buf = vec![0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: w!("Тема Eldis (*.json)\0*.json\0"),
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
        let path = PathBuf::from(OsString::from_wide(&buf[..len]));
        window::with(|s| s.apply(Source::File(&path)));
    } else {
        let error = unsafe { CommDlgExtendedError() };
        if error.0 != 0 {
            window::with(|s| {
                s.screen.error = Some(format!("Не удалось открыть файл ({}).", error.0));
                s.rebuild();
            });
        }
    }
}

unsafe fn menu(hwnd: HWND) -> windows::core::Result<()> {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt)?;
    let menu = CreatePopupMenu()?;
    let result = (|| {
        AppendMenuW(menu, MF_STRING, 1, w!("Открыть TunDeck"))?;
        let busy = window::with(|s| s.screen.busy.is_some()).unwrap_or(false);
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
        // This name and class are deliberately disjoint from Tauri and from the probe.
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
