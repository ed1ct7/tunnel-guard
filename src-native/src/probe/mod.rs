//! Offline HiddenDesktop host for Stages 1-4 verification.
//! Excludes tunnel-guard services, Explorer tray, live UAC, and native mutex.
mod mock;

pub use mock::execute;

use crate::{
    eldis::{self, Source, Themes},
    screen::{self, ConfirmAction, FilePickerKind, Page},
    view::{GuardStateView, Indicator, Job, NetworkStateView, Report},
    window::{self, with, Window},
    Result,
};
use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::{
            Com::CoUninitialize, JobObjects::*, LibraryLoader::GetModuleHandleW, ProcessStatus::*,
            StationsAndDesktops::*, Threading::*,
        },
        UI::{Accessibility::UiaRootObjectId, WindowsAndMessaging::*},
    },
};
use wskit_ui_win::{
    controls::{Part, Target},
    scale_px, ThemePalette,
};

pub fn import() {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    with(|s| s.apply(Source::File(&root.join("test.json"))));
}

pub fn pick_file(kind: FilePickerKind) {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    let path = match kind {
        FilePickerKind::ProfileImport => root.join("import.yaml"),
        FilePickerKind::MixinYaml => root.join("Mixin.yaml"),
        FilePickerKind::ClientExe => PathBuf::from(r"C:\Tools\v2rayN\v2rayN.exe"),
        FilePickerKind::CoreExe => PathBuf::from(r"C:\ProgramData\TunnelGuard\mihomo.exe"),
        FilePickerKind::RoutingExe | FilePickerKind::ProcessExe => {
            PathBuf::from(r"C:\Program Files\Example\app.exe")
        }
    };
    let op = with(|s| {
        let op = s
            .screen
            .file_picked(kind, path.to_string_lossy().into_owned());
        s.rebuild();
        op
    })
    .unwrap_or(screen::Effect::None);
    if let Some(hwnd) = with(|s| s.hwnd) {
        window::dispatch_effect(hwnd, op);
    }
}

pub fn copy_text(_text: &str) {
    with(|s| {
        s.screen.notice = Some("Конфигурация MCP скопирована в буфер обмена.".into());
        s.rebuild();
    });
}

fn check<T>(r: windows::core::Result<T>) -> Result<T> {
    r.map_err(|e| e.to_string())
}

fn ui<T>(f: impl FnOnce(&mut Window) -> T) -> T {
    with(f).expect("window state")
}

fn pump() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            if window::translate_edit(&msg) {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn wait(hwnd: HWND) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        pump();
        unsafe {
            let _ = UpdateWindow(hwnd);
        }
        if let Some(error) = ui(|s| s.paint_error.clone()) {
            return Err(error);
        }
        if ui(|s| s.screen.busy.is_none() && !s.polling && s.frame.is_some()) {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!(
                "Timeout waiting for isolated HWND: paint={} frame={} busy={}",
                ui(|s| s.paint_count),
                ui(|s| s.frame.is_some()),
                ui(|s| s.screen.busy.is_some())
            ));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn send(hwnd: HWND, message: u32, wp: usize, lp: isize) {
    unsafe {
        let _ = SendMessageW(hwnd, message, Some(WPARAM(wp)), Some(LPARAM(lp)));
    }
}

fn reveal_row(hwnd: HWND, id: u32) -> Result<()> {
    ui(|s| {
        s.form.set_focus(id);
        s.invalidate();
    });
    wait(hwnd)
}

fn click(hwnd: HWND, id: u32) -> Result<()> {
    let visible = ui(|s| {
        s.frame
            .as_ref()
            .and_then(|f| f.placement(Target { id, part: Part::Value }))
            .is_some()
    });
    if !visible {
        reveal_row(hwnd, id)?;
    }
    let packed = ui(|s| {
        let target = Target {
            id,
            part: Part::Value,
        };
        let frame = s.frame.as_ref().unwrap();
        let r = frame
            .placement(target)
            .unwrap_or_else(|| panic!("row {id} not visible in frame"))
            .visible;
        assert_eq!(
            frame.hit((r.left + r.right) / 2, (r.top + r.bottom) / 2),
            Some(target)
        );
        let x = (r.left + r.right) / 2 + s.origin.0;
        let y = (r.top + r.bottom) / 2 + s.origin.1;
        ((y << 16) | (x & 0xffff)) as isize
    });
    send(hwnd, WM_LBUTTONDOWN, 1, packed);
    send(hwnd, WM_LBUTTONUP, 0, packed);
    wait(hwnd)
}

fn select_option(hwnd: HWND, id: u32, option_index: usize) -> Result<()> {
    reveal_row(hwnd, id)?;
    for _ in 0..16 {
        let current = ui(|s| match s.form.row(id).map(|r| &r.control) {
            Some(wskit_ui_win::controls::Control::Select(sel)) => Some(sel.selected),
            _ => None,
        });
        if current == Some(option_index) {
            return Ok(());
        }
        send(hwnd, WM_KEYDOWN, 0x27 /* VK_RIGHT */, 0);
        wait(hwnd)?;
    }
    Err(format!("Failed to select option {option_index} for row {id}"))
}

fn edit_text(hwnd: HWND, id: u32, text: &str) -> Result<()> {
    const EM_SETSEL: u32 = 0x00B1;
    const EM_REPLACESEL: u32 = 0x00C2;
    reveal_row(hwnd, id)?;
    let edit_hwnd = ui(|s| s.edits.hwnd(id)).ok_or_else(|| format!("missing NativeEdit {id}"))?;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        // EM_REPLACESEL triggers EN_CHANGE for both single-line and ES_MULTILINE EDIT controls.
        let _ = SendMessageW(edit_hwnd, EM_SETSEL, Some(WPARAM(0)), Some(LPARAM(-1)));
        let _ = SendMessageW(
            edit_hwnd,
            EM_REPLACESEL,
            Some(WPARAM(1)),
            Some(LPARAM(wide.as_ptr() as isize)),
        );
    }
    wait(hwnd)
}

fn private_ws() -> Result<usize> {
    let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
    let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: size,
        ..Default::default()
    };
    unsafe {
        check(GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
            size,
        ))?;
    }
    Ok(counters.PrivateWorkingSetSize)
}

fn render_pixels(hwnd: HWND) -> Result<(i32, i32, Vec<u8>)> {
    unsafe {
        let mut rect = RECT::default();
        check(GetClientRect(hwnd, &mut rect)).map_err(|e| format!("rect: {e}"))?;
        let (width, height) = (rect.right, rect.bottom);
        if width <= 0 || height <= 0 {
            return Err("Empty capture".into());
        }
        let memory = CreateCompatibleDC(None);
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bitmap = check(CreateDIBSection(
            None,
            &info,
            DIB_RGB_COLORS,
            &mut bits,
            None,
            0,
        ))?;
        let old = SelectObject(memory, bitmap.into());
        let painted = ui(|s| s.paint(memory)).map_err(|e| format!("paint buffer: {e}"));
        if let Err(error) = painted {
            SelectObject(memory, old);
            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(memory);
            return Err(error);
        }
        let _ = GdiFlush();
        let data = std::slice::from_raw_parts(bits.cast::<u8>(), (width * height * 4) as usize);
        let mut rgb = Vec::with_capacity((width * height * 3) as usize);
        for p in data.chunks_exact(4) {
            rgb.extend([p[2], p[1], p[0]]);
        }
        SelectObject(memory, old);
        let _ = DeleteObject(bitmap.into());
        let _ = DeleteDC(memory);
        Ok((width, height, rgb))
    }
}

fn capture(hwnd: HWND, output: &Path, name: &str) -> Result<()> {
    let (width, height, rgb) = render_pixels(hwnd).map_err(|e| format!("capture render: {e}"))?;
    assert!(rgb.chunks_exact(3).any(|p| p != &rgb[..3]), "blank capture");
    let file = fs::File::create(output.join(format!("{name}.png")))
        .map_err(|e| format!("capture file: {e}"))?;
    let mut encoder = png::Encoder::new(file, width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder
        .write_header()
        .map_err(|e| e.to_string())?
        .write_image_data(&rgb)
        .map_err(|e| e.to_string())
}

fn dpi(hwnd: HWND, value: u32) -> Result<()> {
    let rect = RECT {
        left: 16,
        top: 16,
        right: 16 + scale_px(if value == 144 { 420. } else { 620. }, value),
        bottom: 16 + scale_px(if value == 144 { 700. } else { 580. }, value),
    };
    send(
        hwnd,
        WM_DPICHANGED,
        (value | (value << 16)) as usize,
        (&rect as *const RECT).cast::<()>() as isize,
    );
    wait(hwnd)?;
    ui(|s| {
        let frame = s.frame.as_ref().unwrap();
        assert_eq!(frame.dpi, value);
        for item in frame.items.iter().filter(|i| i.target.part == Part::Value) {
            let r = item.visible;
            assert_eq!(
                frame.hit((r.left + r.right) / 2, (r.top + r.bottom) / 2),
                Some(item.target)
            );
        }
    });
    Ok(())
}

fn probe(hwnd: HWND, root: &Path, output: &Path) -> Result<()> {
    ui(|s| s.refresh());
    send(hwnd, window::TRAY, 1, WM_LBUTTONUP as isize);
    wait(hwnd)?;
    dpi(hwnd, 96)?;
    assert_eq!(
        unsafe { windows::Win32::UI::Input::KeyboardAndMouse::GetFocus() },
        hwnd
    );
    let result = unsafe {
        SendMessageW(
            hwnd,
            WM_GETOBJECT,
            Some(WPARAM(0)),
            Some(LPARAM(UiaRootObjectId as isize)),
        )
    };
    assert_ne!(result.0, 0, "UI Automation root is missing");
    let provider = ui(|s| s.automation.provider().as_raw_simple());
    let tree: windows::Win32::UI::Accessibility::IRawElementProviderFragmentRoot =
        check(windows::core::Interface::cast(&provider))?;
    unsafe {
        check(tree.GetFocus())?;
    }

    // Reopen latency + private working set benchmark
    let mut reopen = Vec::new();
    for _ in 0..21 {
        send(hwnd, WM_CLOSE, 0, 0);
        assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
        assert!(ui(|s| s.renderer.is_none()));
        let before = ui(|s| s.paint_count);
        let start = Instant::now();
        send(hwnd, window::TRAY, 1, WM_LBUTTONUP as isize);
        assert!(unsafe { IsWindowVisible(hwnd) }.as_bool());
        if let Some(e) = ui(|s| s.paint_error.clone()) {
            return Err(format!("reveal: {e}"));
        }
        assert!(ui(|s| s.paint_count) > before, "no WM_PAINT on reveal");
        reopen.push(start.elapsed().as_secs_f64() * 1000.);
    }
    reopen.sort_by(f64::total_cmp);
    let open_ws = private_ws()?;
    send(hwnd, WM_CLOSE, 0, 0);
    assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
    let hidden_ws = private_ws()?;
    assert!(hidden_ws > 0 && open_ws > 0);
    println!(
        "private_ws_hidden_bytes={hidden_ws} private_ws_open_bytes={open_ws} reopen_n={} median_ms={:.3} p95_ms={:.3}",
        reopen.len(),
        reopen[10],
        reopen[19]
    );

    send(hwnd, window::OPEN, 0, 0);
    wait(hwnd)?;
    capture(hwnd, output, "home-overview")?;

    // Stage 2: Keyboard Tab -> Servers -> Select Confirm -> Start/Stop Confirm
    send(hwnd, WM_KEYDOWN, 9, 0);
    wait(hwnd)?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::SERVERS));
    send(hwnd, WM_KEYDOWN, 13, 0);
    wait(hwnd)?;
    click(hwnd, screen::ITEM + 1)?;
    ui(|s| {
        s.poll();
        s.poll();
    });
    wait(hwnd)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::Core(Job::Select(_)))
    )));
    assert_eq!(ui(|s| s.form.focus()), Some(screen::BACK));
    click(hwnd, screen::CONFIRM)?;
    assert_eq!(
        ui(|s| s
            .screen
            .data
            .as_ref()
            .unwrap()
            .managed
            .as_ref()
            .unwrap()
            .selected
            .clone()),
        Some(mock::sample().managed.unwrap().servers[1].clone())
    );
    click(hwnd, screen::TOGGLE)?;
    send(hwnd, WM_KEYDOWN, 27, 0);
    wait(hwnd)?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::TOGGLE));
    click(hwnd, screen::TOGGLE)?;
    click(hwnd, screen::CONFIRM)?;
    assert!(ui(|s| s.screen.data.as_ref().unwrap().adapter_up));

    // Stage 3A: Profiles & VPN (ping-all progress, alive-only filter, import text, delete confirm)
    click(hwnd, screen::PROFILES)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Profiles);
    click(hwnd, screen::profiles::PING_ALL)?;
    assert_eq!(ui(|s| s.screen.profiles.delays.len()), 2);
    click(hwnd, screen::profiles::FILTER_ALIVE)?;
    assert_eq!(ui(|s| s.screen.profiles.filtered_nodes().len()), 1);
    capture(hwnd, output, "profiles")?;
    click(hwnd, screen::profiles::FILTER_ALIVE)?; // reset alive-only
    click(hwnd, screen::profiles::OPEN_IMPORT)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::ProfilesImport);
    assert!(ui(|s| s.edits.hwnd(screen::profiles::RAW_TEXT).is_some()));
    edit_text(hwnd, screen::profiles::RAW_TEXT, "vless://test")?;
    click(hwnd, screen::profiles::IMPORT_TEXT)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Profiles);
    assert_eq!(
        ui(|s| s.screen.profiles.snapshot.as_ref().unwrap().nodes.len()),
        3
    );
    click(hwnd, screen::profiles::NODE_DELETE_BASE + 2)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::DeleteNode { .. })
    )));
    assert_eq!(ui(|s| s.form.focus()), Some(screen::BACK));
    click(hwnd, screen::CONFIRM)?;
    assert_eq!(
        ui(|s| s.screen.profiles.snapshot.as_ref().unwrap().nodes.len()),
        2
    );
    click(hwnd, screen::BACK)?;

    // Stage 4A: Protection enable via tray confirm shortcut + live progress stages + Health Check
    assert!(ui(|s| {
        let ok = s.screen.open_protection_confirm();
        s.rebuild();
        ok
    }));
    wait(hwnd)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::Protection { .. })
    )));
    assert_eq!(ui(|s| s.form.focus()), Some(screen::BACK));
    click(hwnd, screen::CONFIRM)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::ProtectionProgress);
    assert!(ui(|s| s.screen.protection_progress.as_ref().unwrap().done));
    assert_eq!(
        ui(|s| s.screen.data.as_ref().unwrap().guard_state),
        GuardStateView::On
    );
    click(hwnd, screen::BACK)?;

    // Stage 3B: Settings LOCKED while protection is On (strict disabledReason!)
    click(hwnd, screen::SETTINGS)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Settings);
    assert!(ui(|s| s.screen.settings.is_locked()));
    assert!(!ui(|s| s.form.row(screen::settings::SAVE).unwrap().enabled));
    assert!(!ui(|s| s.form.row(screen::settings::IMPORT_MIXIN).unwrap().enabled));
    assert_eq!(
        ui(|s| s.form.row(screen::settings::SAVE).unwrap().description.clone()),
        "Сначала выключи защиту."
    );
    click(hwnd, screen::settings::CHECK_UPDATE)?;
    assert!(ui(|s| s.screen.settings.update.as_ref().unwrap().update_available));
    click(hwnd, screen::settings::MCP_COPY)?;
    assert!(ui(|s| s.screen.notice.as_deref().unwrap_or("").contains("MCP")));
    capture(hwnd, output, "settings-locked")?;
    click(hwnd, screen::BACK)?;

    // Disable protection -> Settings now UNLOCKED & editable via NativeEdit!
    click(hwnd, screen::GUARD_ACTION)?;
    click(hwnd, screen::CONFIRM)?;
    click(hwnd, screen::BACK)?;
    assert_eq!(
        ui(|s| s.screen.data.as_ref().unwrap().guard_state),
        GuardStateView::Off
    );
    click(hwnd, screen::SETTINGS)?;
    assert!(!ui(|s| s.screen.settings.is_locked()));
    edit_text(hwnd, screen::settings::ADAPTER, "Bad*Adapter")?;
    assert!(!ui(|s| s.form.row(screen::settings::SAVE).unwrap().enabled));
    edit_text(hwnd, screen::settings::ADAPTER, "TunnelGuard-New")?;
    // Verify EN_SETFOCUS keeps Form focus synced when a NativeEdit is focused directly.
    let adapter_hwnd = ui(|s| s.edits.hwnd(screen::settings::ADAPTER)).unwrap();
    unsafe {
        let _ = windows::Win32::UI::Input::KeyboardAndMouse::SetFocus(Some(adapter_hwnd));
    }
    wait(hwnd)?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::settings::ADAPTER));
    assert!(ui(|s| s.form.row(screen::settings::SAVE).unwrap().enabled));
    click(hwnd, screen::settings::SAVE)?;
    assert_eq!(
        ui(|s| s.screen.settings.draft.adapter.clone()),
        "TunnelGuard-New"
    );
    click(hwnd, screen::BACK)?;

    // Stage 4A: Health check (IP/DNS/Sites + speed)
    click(hwnd, screen::HEALTH)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Health);
    assert!(ui(|s| s.screen.health.as_ref().unwrap().ip_matches == Some(true)));
    click(hwnd, screen::protection::HEALTH_SPEED)?;
    assert!(ui(|s| s.screen.health.as_ref().unwrap().speed_detail.is_some()));
    click(hwnd, screen::BACK)?;

    // Stage 4B: Routing (add rule, detect conflict, history, apply core_rules)
    click(hwnd, screen::ROUTES)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Routing);
    edit_text(hwnd, screen::routing::RULE_VALUE, "api.openai.com")?;
    click(hwnd, screen::routing::ADD_RULE)?;
    assert!(ui(|s| !s.screen.routing.conflicts().is_empty()));
    capture(hwnd, output, "routing-conflicts")?;
    click(hwnd, screen::routing::SAVE)?;
    click(hwnd, screen::routing::APPLY_CORE)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::RoutingReloadCore)
    )));
    click(hwnd, screen::CONFIRM)?;
    assert_eq!(
        ui(|s| s.screen.routing.snapshot.as_ref().unwrap().core_rules.state),
        crate::view::CoreRulesKind::Applied
    );
    click(hwnd, screen::routing::OPEN_HISTORY)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::RoutingHistory);
    click(hwnd, screen::BACK)?;
    click(hwnd, screen::BACK)?;

    // Stage 4C: Traffic & Logs (search, quick route, close, direct history, logs)
    click(hwnd, screen::TRAFFIC)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Traffic);
    edit_text(hwnd, screen::traffic::SEARCH, "leak")?;
    assert_eq!(ui(|s| s.screen.traffic.filtered_connections().len()), 1);
    click(hwnd, screen::traffic::CONN_ROUTE_BASE)?;
    edit_text(hwnd, screen::traffic::SEARCH, "")?;
    select_option(hwnd, screen::traffic::TAB_SELECT, 3)?; // Logs tab
    click(hwnd, screen::traffic::CLEAR_LOG)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::TrafficClearLog)
    )));
    click(hwnd, screen::CONFIRM)?;
    assert!(ui(|s| s.screen.traffic.snapshot.as_ref().unwrap().logs.is_empty()));
    click(hwnd, screen::BACK)?;

    // Stage 4D: Process Groups (find, stop confirm, network block confirm)
    click(hwnd, screen::PROCESSES)?;
    assert_eq!(ui(|s| s.screen.page.clone()), Page::Processes);
    click(hwnd, screen::processes::GROUP_FIND_BASE)?;
    assert!(ui(|s| s.screen.processes.last_outcome.is_some()));
    click(hwnd, screen::processes::GROUP_NET_BASE)?;
    assert!(ui(|s| matches!(
        s.screen.page,
        Page::Confirm(ConfirmAction::ProcessNetwork { blocked: true, .. })
    )));
    click(hwnd, screen::CONFIRM)?;
    assert_eq!(
        ui(|s| s.screen.processes.original[0].network_state),
        NetworkStateView::Blocked
    );
    click(hwnd, screen::BACK)?;

    // Stage 2: Stop core + Diagnose + Themes + External + High Contrast + DPI 120/144/192
    click(hwnd, screen::TOGGLE)?;
    click(hwnd, screen::CONFIRM)?;
    assert!(!ui(|s| s.screen.data.as_ref().unwrap().adapter_up));

    click(hwnd, screen::DIAGNOSE)?;
    assert!(ui(|s| s.screen.error.is_none()));
    click(hwnd, screen::BACK)?;

    click(hwnd, screen::THEMES)?;
    fs::create_dir(root.join("wskit")).map_err(|e| e.to_string())?;
    let example = include_str!("../eldis/appearance.json");
    fs::write(root.join("wskit/appearance.json"), example).map_err(|e| e.to_string())?;
    click(hwnd, screen::SHARED)?;
    assert_eq!(
        ui(|s| s.themes.current),
        wskit_design::Appearance::default()
    );
    let edited = example
        .replace("\"normal\"", "\"compact\"")
        .replace("\"glass\"", "\"porcelain\"")
        .replace(
            "\"blur\": 28",
            r##""blur": 0, "paletteOverrides":{"accent":"#2456B2","onAccent":"#FFFFFF","surfaceActive":"#CFDFF7"}"##,
        );
    fs::write(root.join("test.json"), edited).map_err(|e| e.to_string())?;
    click(hwnd, screen::IMPORT)?;
    let good = ui(|s| s.themes.current);
    assert!(good.palette_overrides.is_some());
    dpi(hwnd, 120)?;
    fs::write(
        root.join("test.json"),
        r#"{"version":2,"command":"forbidden"}"#,
    )
    .map_err(|e| e.to_string())?;
    click(hwnd, screen::IMPORT)?;
    assert_eq!(good, ui(|s| s.themes.current));
    assert_eq!(good, Themes::load(root).current);
    assert!(ui(|s| s.screen.error.is_some()));
    click(hwnd, screen::RESET)?;
    click(hwnd, screen::BACK)?;

    let mut external = mock::sample();
    external.managed = None;
    external.adapter_up = true;
    external.indicator = Indicator::Warning;
    external.guard = "Защита действует частично".into();
    external.guard_state = GuardStateView::Partial;
    external.warning = Some("Проверьте правила защиты.".into());
    external.parameters = "Mihomo · прокси 10808".into();
    ui(|s| {
        s.screen.complete(Ok(Report::Connection(external)));
        s.rebuild();
    });
    dpi(hwnd, 144)?;
    assert!(ui(|s| s.form.row(screen::TOGGLE).is_none()));

    ui(|s| -> Result<()> {
        let mut native = eldis::resolve(good)?;
        native.palette = ThemePalette::high_contrast();
        native.tokens.is_high_contrast = true;
        let forced = eldis::project(good, native)?;
        assert_eq!(forced.palette, ThemePalette::high_contrast());
        s.set_theme(forced)?;
        s.screen.complete(Err(
            "Не удалось прочитать состояние защиты. Проверьте настройки и повторите попытку."
                .into(),
        ));
        s.rebuild();
        Ok(())
    })?;
    dpi(hwnd, 192)?;
    capture(hwnd, output, "high-contrast-retry")?;
    click(hwnd, screen::REFRESH)?;
    assert!(ui(|s| s.screen.error.is_none()));
    send(hwnd, WM_KEYDOWN, 27, 0);
    assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
    println!("PASS hidden HWND, tray callback, focus/UIA, NativeEdit, Stages 1-4 (Profiles, Settings, Protection+Progress+Health, Routing+Conflicts, Traffic+Logs, Processes), themes, retry, DPI 96/120/144/192 and High Contrast");
    Ok(())
}

pub fn run() -> Result<()> {
    let output = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/isolated");
    fs::create_dir_all(&output).map_err(|e| e.to_string())?;
    let root = tempfile::Builder::new()
        .prefix("TunDeckProbe-")
        .tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target"))
        .map_err(|e| e.to_string())?;
    for key in ["LOCALAPPDATA", "APPDATA", "USERPROFILE", "TEMP", "TMP"] {
        std::env::set_var(key, root.path());
    }
    let desktop_name = windows::core::HSTRING::from(root.path().file_name().unwrap());
    unsafe {
        let job = check(CreateJobObjectW(None, PCWSTR::null()))?;
        check(AssignProcessToJobObject(job, GetCurrentProcess()))?;
        let desktop = check(CreateDesktopW(
            &desktop_name,
            PCWSTR::null(),
            None,
            Default::default(),
            DESKTOP_CREATEWINDOW.0
                | DESKTOP_CREATEMENU.0
                | DESKTOP_READOBJECTS.0
                | DESKTOP_WRITEOBJECTS.0
                | DESKTOP_ENUMERATE.0,
            None,
        ))?;
        let raw = desktop.0 as isize;
        let path = root.path().to_owned();
        let result = thread::spawn(move || -> Result<()> {
            check(SetThreadDesktop(HDESK(raw as _)))?;
            let current = check(GetThreadDesktop(GetCurrentThreadId()))?;
            let mut buffer = [0u16; 128];
            check(GetUserObjectInformationW(
                HANDLE(current.0),
                UOI_NAME,
                Some(buffer.as_mut_ptr().cast()),
                256,
                None,
            ))?;
            let actual =
                String::from_utf16_lossy(buffer.split(|&v| v == 0).next().unwrap_or_default());
            if actual != desktop_name.to_string_lossy() {
                return Err("Wrong desktop. Stopping before creating HWND.".into());
            }
            let hwnd = window::create(&path)?;
            let _ = ShowWindow(hwnd, SW_SHOW);
            let result = probe(hwnd, &path, &output);
            ui(|s| s.edits.clear());
            check(DestroyWindow(hwnd))?;
            CoUninitialize();
            result
        })
        .join()
        .map_err(|_| "Probe failed on hidden desktop.")?;
        check(CloseDesktop(desktop))?;
        result?;
        let mut stats = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        check(QueryInformationJobObject(
            Some(job),
            JobObjectBasicAccountingInformation,
            (&mut stats as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            std::mem::size_of_val(&stats) as u32,
            None,
        ))?;
        check(CloseHandle(job))?;
        assert_eq!(stats.TotalProcesses, 1);
        assert!(GetModuleHandleW(w!("WebView2Loader.dll")).is_err());
        println!(
            "pid={} total_job_processes={} children=0 WebView2Loader=false",
            std::process::id(),
            stats.TotalProcesses
        );
        Ok(())
    }
}
