//! Offline host. The feature excludes the services, Explorer tray and native mutex.
//! Only the UI thread after SetThreadDesktop can create the window.
use crate::{
    eldis::{self, Source, Themes},
    screen,
    view::{Connection, Indicator, Job, Managed, Report, Server},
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

fn sample() -> Connection {
    let servers = vec![
        Server {
            id: "one".into(),
            name: "Хельсинки · Север".into(),
        },
        Server {
            id: "two".into(),
            name: "Нидерланды · Амстердам".into(),
        },
    ];
    Connection {
        indicator: Indicator::Off,
        adapter_up: false,
        guard: "Защита выключена".into(),
        warning: None,
        parameters: "TunnelGuard-TUN · прокси 17890 · API 19090 · mixed · DoH".into(),
        managed: Some(Managed {
            running: false,
            installed: true,
            trusted: true,
            active: None,
            selected: Some(servers[0].clone()),
            servers,
            invalid: 0,
            last_error: None,
        }),
    }
}
pub fn execute(job: Job) -> Result<Report> {
    let mut data = sample();
    match job {
        Job::Refresh | Job::Stop => (),
        Job::Start(server) => {
            data.indicator = Indicator::On;
            data.adapter_up = true;
            data.guard = "Защита включена · WFP".into();
            let core = data.managed.as_mut().unwrap();
            core.running = true;
            core.active = Some(server.name);
        }
        Job::Select(server) => data.managed.as_mut().unwrap().selected = Some(server),
        Job::Diagnose => {
            return Ok(Report::Details(vec![(
                "Адаптер".into(),
                "Изолированные тестовые данные".into(),
                "В порядке".into(),
            )]))
        }
        Job::Routes => return Ok(Report::Details(Vec::new())),
        Job::Traffic => return Err("Контроллер недоступен. Проверьте подключение.".into()),
    }
    Ok(Report::Connection(data))
}
pub fn import() {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    with(|s| s.apply(Source::File(&root.join("test.json"))));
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
fn click(hwnd: HWND, id: u32) -> Result<()> {
    let packed = ui(|s| {
        let target = Target {
            id,
            part: Part::Value,
        };
        let frame = s.frame.as_ref().unwrap();
        let r = frame.placement(target).unwrap().visible;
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
        right: 16 + scale_px(if value == 144 { 394. } else { 560. }, value),
        bottom: 16 + scale_px(if value == 144 { 686. } else { 540. }, value),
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
    let mut reopen = Vec::new();
    for _ in 0..21 {
        send(hwnd, WM_CLOSE, 0, 0);
        assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
        assert!(ui(|s| s.renderer.is_none()));
        let before = ui(|s| s.paint_count);
        let start = Instant::now();
        send(hwnd, window::TRAY, 1, WM_LBUTTONUP as isize);
        assert!(unsafe { IsWindowVisible(hwnd) }.as_bool());
        // Window::reveal calls UpdateWindow synchronously.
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
    println!("private_ws_hidden_bytes={hidden_ws} private_ws_open_bytes={open_ws} reopen_n={} median_ms={:.3} p95_ms={:.3}",reopen.len(),reopen[10],reopen[19]);
    send(hwnd, window::OPEN, 0, 0);
    wait(hwnd)?;
    capture(hwnd, output, "connection")?;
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
        screen::Page::Confirm(Job::Select(_))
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
        Some(sample().managed.unwrap().servers[1].clone())
    );
    click(hwnd, screen::TOGGLE)?;
    send(hwnd, WM_KEYDOWN, 27, 0);
    wait(hwnd)?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::TOGGLE));
    click(hwnd, screen::TOGGLE)?;
    click(hwnd, screen::CONFIRM)?;
    assert!(ui(|s| s.screen.data.as_ref().unwrap().adapter_up));
    click(hwnd, screen::TOGGLE)?;
    click(hwnd, screen::CONFIRM)?;
    assert!(!ui(|s| s.screen.data.as_ref().unwrap().adapter_up));
    for id in [screen::DIAGNOSE, screen::TRAFFIC, screen::ROUTES] {
        click(hwnd, id)?;
        assert_eq!(ui(|s| s.screen.error.is_some()), id == screen::TRAFFIC);
        click(hwnd, screen::BACK)?;
    }
    click(hwnd, screen::THEMES)?;
    fs::create_dir(root.join("wskit")).map_err(|e| e.to_string())?;
    let example = include_str!("eldis/appearance.json");
    fs::write(root.join("wskit/appearance.json"), example).map_err(|e| e.to_string())?;
    click(hwnd, screen::SHARED)?;
    assert_eq!(
        ui(|s| s.themes.current),
        wskit_design::Appearance::default()
    );
    let edited=example.replace("\"normal\"","\"compact\"").replace("\"glass\"","\"porcelain\"").replace("\"blur\": 28",
        r##""blur": 0, "paletteOverrides":{"accent":"#2456B2","onAccent":"#FFFFFF","surfaceActive":"#CFDFF7"}"##);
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
    capture(hwnd, output, "invalid-import")?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::IMPORT));
    click(hwnd, screen::RESET)?;
    assert_eq!(ui(|s| s.form.focus()), Some(screen::RESET));
    assert_eq!(
        ui(|s| s.themes.current),
        wskit_design::Appearance::default()
    );
    click(hwnd, screen::BACK)?;
    let mut external = sample();
    external.managed = None;
    external.adapter_up = true;
    external.indicator = Indicator::Warning;
    external.guard = "Защита действует частично".into();
    external.warning = Some("Проверьте правила защиты в основном клиенте.".into());
    external.parameters = "Mihomo · прокси 10808".into();
    ui(|s| {
        s.screen.complete(Ok(Report::Connection(external)));
        s.rebuild();
    });
    dpi(hwnd, 144)?;
    assert!(ui(|s| s.form.row(screen::TOGGLE).is_none()));
    capture(hwnd, output, "external")?;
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
    println!("PASS hidden HWND, tray callback, focus/UIA, input, guards, reports, themes, retry, DPI 96/120/144/192 and injected system colors");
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
