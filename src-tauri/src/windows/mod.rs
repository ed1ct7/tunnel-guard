mod system;
mod wfp;
#[cfg(feature = "native")]
pub(crate) use system::installed_for_all_users;
pub(crate) use system::system_directory;
pub(crate) use wfp::group_network;

use crate::{
    core_rules::load_generated,
    progress::{parse_progress, Progress, ProgressStage, PROGRESS_FILE},
    settings::{client_path, load_settings, storage_path, CoreMode, ProtectionBackend},
    status::{core_routes_tunnel, now_ms, Action, GuardState, Status, StatusWarning},
    Result,
};
use std::{
    env,
    ffi::OsStr,
    fs, io,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            CreateMutexW, GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW,
            ReleaseMutex, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE,
            PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            PROCESS_TERMINATE,
        },
    },
    UI::{
        Shell::{
            IsUserAnAdmin, ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
            SHELLEXECUTEINFOW,
        },
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

static CHANGE: Mutex<()> = Mutex::new(());
const SCRIPT: &str = include_str!("firewall.ps1");
const PROGRESS_POLL: Duration = Duration::from_millis(250);
const LAST_ERROR_FILE: &str = "last-error.txt";

fn read_last_worker_error() -> Option<String> {
    let path = system::state_directory().ok()?.join(LAST_ERROR_FILE);
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.chars().take(400).collect())
}

fn clear_last_worker_error() {
    if let Ok(dir) = system::state_directory() {
        let _ = fs::remove_file(dir.join(LAST_ERROR_FILE));
    }
}

fn powershell(action: &str) -> Result<Output> {
    run_script(action, None, &[])
}

/// Variables the script may inherit. Everything else is dropped: the script
/// runs elevated, and the user's environment (including `HKCU\Environment`)
/// could otherwise redirect .NET profilers, PowerShell modules, `SystemRoot`
/// or the folders curl and PowerShell read their settings from.
fn inherited_variable(name: &str) -> bool {
    [
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "USERDOMAIN",
        "COMPUTERNAME",
        "PATHEXT",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
    ]
    .iter()
    .any(|known| known.eq_ignore_ascii_case(name))
}

fn run_script(action: &str, progress: Option<&Path>, extra: &[(&str, &OsStr)]) -> Result<Output> {
    let system_root = system::windows_directory()?;
    let system = system::system_directory()?;
    let shell = system.join("WindowsPowerShell").join("v1.0");
    let executable = shell.join("powershell.exe");
    let command = format!("& {{\n{SCRIPT}\n}} -Action $env:TUNNEL_GUARD_ACTION -SettingsPath $env:TUNNEL_GUARD_SETTINGS -StatePath $env:TUNNEL_GUARD_STATE -ProgressPath $env:TUNNEL_GUARD_PROGRESS");
    let mut process = Command::new(executable);
    process.env_clear();
    for (name, value) in env::vars_os() {
        if name.to_str().is_some_and(inherited_variable) {
            process.env(name, value);
        }
    }
    let path = env::join_paths([
        system.clone(),
        system_root.clone(),
        system.join("Wbem"),
        shell.clone(),
    ])
    .map_err(|error| error.to_string())?;
    let drive: PathBuf = system_root.components().take(1).collect();
    process
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .env("SystemRoot", &system_root)
        .env("windir", &system_root)
        .env("SystemDrive", drive)
        .env("ComSpec", system.join("cmd.exe"))
        // Only the built-in modules: a user-writable module path would let an
        // unelevated process plant NetTCPIP or NetSecurity for the worker.
        .env("PSModulePath", shell.join("Modules"))
        .env("PATH", path)
        .env("TUNNEL_GUARD_ACTION", action)
        .env(
            "TUNNEL_GUARD_SETTINGS",
            storage_path()?.join("settings.json"),
        )
        .env("TUNNEL_GUARD_STATE", system::state_directory()?);
    if let Some(path) = progress {
        process.env("TUNNEL_GUARD_PROGRESS", path);
    }
    for (key, value) in extra {
        process.env(key, value);
    }
    if matches!(action, "WfpEnable" | "WfpUpgrade" | "WfpDisable") {
        process.env(
            "TUNNEL_GUARD_WFP_WORKER",
            env::current_exe().map_err(|error| error.to_string())?,
        );
    }
    if matches!(
        action,
        "Rules" | "Targets" | "Preflight" | "Enable" | "WfpEnable" | "WfpUpgrade"
    ) {
        if let Some((port, secret)) = configured_controller() {
            process.env("TUNNEL_GUARD_CONTROLLER_PORT", port.to_string());
            if let Some(secret) = secret {
                process.env("TUNNEL_GUARD_CONTROLLER_SECRET", secret);
            }
        }
    }
    process
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| error.to_string())
}

fn configured_controller() -> Option<(u16, Option<String>)> {
    let settings = load_settings().ok()?;
    if settings.core_mode == CoreMode::ManagedMihomo {
        return Some((settings.controller_port, None));
    }
    let client = client_path(&settings).ok()?;
    let config = load_generated(client.parent()?, settings.proxy_port).ok()?;
    Some((config.controller_port()?, config.secret()))
}

fn group_policy_status() -> Result<Status> {
    let output = powershell("Status")?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "Не удалось прочитать фактический статус Windows.".into())
}

/// Whether the live Mihomo has left the routing the guard was verified with.
/// An unreachable controller is not reported: the adapter state covers it.
fn core_routing_changed(adapter: &str) -> bool {
    let Some((port, secret)) = configured_controller() else {
        return false;
    };
    crate::http::get_json(port, "/configs", secret.as_deref())
        .is_ok_and(|configs| !core_routes_tunnel(&configs, adapter))
}

pub fn status() -> Result<Status> {
    let mut status = group_policy_status()?;
    let settings = load_settings()?;
    let wfp = wfp::status(status.adapter_up.then_some(settings.adapter.as_str()))?;
    match (wfp.state, status.state) {
        (GuardState::Off, GuardState::On | GuardState::Partial | GuardState::LegacyActive) => {
            status.active_backend = Some(ProtectionBackend::GroupPolicy);
        }
        (GuardState::Off, _) => {}
        (state, GuardState::Off | GuardState::LegacyInactive) => {
            status.state = state;
            status.active_backend = Some(ProtectionBackend::Wfp);
            status.adapter_up &= wfp.tunnel_matches;
            if state == GuardState::On && wfp.foreign_hard_permit {
                status.warnings.push(StatusWarning::ForeignHardPermit);
            }
            if state == GuardState::On && wfp.outdated {
                status.warnings.push(StatusWarning::OutdatedPolicy);
            }
        }
        _ => {
            // Concurrent policies may override one another. Require recovery.
            status.state = GuardState::Partial;
        }
    }
    if status.state == GuardState::On
        && status.adapter_up
        && core_routing_changed(&settings.adapter)
    {
        status.warnings.insert(0, StatusWarning::CoreRouting);
    }
    Ok(status)
}

pub fn active_rules() -> Result<serde_json::Value> {
    read_controller("Rules")
}

pub fn targets() -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct Response {
        targets: Vec<String>,
    }
    serde_json::from_value::<Response>(read_controller("Targets")?)
        .map(|response| response.targets)
        .map_err(|_| "Не удалось прочитать список VPN-маршрутов.".into())
}

fn read_controller(action: &str) -> Result<serde_json::Value> {
    let output = powershell(action)?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "Не удалось прочитать список активных правил.".into())
}

/// Read-only system facts for the diagnosis (adapter, listeners, v2rayN).
/// `adapter` must already be validated (no wildcard characters).
pub fn diagnose_facts(
    adapter: Option<&str>,
    proxy_port: Option<u16>,
    controller_port: Option<u16>,
) -> Result<serde_json::Value> {
    let port = |port: Option<u16>| port.map(|port| port.to_string()).unwrap_or_default();
    let (proxy_port, controller_port) = (port(proxy_port), port(controller_port));
    let output = run_script(
        "Diagnose",
        None,
        &[
            (
                "TUNNEL_GUARD_DIAG_ADAPTER",
                OsStr::new(adapter.unwrap_or_default()),
            ),
            ("TUNNEL_GUARD_DIAG_PORT", OsStr::new(&proxy_port)),
            ("TUNNEL_GUARD_DIAG_CONTROLLER", OsStr::new(&controller_port)),
        ],
    )?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "Не удалось прочитать состояние системы.".into())
}

/// Full image paths of running processes named `image` (e.g. "v2rayN.exe").
/// `None` for a process whose path cannot be queried.
pub fn running_images(image: &str) -> Vec<Option<PathBuf>> {
    let mut found = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return found;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            let length = entry
                .szExeFile
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..length]);
            if name.eq_ignore_ascii_case(image) {
                found.push(process_path(entry.th32ProcessID));
            }
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    found
}

unsafe fn process_path(pid: u32) -> Option<PathBuf> {
    let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if process.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    let ok =
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut size);
    CloseHandle(process);
    (ok != 0).then(|| {
        use std::os::windows::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size as usize]))
    })
}

fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('/', "\\").to_lowercase()
}

pub(crate) fn same_image_path(a: &Path, b: &Path) -> bool {
    if normalize_win_path(a) == normalize_win_path(b) {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => normalize_win_path(&ca) == normalize_win_path(&cb),
        _ => false,
    }
}

pub(crate) fn process_image_path(pid: u32) -> Option<PathBuf> {
    unsafe { process_path(pid) }
}

/// PIDs of running processes whose full image path matches `target_exe`.
pub(crate) fn running_pids_for_image(target_exe: &Path) -> Vec<u32> {
    let Some(expected_name) = target_exe.file_name().and_then(OsStr::to_str) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return pids;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            let length = entry
                .szExeFile
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..length]);
            if name.eq_ignore_ascii_case(expected_name)
                && process_path(entry.th32ProcessID)
                    .is_some_and(|img| same_image_path(&img, target_exe))
            {
                pids.push(entry.th32ProcessID);
            }
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    pids
}

/// PIDs owning an IPv4 TCP listening socket on `127.0.0.1:<port>` or `0.0.0.0:<port>`.
pub(crate) fn loopback_tcp_listener_pids(port: u16) -> Vec<u32> {
    const AF_INET: u32 = 2;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let loopback = u32::from_ne_bytes([127, 0, 0, 1]);

    let mut size: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast()
        };
        let code = unsafe {
            GetExtendedTcpTable(ptr, &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
        };
        if code == 0 {
            ok = true;
            break;
        }
        if code == ERROR_INSUFFICIENT_BUFFER && size > 0 {
            buf.resize(size as usize, 0);
            continue;
        }
        return Vec::new();
    }
    if !ok || buf.len() < std::mem::size_of::<u32>() {
        return Vec::new();
    }

    let count = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let mut pids = Vec::new();
    for i in 0..count {
        let Some(offset) = i
            .checked_mul(row_size)
            .and_then(|n| rows_offset.checked_add(n))
        else {
            break;
        };
        if offset.saturating_add(row_size) > buf.len() {
            break;
        }
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<MIB_TCPROW_OWNER_PID>())
        };
        let local_port = u16::from_be(row.dwLocalPort as u16);
        if local_port == port
            && (row.dwLocalAddr == loopback || row.dwLocalAddr == 0)
            && row.dwOwningPid != 0
            && !pids.contains(&row.dwOwningPid)
        {
            pids.push(row.dwOwningPid);
        }
    }
    pids
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TerminateOutcome {
    Terminated,
    NotFound,
    AccessDenied,
    Failed,
}

/// Terminate `pid` and wait up to `wait` for the OS to finish tearing down the process.
pub(crate) fn terminate_process(pid: u32, wait: Duration) -> TerminateOutcome {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return match io::Error::last_os_error().raw_os_error() {
                Some(ERROR_INVALID_PARAMETER) => TerminateOutcome::NotFound,
                Some(ERROR_ACCESS_DENIED) => TerminateOutcome::AccessDenied,
                _ => TerminateOutcome::Failed,
            };
        }
        let terminated = TerminateProcess(handle, 0);
        if terminated == 0 {
            let err = io::Error::last_os_error().raw_os_error();
            let already_exited = WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
            CloseHandle(handle);
            if already_exited {
                return TerminateOutcome::Terminated;
            }
            return if err == Some(ERROR_ACCESS_DENIED) {
                TerminateOutcome::AccessDenied
            } else {
                TerminateOutcome::Failed
            };
        }
        let wait_ms = wait.as_millis().min(u32::MAX as u128) as u32;
        let waited = WaitForSingleObject(handle, wait_ms);
        CloseHandle(handle);
        if waited == WAIT_OBJECT_0 {
            TerminateOutcome::Terminated
        } else {
            TerminateOutcome::Failed
        }
    }
}

/// Entry point of the GUI's elevated `--firewall-worker`: like `worker`, and
/// additionally lets the script report stages to the progress file.
pub fn elevated_worker(args: &[String]) -> i32 {
    let progress = system::state_directory()
        .ok()
        .map(|dir| dir.join(PROGRESS_FILE));
    run_worker(args, progress.as_deref())
}

pub fn worker(args: &[String]) -> i32 {
    run_worker(args, None)
}

pub fn wfp_worker(args: &[String]) -> i32 {
    wfp::run(args)
}

struct PolicyLock(HANDLE);

impl PolicyLock {
    fn acquire() -> Option<Self> {
        let name = wide(OsStr::new("Global\\TunnelGuardFirewallPolicy"));
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        if matches!(
            unsafe { WaitForSingleObject(handle, 0) },
            WAIT_OBJECT_0 | WAIT_ABANDONED
        ) {
            return Some(Self(handle));
        }
        unsafe { CloseHandle(handle) };
        None
    }
}

impl Drop for PolicyLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

fn run_worker(args: &[String], progress: Option<&Path>) -> i32 {
    let [action] = args else { return 20 };
    if !matches!(action.as_str(), "Enable" | "Disable" | "CleanLegacy") {
        return 20;
    }
    if !is_admin() {
        return 22;
    }
    // The global mutex serialises workers. The per-user configuration lock
    // is not taken here: creating it would be an elevated write to a folder
    // the user controls.
    let Some(_policy_lock) = PolicyLock::acquire() else {
        return 28;
    };
    if system::secure_state_directory().is_err() {
        return 32;
    }
    clear_last_worker_error();
    let Ok(wfp) = wfp::status(None) else {
        return 31;
    };
    let action = match (action.as_str(), wfp.state) {
        ("Enable", GuardState::On) => match group_policy_status().map(|status| status.state) {
            // Enabling an outdated set replaces it in place, without a gap.
            Ok(GuardState::Off | GuardState::LegacyInactive) if wfp.outdated => "WfpUpgrade",
            Ok(GuardState::Off | GuardState::LegacyInactive) => return 0,
            _ => return 26,
        },
        ("Enable" | "CleanLegacy", GuardState::Partial | GuardState::On) => return 26,
        ("Disable", GuardState::Partial | GuardState::On) => "WfpDisable",
        ("Enable", _) => match load_settings() {
            Ok(settings) if settings.protection_backend == ProtectionBackend::Wfp => "WfpEnable",
            Ok(_) => "Enable",
            Err(_) => return 29,
        },
        (action, _) => action,
    };
    let Ok(output) = run_script(action, progress, &[]) else {
        return 21;
    };
    if output.status.success() {
        return 0;
    }
    failure_code(&output.stderr) as i32
}

fn failure_code(stderr: &[u8]) -> u32 {
    let message = String::from_utf8_lossy(stderr);
    match message
        .lines()
        .find_map(|line| line.trim().strip_prefix("TG_STAGE:"))
    {
        Some("ADMIN") => 22,
        Some("TUN") => 23,
        Some("CONFLICT") => 24,
        Some("VERIFY") => 25,
        Some("RESTORE") => 26,
        Some("SETTINGS") => 29,
        Some("POLICY") => 30,
        Some("WFP") => 31,
        _ => 27,
    }
}

pub(crate) type Report<'a> = &'a (dyn Fn(Progress) + Sync);

/// The worker's progress file for one operation. Best effort throughout:
/// nothing here can change the result of the operation.
struct ProgressFile {
    path: Option<PathBuf>,
    action: Action,
    since: u64,
}

impl ProgressFile {
    fn start(action: Action) -> Self {
        let file = Self {
            // Written by the elevated worker into the protected state folder;
            // the panel only reads it (removal there is best effort).
            path: system::state_directory()
                .ok()
                .map(|dir| dir.join(PROGRESS_FILE)),
            action,
            since: now_ms(),
        };
        file.remove();
        file
    }

    fn remove(&self) {
        if let Some(path) = &self.path {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(path.with_extension("json.tmp"));
        }
    }

    fn emit(&self, report: Report, stage: ProgressStage) {
        let progress = Progress {
            action: self.action,
            stage,
            at: now_ms(),
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| report(progress)));
    }

    fn poll(&self, report: Report, last: &mut Option<Progress>) {
        let Some(path) = &self.path else { return };
        let Ok(raw) = fs::read(path) else { return };
        if let Some(progress) = parse_progress(&raw, self.action, self.since) {
            if *last != Some(progress) {
                *last = Some(progress);
                report(progress);
            }
        }
    }

    /// Run `wait` on this thread while a watcher forwards new stages.
    fn watch<T>(&self, report: Report, wait: impl FnOnce() -> T) -> T {
        let stop = AtomicBool::new(false);
        let last = Mutex::new(None);
        let result = std::thread::scope(|scope| {
            let watcher = std::thread::Builder::new().spawn_scoped(scope, || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    while !stop.load(Ordering::SeqCst) {
                        if let Ok(mut last) = last.lock() {
                            self.poll(report, &mut last);
                        }
                        std::thread::sleep(PROGRESS_POLL);
                    }
                }));
            });
            let result = wait();
            stop.store(true, Ordering::SeqCst);
            if let Ok(watcher) = watcher {
                let _ = watcher.join();
            }
            result
        });
        // Catch the last stage written just before the worker exited.
        if let Ok(mut last) = last.lock() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.poll(report, &mut last)
            }));
        }
        result
    }
}

impl Drop for ProgressFile {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Run one protection change through UAC. `report` receives `guard-progress`
/// stages, ending with `done` or `failed` once the operation has started.
pub fn elevate(action: Action, parent: isize, report: Report) -> Result<()> {
    let _operation = CHANGE
        .try_lock()
        .map_err(|_| "Другая операция уже выполняется.")?;
    let progress = ProgressFile::start(action);
    let result = run_elevated(action, parent, report, &progress);
    progress.emit(
        report,
        if result.is_ok() {
            ProgressStage::Done
        } else {
            ProgressStage::Failed
        },
    );
    result
}

fn run_elevated(
    action: Action,
    parent: isize,
    report: Report,
    progress: &ProgressFile,
) -> Result<()> {
    if matches!(action, Action::Enable) {
        progress.emit(report, ProgressStage::Preflight);
        let check = powershell("Preflight")?;
        if !check.status.success() {
            return worker_result(failure_code(&check.stderr));
        }
    }
    progress.emit(report, ProgressStage::Elevate);
    let parameters = format!("--firewall-worker {}", action.name());
    let code = elevated_result(parent, &parameters, |process| {
        progress.watch(report, || unsafe { WaitForSingleObject(process, INFINITE) })
    })?;
    match worker_result(code) {
        Ok(()) => Ok(()),
        Err(base) => {
            if let Some(detail) = read_last_worker_error() {
                Err(format!("{base} ({detail})"))
            } else {
                Err(base)
            }
        }
    }
}

pub(crate) fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

pub(crate) fn is_installed_for_all_users() -> bool {
    if cfg!(debug_assertions) {
        return true;
    }
    env::current_exe()
        .map(|exe| system::installed_for_all_users(&exe))
        .unwrap_or(false)
}

pub(crate) fn elevate_core_worker(parent: isize, action: &str) -> Result<()> {
    let parameters = format!("--core-worker {action}");
    let code = elevated_result(parent, &parameters, |process| unsafe {
        WaitForSingleObject(process, INFINITE)
    })?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "Не удалось выполнить операцию ядра ({action}), код {code}."
        ))
    }
}

pub(crate) fn elevate_network_worker(
    parent: isize,
    id: &str,
    blocked: bool,
    fingerprint: Option<&str>,
) -> Result<()> {
    let parameters = if blocked {
        let fingerprint = fingerprint.ok_or("Отсутствует проверенный список путей группы.")?;
        format!("--process-network-worker block {id} {fingerprint}")
    } else {
        format!("--process-network-worker unblock {id}")
    };
    let code = elevated_result(parent, &parameters, |process| unsafe {
        WaitForSingleObject(process, INFINITE)
    })?;
    if code == 0 {
        Ok(())
    } else {
        Err(
            "Не удалось изменить доступ группы к сети. Проверь, что все указанные .exe существуют."
                .into(),
        )
    }
}

fn elevated_result(
    parent: isize,
    parameters: &str,
    wait: impl FnOnce(HANDLE) -> u32,
) -> Result<u32> {
    let current = env::current_exe().map_err(|error| error.to_string())?;
    if !cfg!(debug_assertions) && !system::installed_for_all_users(&current) {
        return Err("Эта копия Tunnel Guard лежит в папке пользователя, и запускать её с правами администратора небезопасно. Установи Tunnel Guard заново (установщик ставит его в Program Files) и удали старую копию.".into());
    }
    let executable = wide(current.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let parameters = wide(OsStr::new(parameters));
    let mut request = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        hwnd: parent as HWND,
        lpVerb: verb.as_ptr(),
        lpFile: executable.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    unsafe {
        if ShellExecuteExW(&mut request) == 0 || request.hProcess.is_null() {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(1223) {
                "Запрос администратора отменён. Правила остались прежними.".into()
            } else {
                format!("Windows не запустила запрос администратора. {error}")
            });
        }
        let process = request.hProcess;
        let wait = wait(process);
        let mut code = 0;
        let read = GetExitCodeProcess(request.hProcess, &mut code);
        CloseHandle(request.hProcess);
        if wait != 0 || read == 0 {
            return Err("Не удалось получить результат изменения правил.".into());
        }
        Ok(code)
    }
}

pub fn worker_result(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        22 => Err("Для изменения защиты запусти guardctl из консоли с правами администратора.".into()),
        23 => Err("Туннель VPN ещё не готов. Подключи VPN во вкладке «Подписки и серверы» (или включи Enable TUN в режиме Rule во внешнем клиенте) и повтори. Если ошибка осталась, проверь имя адаптера и порт во вкладке «Подключение».".into()),
        24 => Err("В локальной групповой политике уже есть исходящие правила. Существующая политика сохранена.".into()),
        25 => Err("Проверка связи не прошла. Проверь соединение через VPN и фактическое состояние защиты.".into()),
        26 => Err("Не удалось восстановить прежнюю политику. Проверь резервную копию правил.".into()),
        28 => Err("Tunnel Guard уже меняет настройки. Повтори после завершения операции.".into()),
        29 => Err("Проверь настройки ядра, имя TUN-адаптера и порт прокси во вкладке «Подключение».".into()),
        30 => Err("Windows не применила ожидаемую политику брандмауэра. Проверь фактический статус защиты в панели.".into()),
        31 => Err("Windows не подтвердила состояние фильтров WFP. Проверь фактический статус защиты в панели.".into()),
        32 => Err("Не удалось подготовить защищённую папку %ProgramData%\\TunnelGuard. Если её создал не администратор, удали её и повтори.".into()),
        _ => Err(format!("Windows не завершила изменение правил. Код {code}.")),
    }
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_script_inherits_only_harmless_variables() {
        for name in ["TEMP", "tmp", "UserProfile", "PATHEXT"] {
            assert!(inherited_variable(name), "{name}");
        }
        for name in [
            "SystemRoot",
            "windir",
            "PATH",
            "PSModulePath",
            "COR_PROFILER",
            "COR_ENABLE_PROFILING",
            "DOTNET_STARTUP_HOOKS",
            "APPDATA",
            "LOCALAPPDATA",
            "CURL_HOME",
            "HOME",
            "XDG_CONFIG_HOME",
            "TUNNEL_GUARD_CONTROLLER_SECRET",
            "TUNNEL_GUARD_WFP_CORE",
        ] {
            assert!(!inherited_variable(name), "{name}");
        }
    }

    #[test]
    fn failure_codes_follow_stage_marker() {
        assert_eq!(failure_code(b"TG_STAGE:TUN\r\nmessage"), 23);
        assert_eq!(failure_code(b"  TG_STAGE:POLICY  \n"), 30);
        assert_eq!(failure_code(b"no marker"), 27);
    }

    #[test]
    fn progress_file_watch_forwards_new_stages_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROGRESS_FILE);
        fs::write(&path, br#"{"action":"enable","stage":"tun","at":1}"#).unwrap();
        let file = ProgressFile {
            path: Some(path.clone()),
            action: Action::Enable,
            since: 0,
        };
        file.remove();
        assert!(!path.exists());
        let seen = Mutex::new(Vec::new());
        let report = |progress: Progress| seen.lock().unwrap().push(progress.stage);
        let value = file.watch(&report, || {
            for stage in ["settings", "tun", "tun", "apply"] {
                let json = format!(
                    r#"{{"action":"enable","stage":"{stage}","at":{}}}"#,
                    if stage == "apply" {
                        3
                    } else if stage == "tun" {
                        2
                    } else {
                        1
                    }
                );
                fs::write(&path, json).unwrap();
                std::thread::sleep(PROGRESS_POLL * 2);
            }
            // other action / garbage are ignored
            fs::write(&path, br#"{"action":"disable","stage":"restore","at":9}"#).unwrap();
            std::thread::sleep(PROGRESS_POLL * 2);
            7
        });
        assert_eq!(value, 7);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                ProgressStage::Settings,
                ProgressStage::Tun,
                ProgressStage::Apply
            ]
        );
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn watch_without_path_just_waits() {
        let file = ProgressFile {
            path: None,
            action: Action::Disable,
            since: 0,
        };
        let report = |_: Progress| panic!("no events expected");
        assert_eq!(file.watch(&report, || 5), 5);
    }

    #[test]
    fn same_image_path_handles_case_slashes_and_verbatim_prefix() {
        assert!(same_image_path(
            Path::new(r"C:\Users\Admin\AppData\Local\TunnelGuard\core\mihomo.exe"),
            Path::new(r"\\?\c:/users/admin/appdata/local/tunnelguard/core/MIHOMO.EXE"),
        ));
        assert!(!same_image_path(
            Path::new(r"C:\Users\Admin\AppData\Local\TunnelGuard\core\mihomo.exe"),
            Path::new(r"C:\Tools\v2rayN\bin\mihomo\mihomo.exe"),
        ));
    }
}
