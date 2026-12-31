#![cfg_attr(
    all(not(debug_assertions), feature = "live"),
    windows_subsystem = "windows"
)]

#[cfg(any(
    all(feature = "live", feature = "probe"),
    not(any(feature = "live", feature = "probe"))
))]
compile_error!("Choose exactly one host: live or --no-default-features --features probe");

mod eldis;
#[cfg(feature = "live")]
mod live;
mod screen;
mod window;
#[cfg(feature = "live")]
use tunnel_guard::native::view;
#[cfg(feature = "probe")]
mod probe;
#[cfg(feature = "probe")]
#[path = "../../src-tauri/src/native/view.rs"]
mod view;

type Result<T> = std::result::Result<T, String>;

#[cfg(feature = "live")]
fn main() {
    use windows::{
        core::{w, HSTRING},
        Win32::UI::WindowsAndMessaging::*,
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [worker, action] = args.as_slice() {
        if worker == "--core-worker" {
            std::process::exit(tunnel_guard::native::core_worker(action));
        }
    }
    if args != ["--live"] && args != ["--live", "--tray"] {
        eprintln!("Opt in with --live [--tray]. See docs/native.md.");
        std::process::exit(2);
    }
    if let Err(e) = live::run(args.len() == 2) {
        unsafe {
            MessageBoxW(
                None,
                &HSTRING::from(e),
                w!("TunDeck Native"),
                MB_OK | MB_ICONERROR,
            );
        }
        std::process::exit(1);
    }
}

#[cfg(feature = "probe")]
fn main() -> Result<()> {
    probe::run()
}
