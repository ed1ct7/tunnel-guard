#[cfg(feature = "desktop")]
mod app;
mod cli;
#[cfg(feature = "desktop")]
mod commands;
mod core_rules;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod detect;
mod diagnose;
mod health;
mod history;
mod http;
mod managed_core;
mod mcp;
#[cfg(feature = "desktop")]
mod monitor;
#[cfg(all(windows, feature = "native"))]
pub mod native;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod process_groups;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod profiles;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod progress;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod rules;
mod settings;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod status;
#[cfg(test)]
mod test_support;
mod traffic;
#[cfg(feature = "desktop")]
mod tray;
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod updater;
#[cfg(windows)]
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
mod windows;

pub(crate) type Result<T> = std::result::Result<T, String>;

#[cfg(feature = "desktop")]
pub fn run() {
    if let Some(code) = app::worker_exit_code() {
        std::process::exit(code);
    }
    app::run();
}

pub fn run_cli() -> i32 {
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--wfp-worker") {
            return windows::wfp_worker(&args[2..]);
        }
    }
    cli::run()
}
