use crate::{
    core_rules,
    diagnose::diagnose,
    health, managed_core, mcp, profiles,
    rules::{config_snapshot, edit_rules, load_rules, upsert_rule, ConfigSnapshot, DIRECT_DEFAULT},
    settings::{
        edit_settings, load_settings, open_client, CoreLogLevel, CoreMode, DnsMode,
        ProtectionBackend,
    },
    status::{
        active_rules, apply_protection_headless, read_status, read_vpn_targets, Action, GuardState,
    },
    traffic, updater, Result,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "guardctl",
    version,
    about = "Local, JSON command interface for Tunnel Guard"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the current firewall and TUN state.
    Status,
    /// Export the settings and saved bypass rules as one JSON object.
    Config,
    /// Read or update the v2rayN connection settings.
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    /// Read or update saved bypass rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Modify the Windows kill switch from an administrator console.
    Protection {
        #[command(subcommand)]
        command: ProtectionCommand,
    },
    /// Configure, inspect or stop a group of local processes.
    Processes {
        #[command(subcommand)]
        command: ProcessCommand,
    },
    /// Start the configured v2rayN executable.
    StartClient,
    /// Read-only readiness check of v2rayN, Mihomo and the TUN adapter.
    Doctor,
    /// Compare or push the saved bypass rules to the running Mihomo.
    Core {
        #[command(subcommand)]
        command: CoreCommand,
    },
    /// Manage VPN subscriptions and proxy nodes in Tunnel Guard.
    Profiles {
        #[command(subcommand)]
        command: ProfilesCommand,
    },
    /// Live connections, direct-exit count, and core error logs.
    Traffic,
    /// Run a real-world VPN connectivity, service reachability, and leak check.
    Health {
        #[arg(long)]
        speed: bool,
    },
    /// Change Mihomo log level on the fly or clear core.log.
    Log {
        #[arg(long, value_enum)]
        level: Option<CoreLogLevel>,
        #[arg(long)]
        clear: bool,
    },
    /// Run the Model Context Protocol (MCP) stdio JSON-RPC server for AI agents.
    Mcp,
    /// Check GitHub Releases for a newer TunDeck version.
    UpdateCheck,
}

#[derive(Subcommand)]
enum ProfilesCommand {
    List,
    ImportV2raytun,
    ImportFile { file: PathBuf },
}

#[derive(Subcommand)]
enum CoreCommand {
    /// Whether the running Mihomo uses the saved bypass rules (read-only).
    State,
    /// Load the saved bypass rules into the running Mihomo (no restart).
    Reload,
    /// Copy mihomo.exe and wintun.dll into Tunnel Guard's core directory.
    Provision {
        #[arg(long)]
        source: Option<String>,
    },
    /// Generate and write runtime/config.yaml for the managed core.
    BuildConfig,
    /// Import prepend-rules, route-exclude-address, tun stack, and custom YAML profiles from v2rayN's Mixin.yaml.
    ImportMixin {
        #[arg(long)]
        path: Option<String>,
    },
}

#[derive(Subcommand)]
enum SettingsCommand {
    Get,
    Set {
        #[arg(long)]
        client_path: Option<String>,
        #[arg(long)]
        adapter: Option<String>,
        #[arg(long)]
        proxy_port: Option<u16>,
        #[arg(long, value_enum)]
        protection_backend: Option<ProtectionBackend>,
        #[arg(long, value_enum)]
        core_mode: Option<CoreMode>,
        #[arg(long)]
        core_path: Option<String>,
        #[arg(long)]
        controller_port: Option<u16>,
        #[arg(long, value_enum)]
        dns_mode: Option<DnsMode>,
        #[arg(long)]
        bypass_ru: Option<bool>,
        #[arg(long)]
        bypass_lan: Option<bool>,
    },
}

#[derive(Subcommand)]
enum ProcessCommand {
    List,
    Set {
        #[arg(long)]
        file: PathBuf,
        /// JSON output of "guardctl processes list" before the edit.
        #[arg(long)]
        expected: PathBuf,
    },
    Preview {
        group: String,
    },
    Stop {
        group: String,
        #[arg(long, required = true)]
        confirm: bool,
    },
    /// View or change the WFP network block for a process group.
    Network {
        group: String,
        #[arg(value_enum, default_value_t = GroupNetworkAction::Status)]
        action: GroupNetworkAction,
        /// Confirm applying a persistent network block.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum GroupNetworkAction {
    Status,
    Block,
    Unblock,
}

#[derive(Subcommand)]
enum RulesCommand {
    List,
    /// Read the rules actually loaded by the running Mihomo controller.
    Active,
    /// List available non-direct destinations in Mihomo.
    Targets,
    /// Set the route for traffic outside the explicit rules.
    Mode {
        #[arg(value_enum)]
        value: RoutingMode,
    },
    Add {
        #[command(flatten)]
        rule: Rule,
        /// Use DIRECT or the name shown by "rules targets".
        #[arg(long, default_value = "DIRECT")]
        via: String,
    },
    Remove(Rule),
    /// Replace the saved list from a JSON array of rule strings.
    Replace {
        #[arg(long)]
        file: PathBuf,
        /// JSON output of "guardctl config" before the edit.
        #[arg(long)]
        expected: PathBuf,
    },
}

#[derive(Clone, ValueEnum)]
enum RoutingMode {
    Profile,
    VpnOnly,
}

#[derive(Args)]
struct Rule {
    #[arg(value_enum)]
    kind: RuleKind,
    value: String,
}

#[derive(Clone, ValueEnum)]
enum RuleKind {
    Domain,
    ProcessName,
    ProcessPath,
}

impl Rule {
    fn prefix(&self) -> String {
        let kind = match self.kind {
            RuleKind::Domain => "DOMAIN-SUFFIX",
            RuleKind::ProcessName => "PROCESS-NAME",
            RuleKind::ProcessPath => "PROCESS-PATH",
        };
        format!("{kind},{},", self.value.trim())
    }
}

#[derive(Subcommand)]
enum ProtectionCommand {
    Enable,
    Disable {
        /// Acknowledge that direct internet access can resume after disabling.
        #[arg(long, required = true)]
        confirm: bool,
    },
    CleanLegacy,
    /// Exit code 3 while Tunnel Guard's filters or policy are in force (used by
    /// the uninstaller), 0 when nothing of it blocks traffic.
    Active,
}

/// Exit code of "protection active" when the guard is in force.
const PROTECTION_ACTIVE: i32 = 3;

fn json_file<T: serde::de::DeserializeOwned>(path: PathBuf) -> Result<T> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    serde_json::from_slice(body).map_err(|_| "Проверь формат входного файла JSON UTF-8.".into())
}

fn execute(command: Command) -> Result<Value> {
    match command {
        Command::Status => Ok(json!({ "status": read_status()? })),
        Command::Config => Ok(json!({ "config": config_snapshot()? })),
        Command::Settings { command } => {
            let settings = match command {
                SettingsCommand::Get => load_settings()?,
                SettingsCommand::Set {
                    client_path,
                    adapter,
                    proxy_port,
                    protection_backend,
                    core_mode,
                    core_path,
                    controller_port,
                    dns_mode,
                    bypass_ru,
                    bypass_lan,
                } => {
                    if client_path.is_none()
                        && adapter.is_none()
                        && proxy_port.is_none()
                        && protection_backend.is_none()
                        && core_mode.is_none()
                        && core_path.is_none()
                        && controller_port.is_none()
                        && dns_mode.is_none()
                        && bypass_ru.is_none()
                        && bypass_lan.is_none()
                    {
                        return Err("Укажи хотя бы одну настройку.".into());
                    }
                    edit_settings(None, |mut current| {
                        if let Some(value) = client_path {
                            current.client_path = value;
                        }
                        if let Some(value) = adapter {
                            current.adapter = value;
                        }
                        if let Some(value) = proxy_port {
                            current.proxy_port = value;
                        }
                        if let Some(value) = protection_backend {
                            current.protection_backend = value;
                        }
                        if let Some(value) = core_mode {
                            current.core_mode = value;
                        }
                        if let Some(value) = core_path {
                            current.core_path = value;
                        }
                        if let Some(value) = controller_port {
                            current.controller_port = value;
                        }
                        if let Some(value) = dns_mode {
                            current.dns_mode = value;
                        }
                        if let Some(value) = bypass_ru {
                            current.bypass_ru_direct = value;
                        }
                        if let Some(value) = bypass_lan {
                            current.bypass_lan_direct = value;
                        }
                        current
                    })?
                }
            };
            Ok(json!({ "settings": settings }))
        }
        Command::Rules { command } => {
            let rules = match command {
                RulesCommand::List => load_rules()?,
                RulesCommand::Active => return active_rules(),
                RulesCommand::Targets => return Ok(json!({ "targets": read_vpn_targets()? })),
                RulesCommand::Mode { value } => edit_rules(None, None, |mut rules| {
                    rules.retain(|rule| rule != DIRECT_DEFAULT);
                    if matches!(value, RoutingMode::VpnOnly) {
                        rules.push(DIRECT_DEFAULT.into());
                    }
                    rules
                })?,
                RulesCommand::Add { rule, via } => {
                    let entry = format!("{}{via}", rule.prefix());
                    edit_rules(None, None, |rules| upsert_rule(rules, entry))?
                }
                RulesCommand::Remove(rule) => edit_rules(None, None, |mut rules| {
                    let prefix = rule.prefix();
                    rules.retain(|rule| !rule.starts_with(&prefix));
                    rules
                })?,
                RulesCommand::Replace { file, expected } => {
                    #[derive(serde::Deserialize)]
                    struct Expected {
                        config: ConfigSnapshot,
                    }
                    let next = json_file(file)?;
                    let expected: Expected = json_file(expected)?;
                    let old = expected
                        .config
                        .rules
                        .ok_or("В исходном снимке нет списка правил.")?;
                    edit_rules(Some(expected.config.settings), Some(old), |_| next)?
                }
            };
            let mode = if rules.last().is_some_and(|rule| rule == DIRECT_DEFAULT) {
                "vpn-only"
            } else {
                "profile"
            };
            Ok(json!({ "rules": rules, "mode": mode }))
        }
        Command::Protection { command } => {
            let action = match command {
                ProtectionCommand::Enable => Action::Enable,
                ProtectionCommand::Disable { confirm: true } => Action::Disable,
                ProtectionCommand::Disable { confirm: false } => {
                    return Err("Требуется --confirm.".into())
                }
                ProtectionCommand::CleanLegacy => Action::CleanLegacy,
                ProtectionCommand::Active => {
                    let status = read_status()?;
                    let active = matches!(status.state, GuardState::On | GuardState::Partial);
                    return Ok(json!({ "status": status, "protection_active": active }));
                }
            };
            Ok(json!({ "status": apply_protection_headless(action)? }))
        }
        Command::Processes { command } => {
            use crate::process_groups::{
                execute, load_process_groups, save_process_groups, Groups,
            };
            match command {
                ProcessCommand::List => Ok(json!({ "config": load_process_groups()? })),
                ProcessCommand::Set { file, expected } => {
                    #[derive(serde::Deserialize)]
                    struct Expected {
                        config: Groups,
                    }
                    let replacement: Groups = json_file(file)?;
                    let expected: Expected = json_file(expected)?;
                    save_process_groups(replacement.clone(), expected.config)?;
                    Ok(json!({ "config": replacement }))
                }
                ProcessCommand::Preview { group } => {
                    Ok(json!({ "result": execute(&group, false)? }))
                }
                ProcessCommand::Stop {
                    group,
                    confirm: true,
                } => {
                    let result = execute(&group, true)?;
                    if result.get("complete").and_then(Value::as_bool) != Some(true) {
                        return Ok(json!({ "result": result, "partial": true }));
                    }
                    Ok(json!({ "result": result }))
                }
                ProcessCommand::Stop { confirm: false, .. } => Err("Требуется --confirm.".into()),
                ProcessCommand::Network {
                    group,
                    action,
                    confirm,
                } => {
                    let blocked = match action {
                        GroupNetworkAction::Status => None,
                        GroupNetworkAction::Block if confirm => Some(true),
                        GroupNetworkAction::Block => return Err("Требуется --confirm.".into()),
                        GroupNetworkAction::Unblock => Some(false),
                    };
                    Ok(json!({"state": crate::process_groups::network_access(&group, blocked)?}))
                }
            }
        }
        Command::StartClient => {
            open_client()?;
            Ok(json!({ "started": true }))
        }
        Command::Doctor => Ok(json!({ "diagnosis": diagnose()? })),
        Command::Core { command } => match command {
            CoreCommand::State => Ok(json!({ "core_rules": core_rules::state()? })),
            CoreCommand::Reload => Ok(json!({ "core_rules": core_rules::reload()? })),
            CoreCommand::Provision { source } => {
                Ok(json!({ "provision": managed_core::provision_core(source.as_deref())? }))
            }
            CoreCommand::BuildConfig => {
                let (path, _) = managed_core::write_runtime_config()?;
                Ok(json!({ "config_path": path.to_string_lossy() }))
            }
            CoreCommand::ImportMixin { path } => {
                Ok(json!({ "mixin_import": managed_core::import_v2rayn_mixin(path.as_deref())? }))
            }
        },
        Command::Profiles { command } => match command {
            ProfilesCommand::List => Ok(json!({ "profiles": profiles::load_view()? })),
            ProfilesCommand::ImportV2raytun => {
                let (view, report) = profiles::import_from_v2raytun()?;
                Ok(
                    json!({ "report": report, "node_count": view.nodes.len(), "sub_count": view.subscriptions.len() }),
                )
            }
            ProfilesCommand::ImportFile { file } => {
                let text = fs::read_to_string(&file).map_err(|e| e.to_string())?;
                let (view, report) = profiles::import_text(&text)?;
                Ok(json!({ "report": report, "node_count": view.nodes.len() }))
            }
        },
        Command::Traffic => Ok(json!({ "traffic": traffic::snapshot()? })),
        Command::Health { speed } => Ok(json!({ "health": health::run_health_check(speed)? })),
        Command::Log { level, clear } => {
            if let Some(lvl) = level {
                managed_core::set_log_level(lvl)?;
            }
            if clear {
                managed_core::clear_log()?;
            }
            Ok(json!({ "log_level": load_settings()?.log_level }))
        }
        Command::Mcp => unreachable!("handled before execute"),
        Command::UpdateCheck => Ok(json!({ "update": updater::check_update()? })),
    }
}

pub fn run() -> i32 {
    let parsed = Cli::parse();
    if matches!(parsed.command, Command::Mcp) {
        return mcp::run_stdio();
    }
    match execute(parsed.command) {
        Ok(mut data) => {
            let complete = data.get("partial").and_then(Value::as_bool) != Some(true);
            data["ok"] = Value::Bool(complete);
            println!("{data}");
            if data.get("protection_active").and_then(Value::as_bool) == Some(true) {
                PROTECTION_ACTIVE
            } else if complete {
                0
            } else {
                2
            }
        }
        Err(error) => {
            println!("{}", json!({ "ok": false, "error": error }));
            1
        }
    }
}
