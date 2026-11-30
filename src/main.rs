#![forbid(unsafe_code)]
//! sigma-pf — SigmaOS PF Firewall CLI
//! Declarative stateful packet filter backed by `sigmaos_pf_firewall`.
//! Rules persist as JSON under `$XDG_STATE_HOME/sigmaos/pf-firewall.json`.

use clap::{Parser, Subcommand};
use sigmaos_pf_firewall::{Action, Direction, FirewallPolicy, FirewallRule, Packet, Protocol};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::exit;

#[derive(Parser)]
#[command(
    name = "sigma-pf",
    about = "SigmaOS PF Firewall — declarative stateful packet filter"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List rules and active flow count
    List,
    /// Show policy summary and state path
    Status,
    /// Add a rule: sigma-pf add <id> <priority> <in|out> <tcp|udp|icmp> [port|-] <allow|drop> [--stateful]
    Add {
        id: String,
        priority: u16,
        direction: String,
        protocol: String,
        port: String,
        action: String,
        #[arg(long)]
        stateful: bool,
    },
    /// Remove a rule by id
    Remove { id: String },
    /// Evaluate a packet: sigma-pf test <in|out> <tcp|udp|icmp> <port> <flowkey>
    Test {
        direction: String,
        protocol: String,
        port: u16,
        flowkey: String,
    },
    /// Flush all stateful flows
    Flush,
}

fn state_path() -> PathBuf {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut p = env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            p.push(".local/state");
            p
        });
    base.join("sigmaos/pf-firewall.json")
}

fn load() -> FirewallPolicy {
    let mut policy = FirewallPolicy::new();
    if let Ok(text) = fs::read_to_string(state_path()) {
        if let Ok(rules) = serde_json::from_str::<Vec<FirewallRule>>(&text) {
            for rule in rules {
                let _ = policy.add_rule(rule);
            }
        }
    }
    policy
}

fn save(policy: &FirewallPolicy) -> Result<(), String> {
    let path = state_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(policy.rules()).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn parse_direction(s: &str) -> Result<Direction, String> {
    match s {
        "in" | "inbound" => Ok(Direction::Inbound),
        "out" | "outbound" => Ok(Direction::Outbound),
        other => Err(format!("invalid direction '{other}' (in|out)")),
    }
}

fn parse_protocol(s: &str) -> Result<Protocol, String> {
    match s {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        other => Err(format!("invalid protocol '{other}' (tcp|udp|icmp)")),
    }
}

fn parse_action(s: &str) -> Result<Action, String> {
    match s {
        "allow" => Ok(Action::Allow),
        "drop" => Ok(Action::Drop),
        other => Err(format!("invalid action '{other}' (allow|drop)")),
    }
}

fn dir_name(d: Direction) -> &'static str {
    match d {
        Direction::Inbound => "in",
        Direction::Outbound => "out",
    }
}

fn proto_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
    }
}

fn action_name(a: Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::Drop => "drop",
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let mut policy = load();
    match cli.cmd {
        Commands::List => {
            let rules = policy.rules();
            if rules.is_empty() {
                println!("no rules (default-deny inbound, allow-outbound)");
            } else {
                for r in rules {
                    println!(
                        "{}  pri={}  {} {} {} -> {}{}",
                        r.id,
                        r.priority,
                        dir_name(r.direction),
                        proto_name(r.protocol),
                        r.port.map(|p| p.to_string()).unwrap_or_else(|| "*".into()),
                        action_name(r.action),
                        if r.stateful { "  [stateful]" } else { "" }
                    );
                }
            }
            println!("active flows: {}", policy.active_flow_count());
        }
        Commands::Status => {
            println!("sigma-pf: stateful packet filter ready");
            println!("rules: {}", policy.rules().len());
            println!("active flows: {}", policy.active_flow_count());
            println!("state: {}", state_path().display());
        }
        Commands::Add {
            id,
            priority,
            direction,
            protocol,
            port,
            action,
            stateful,
        } => {
            let port_num = if port == "-" || port == "*" || port == "any" {
                None
            } else {
                Some(
                    port.parse::<u16>()
                        .map_err(|_| format!("invalid port '{port}'"))?,
                )
            };
            let rule = FirewallRule::new(
                id.clone(),
                priority,
                parse_direction(&direction)?,
                parse_protocol(&protocol)?,
                port_num,
                parse_action(&action)?,
                stateful,
            )
            .map_err(|e| e.to_string())?;
            policy.add_rule(rule).map_err(|e| e.to_string())?;
            save(&policy)?;
            println!("added rule {}", id);
        }
        Commands::Remove { id } => {
            policy.remove_rule(&id).map_err(|e| e.to_string())?;
            save(&policy)?;
            println!("removed rule {}", id);
        }
        Commands::Test {
            direction,
            protocol,
            port,
            flowkey,
        } => {
            let pkt = Packet {
                direction: parse_direction(&direction)?,
                protocol: parse_protocol(&protocol)?,
                port,
                flow_key: flowkey,
            };
            let verdict = policy.evaluate(&pkt);
            println!("{}", action_name(verdict));
        }
        Commands::Flush => {
            policy.clear_flows();
            println!("flushed stateful flows");
        }
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("sigma-pf: {e}");
            exit(1);
        }
    }
}
