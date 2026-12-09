use anyhow::{bail, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use mcplock::audit::AuditLog;
use mcplock::config::{LockMode, PolicyConfig};
use mcplock::demo::run_demo;
use mcplock::http_proxy::run_http_proxy;
use mcplock::proxy::run_stdio_proxy;
use mcplock::redteam::{print_redteam_report, run_redteam};
use mcplock::taint::FirewallEngine;

const EXAMPLE_POLICY: &str = include_str!("../mcplock.example.yaml");

#[derive(Parser)]
#[command(
    name = "mcplock",
    version,
    about = "Deterministic security firewall, tool-pinning lockfile, and cross-tool taint tracker for MCP servers."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Wrap any stdio MCP server transparently with mcplock security enforcement
    Wrap {
        /// Path to mcplock.yaml policy file (uses secure defaults if omitted or absent)
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Logical server name used as the key in mcp-lock.json
        #[arg(long, default_value = "default")]
        server: String,

        /// Override lockfile path (defaults to policy's lockfile or mcp-lock.json)
        #[arg(long)]
        lockfile: Option<PathBuf>,

        /// Override lock mode: tofu | strict | warn
        #[arg(long)]
        lock_mode: Option<String>,

        /// Override SQLite audit DB path
        #[arg(long)]
        audit_db: Option<PathBuf>,

        /// Wrapped MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Run a Streamable HTTP / JSON-RPC MCP security reverse proxy in front of a remote MCP server
    Http {
        /// Local listen address (host:port)
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,

        /// Upstream remote MCP HTTP endpoint URL
        #[arg(long)]
        upstream: String,

        /// Path to mcplock.yaml policy file (uses secure defaults if omitted or absent)
        #[arg(long)]
        policy: Option<PathBuf>,

        /// Logical server name used as the key in mcp-lock.json
        #[arg(long, default_value = "remote-mcp")]
        server: String,

        /// Override lockfile path
        #[arg(long)]
        lockfile: Option<PathBuf>,

        /// Override lock mode: tofu | strict | warn
        #[arg(long)]
        lock_mode: Option<String>,

        /// Override SQLite audit DB path
        #[arg(long)]
        audit_db: Option<PathBuf>,
    },

    /// Write a starter mcplock.yaml policy file in the current directory
    Init {
        /// Output path for the policy file
        #[arg(long, default_value = "mcplock.yaml")]
        out: PathBuf,

        /// Overwrite existing policy file
        #[arg(long)]
        force: bool,
    },

    /// Run 15 offline MCP red-team attack scenarios against your policy (exits 1 on any bypass)
    Redteam {
        /// Path to mcplock.yaml policy file (uses secure defaults if omitted)
        #[arg(long)]
        policy: Option<PathBuf>,
    },

    /// Show recent forensic audit events from SQLite
    Logs {
        /// Path to SQLite audit DB
        #[arg(long, default_value = "mcplock-audit.sqlite")]
        audit_db: PathBuf,

        /// Number of recent events to display
        #[arg(long, default_value_t = 25)]
        limit: usize,

        /// Show only blocked events
        #[arg(long)]
        blocked: bool,
    },

    /// Show aggregate security stats and average enforcement latency from SQLite
    Stats {
        /// Path to SQLite audit DB
        #[arg(long, default_value = "mcplock-audit.sqlite")]
        audit_db: PathBuf,
    },

    /// Run a self-contained 3-attack live demo (rug-pull, prompt injection, tainted exfil)
    Demo,
}

fn parse_lock_mode(s: &str) -> Result<LockMode> {
    match s.to_lowercase().as_str() {
        "tofu" => Ok(LockMode::Tofu),
        "strict" => Ok(LockMode::Strict),
        "warn" => Ok(LockMode::Warn),
        other => bail!(
            "invalid --lock-mode '{}': expected tofu | strict | warn",
            other
        ),
    }
}

fn load_policy_with_overrides(
    policy: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    lock_mode: Option<String>,
    audit_db: Option<PathBuf>,
) -> Result<PolicyConfig> {
    let mut cfg = match policy {
        Some(ref p) => PolicyConfig::load(p)?,
        None => {
            let default_path = PathBuf::from("mcplock.yaml");
            if default_path.exists() {
                PolicyConfig::load(&default_path)?
            } else {
                PolicyConfig::default()
            }
        }
    };
    if let Some(lf) = lockfile {
        cfg.lockfile = lf;
    }
    if let Some(ref mode_str) = lock_mode {
        cfg.lock_mode = parse_lock_mode(mode_str)?;
    }
    if let Some(db) = audit_db {
        cfg.audit_db = db;
    }
    Ok(cfg)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { out, force } => {
            if out.exists() && !force {
                bail!(
                    "{} already exists (pass --force to overwrite)",
                    out.display()
                );
            }
            std::fs::write(&out, EXAMPLE_POLICY)?;
            println!("Wrote default mcplock policy to {}", out.display());
            println!(
                "Next: mcplock wrap --policy {} -- <your-mcp-server-cmd>",
                out.display()
            );
        }

        Commands::Wrap {
            policy,
            server,
            lockfile,
            lock_mode,
            audit_db,
            command,
        } => {
            let cfg = load_policy_with_overrides(policy, lockfile, lock_mode, audit_db)?;
            let audit = AuditLog::open(&cfg.audit_db)?;
            let session_id = format!("sess-{}", Utc::now().timestamp_millis());
            let engine = FirewallEngine::new(session_id, server, cfg, Some(audit))?;
            let exit_code = run_stdio_proxy(engine, &command)?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }

        Commands::Http {
            listen,
            upstream,
            policy,
            server,
            lockfile,
            lock_mode,
            audit_db,
        } => {
            let cfg = load_policy_with_overrides(policy, lockfile, lock_mode, audit_db)?;
            let audit = AuditLog::open(&cfg.audit_db)?;
            let session_id = format!("http-{}", Utc::now().timestamp_millis());
            let engine = FirewallEngine::new(session_id, server, cfg, Some(audit))?;
            run_http_proxy(engine, &listen, &upstream)?;
        }

        Commands::Redteam { policy } => {
            let cfg = match policy {
                Some(ref p) => PolicyConfig::load(p)?,
                None => PolicyConfig::default(),
            };
            let report = run_redteam(&cfg)?;
            print_redteam_report(&report);
            if !report.all_passed() {
                std::process::exit(1);
            }
        }

        Commands::Logs {
            audit_db,
            limit,
            blocked,
        } => {
            let audit = AuditLog::open(&audit_db)?;
            let rows = audit.recent(limit, blocked)?;
            if rows.is_empty() {
                println!("No audit events recorded in {}.", audit_db.display());
                return Ok(());
            }
            println!(
                "{:<4} {:<20} {:<7} {:<7} {:<16} {:<8} {}",
                "ID", "TIMESTAMP", "VERDICT", "TAINT", "TOOL", "LAT(us)", "REASON"
            );
            println!("{}", "-".repeat(92));
            for r in rows {
                let ts_short = r.ts.get(..19).unwrap_or(&r.ts);
                println!(
                    "{:<4} {:<20} {:<7} {:<7} {:<16} {:<8} {}",
                    r.id,
                    ts_short,
                    r.verdict,
                    if r.tainted { "YES" } else { "no" },
                    r.tool_name.as_deref().unwrap_or("-"),
                    r.latency_us,
                    r.reason.as_deref().unwrap_or("")
                );
            }
        }

        Commands::Stats { audit_db } => {
            let audit = AuditLog::open(&audit_db)?;
            let s = audit.stats()?;
            println!("mcplock Forensic Audit Summary ({})", audit_db.display());
            println!("  Total events : {}", s.total_events);
            println!("  Allowed      : {}", s.allowed);
            println!("  Blocked      : {}", s.blocked);
            println!("  Redacted     : {}", s.redacted);
            println!("  Warned       : {}", s.warned);
            println!(
                "  Avg latency  : {:.2} ms ({:.0} us)",
                s.avg_latency_us / 1000.0,
                s.avg_latency_us
            );
            if !s.top_blocks.is_empty() {
                println!("  Top block reasons:");
                for (reason, cnt) in s.top_blocks {
                    println!("    - {} ({})", reason, cnt);
                }
            }
        }

        Commands::Demo => {
            run_demo()?;
        }
    }

    Ok(())
}
