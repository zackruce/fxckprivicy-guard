mod actions;
mod catalog;
mod connectors;
mod models;
mod net_guard;
mod scanner;
mod ui;
mod url_guard;
mod vault;

use crate::actions::ai_report::{
    compute_risk_summary, generate_offline_ai_summary, render_csv_findings, render_html_report,
    render_json_report, render_markdown_report,
};
use crate::catalog::Catalog;
use crate::models::Confidence;
use crate::scanner::dorks::generate_dorks;
use crate::scanner::email_breach::run_email_and_breach_scan;
use crate::scanner::username::{run_username_scan, ScanPreset, UsernameScanOptions};
use crate::ui::app::GuardApp;
use crate::vault::{default_vault_path, load_or_init_vault, save_vault, upsert_finding};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::runtime::Runtime;

#[derive(Parser)]
#[command(
    name = "fxckprivicy-guard",
    version,
    about = "FxckPrivicy Guard — Local-first personal digital footprint discovery, data-archive viewer, breach audit & data-broker removal suite"
)]
struct Cli {
    /// Override local vault JSON path (defaults to data/vault.json)
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Emit machine-readable JSON output for CLI commands (ideal for AI agents & scripts)
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, ValueEnum)]
enum CliPreset {
    Quick,
    Standard,
    Risk,
    Forums,
    Full,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan usernames across the embedded 27k+ site OSINT catalog
    Scan {
        #[arg(short, long, required = true)]
        username: Vec<String>,
        #[arg(short, long, value_enum, default_value = "quick")]
        preset: CliPreset,
        #[arg(long)]
        no_nsfw: bool,
        #[arg(long)]
        permute: bool,
        #[arg(long)]
        no_fp_filter: bool,
    },
    /// Check emails against registration probes and public breach databases
    Email {
        #[arg(short, long, required = true)]
        address: Vec<String>,
    },
    /// Generate personal PII self-audit search dorks from vault identity or CLI flags
    Dorks {
        #[arg(long)]
        name: Vec<String>,
        #[arg(long)]
        email: Vec<String>,
        #[arg(long)]
        phone: Vec<String>,
        #[arg(long)]
        location: Option<String>,
    },
    /// Print current exposure score, triage progress, and vault statistics
    Summary,
    /// Export Markdown (.md), HTML (.html), JSON (.json), or CSV (.csv) privacy report
    Report {
        #[arg(short, long, default_value = "data/fpg_report.md")]
        out: PathBuf,
    },
    /// List data brokers matching region and search query
    Brokers {
        #[arg(short, long, default_value = "all")]
        region: String,
        #[arg(short, long, default_value = "")]
        query: String,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        email_only: bool,
    },
    /// Look up embedded account deletion guides by domain or service name
    Guides {
        #[arg(short, long)]
        query: String,
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let catalog = Arc::new(Catalog::load()?);
    let vault_path = cli.vault.unwrap_or_else(default_vault_path);
    let mut vault = load_or_init_vault(&vault_path, &catalog);
    let rt = Arc::new(Runtime::new()?);

    match cli.command {
        None => {
            let native_options = eframe::NativeOptions {
                viewport: eframe::egui::ViewportBuilder::default()
                    .with_inner_size([1320.0, 860.0])
                    .with_min_inner_size([960.0, 620.0])
                    .with_title("FxckPrivicy Guard — Local-First Privacy Control"),
                ..Default::default()
            };
            eframe::run_native(
                "FxckPrivicy Guard",
                native_options,
                Box::new(move |cc| {
                    Ok(Box::new(GuardApp::new(
                        cc,
                        catalog,
                        vault,
                        vault_path,
                        rt,
                    )))
                }),
            )
            .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;
        }
        Some(Commands::Scan {
            username,
            preset,
            no_nsfw,
            permute,
            no_fp_filter,
        }) => {
            let p = match preset {
                CliPreset::Quick => ScanPreset::QuickTop500,
                CliPreset::Standard => ScanPreset::StandardTop1500,
                CliPreset::Risk => ScanPreset::RiskAdultUnderground,
                CliPreset::Forums => ScanPreset::ForumSweep,
                CliPreset::Full => ScanPreset::FullCatalog,
            };
            let opts = UsernameScanOptions {
                preset: p,
                include_nsfw: !no_nsfw,
                permute_handles: permute,
                verify_false_positives: !no_fp_filter,
                ..Default::default()
            };
            let cancel = Arc::new(AtomicBool::new(false));
            let json_mode = cli.json;
            let hits = rt.block_on(run_username_scan(
                catalog.clone(),
                username,
                opts,
                cancel,
                |_done, _total, found| {
                    if !json_mode {
                        if let Some(f) = found {
                            println!(
                                "[{}] {} -> {} (delete: {})",
                                f.confidence.label(),
                                f.platform,
                                f.url,
                                if f.deletion_url.is_empty() {
                                    "-"
                                } else {
                                    &f.deletion_url
                                }
                            );
                        }
                    }
                },
            ));
            let n = hits.len();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            }
            for f in hits {
                upsert_finding(&mut vault, f);
            }
            save_vault(&vault_path, &vault)?;
            if !cli.json {
                println!("Saved {n} verified hits into {}", vault_path.display());
            }
        }
        Some(Commands::Email { address }) => {
            let hits = rt.block_on(run_email_and_breach_scan(&catalog, &address));
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                for f in &hits {
                    println!(
                        "[{}] {} ({}) -> {}",
                        f.kind.label(),
                        f.platform,
                        f.identifier,
                        f.metadata
                    );
                }
            }
            for f in hits {
                upsert_finding(&mut vault, f);
            }
            save_vault(&vault_path, &vault)?;
        }
        Some(Commands::Dorks {
            name,
            email,
            phone,
            location,
        }) => {
            let mut id = vault.identity.clone();
            if !name.is_empty() {
                id.full_names = name;
            }
            if !email.is_empty() {
                id.emails = email;
            }
            if !phone.is_empty() {
                id.phones = phone;
            }
            if let Some(loc) = location {
                id.state_region = loc;
            }
            let dorks = generate_dorks(&id);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&dorks)?);
            } else {
                for d in dorks {
                    println!("[{}] {}: {}\n  Google: {}", d.category, d.label, d.query, d.google_url);
                }
            }
        }
        Some(Commands::Summary) => {
            let summary = compute_risk_summary(&vault);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("FxckPrivicy Guard — Vault Summary");
                println!("Exposure Score : {}/100 ({})", summary.score, summary.tier);
                println!(
                    "Open Traces    : {} (High: {}, Breaches: {}, Adult/NSFW: {})",
                    summary.open_total,
                    summary.high_risk_open,
                    summary.breaches_open,
                    summary.nsfw_open
                );
                println!(
                    "Triage Progress: {}/{} | Completed Deletions: {}",
                    summary.triage_done, summary.triage_total, summary.deleted_count
                );
                println!(
                    "Data Brokers   : {} emailed | {} deleted | {} pending",
                    summary.brokers_emailed, summary.brokers_deleted, summary.brokers_pending
                );
            }
        }
        Some(Commands::Report { out }) => {
            if vault.ai_narrative.is_empty() {
                vault.ai_narrative = generate_offline_ai_summary(&vault);
            }
            let ext = out
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("md")
                .to_lowercase();
            let content = match ext.as_str() {
                "html" | "htm" => render_html_report(&vault),
                "json" => render_json_report(&vault),
                "csv" => {
                    let items: Vec<_> = vault
                        .findings
                        .iter()
                        .filter(|f| f.confidence != Confidence::FalsePositive)
                        .collect();
                    render_csv_findings(&items)
                }
                _ => render_markdown_report(&vault),
            };
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, content)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "ok",
                        "output_path": out.display().to_string(),
                        "format": ext
                    })
                );
            } else {
                println!("Report exported to {}", out.display());
            }
        }
        Some(Commands::Brokers {
            region,
            query,
            limit,
            email_only,
        }) => {
            let q = query.to_lowercase();
            let r = region.to_lowercase();
            let matched: Vec<_> = catalog
                .brokers
                .iter()
                .filter(|b| {
                    if email_only && b.email.trim().is_empty() {
                        return false;
                    }
                    if r != "all" && b.region.to_lowercase() != r {
                        return false;
                    }
                    if !q.is_empty()
                        && !b.name.to_lowercase().contains(&q)
                        && !b.category.to_lowercase().contains(&q)
                        && !b.email.to_lowercase().contains(&q)
                    {
                        return false;
                    }
                    true
                })
                .take(limit)
                .collect();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&matched)?);
            } else {
                for b in matched {
                    println!(
                        "{} [{} | {}] email={} url={}",
                        b.name, b.region, b.category, b.email, b.opt_out_url
                    );
                }
            }
        }
        Some(Commands::Guides { query, limit }) => {
            let q = query.to_lowercase();
            let matched: Vec<_> = catalog
                .guides
                .iter()
                .filter(|g| {
                    g.name.to_lowercase().contains(&q)
                        || g.domains.iter().any(|d| d.to_lowercase().contains(&q))
                })
                .take(limit)
                .collect();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&matched)?);
            } else {
                for g in matched {
                    println!(
                        "{} [{}] delete={} export={}",
                        g.name, g.difficulty, g.delete_url, g.export_url
                    );
                }
            }
        }
    }

    Ok(())
}
