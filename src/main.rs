mod actions;
mod catalog;
mod connectors;
mod fs_safe;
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
use crate::actions::broker_mailer::{
    build_erasure_email, resolve_sender_email, send_erasure_email,
};
use crate::catalog::Catalog;
use crate::connectors::archive_viewer::{import_browser_passwords_csv, inspect_data_archive};
use crate::connectors::imap_inbox::scan_imap_signups;
use crate::fs_safe::write_private_atomic;
use crate::models::{
    BrokerRecord, BrokerStatus, Confidence, Decision, FindingKind, ImapConfig, ItemStatus,
    SmtpConfig,
};
use crate::scanner::dorks::generate_dorks;
use crate::scanner::email_breach::run_email_and_breach_scan;
use crate::scanner::username::{
    run_username_scan, verify_findings_batch, ScanPreset, UsernameScanOptions,
};
use crate::ui::app::GuardApp;
use crate::vault::{
    add_manual_finding, apply_verification_result, compute_delta, default_vault_path,
    delete_finding_by_id, load_vault, record_scan_snapshot, save_vault, upsert_findings_batch,
};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::Read;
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

#[derive(Clone, ValueEnum)]
enum CliFindingKind {
    Username,
    Email,
    Breach,
    InboxSignup,
    WebTrace,
    ArchiveAccount,
}

impl From<CliFindingKind> for FindingKind {
    fn from(k: CliFindingKind) -> Self {
        match k {
            CliFindingKind::Username => FindingKind::Username,
            CliFindingKind::Email => FindingKind::Email,
            CliFindingKind::Breach => FindingKind::Breach,
            CliFindingKind::InboxSignup => FindingKind::InboxSignup,
            CliFindingKind::WebTrace => FindingKind::WebTrace,
            CliFindingKind::ArchiveAccount => FindingKind::ArchiveAccount,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum CliDecision {
    Pending,
    Keep,
    ScrubAndKeep,
    Delete,
    NotMine,
}

impl From<CliDecision> for Decision {
    fn from(d: CliDecision) -> Self {
        match d {
            CliDecision::Pending => Decision::Pending,
            CliDecision::Keep => Decision::Keep,
            CliDecision::ScrubAndKeep => Decision::ScrubAndKeep,
            CliDecision::Delete => Decision::Delete,
            CliDecision::NotMine => Decision::NotMine,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum CliItemStatus {
    Open,
    Wiped,
    Deleted,
    Ignored,
}

impl From<CliItemStatus> for ItemStatus {
    fn from(s: CliItemStatus) -> Self {
        match s {
            CliItemStatus::Open => ItemStatus::Open,
            CliItemStatus::Wiped => ItemStatus::Wiped,
            CliItemStatus::Deleted => ItemStatus::Deleted,
            CliItemStatus::Ignored => ItemStatus::Ignored,
        }
    }
}

#[derive(Subcommand)]
enum TriageCommands {
    /// List findings in the vault with optional filters
    List {
        #[arg(long)]
        nsfw_only: bool,
        #[arg(long)]
        has_guide: bool,
        #[arg(long)]
        open_only: bool,
        #[arg(short, long, default_value = "")]
        query: String,
    },
    /// Add a manual finding to the vault with automatic deletion-guide enrichment
    Add {
        #[arg(long, value_enum, default_value = "username")]
        kind: CliFindingKind,
        #[arg(long)]
        identifier: String,
        #[arg(long, default_value = "")]
        platform: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        metadata: String,
        #[arg(long)]
        nsfw: bool,
    },
    /// Update decision and/or status on a finding by ID
    Update {
        #[arg(long)]
        id: String,
        #[arg(long, value_enum)]
        decision: Option<CliDecision>,
        #[arg(long, value_enum)]
        status: Option<CliItemStatus>,
    },
    /// Remove a finding from the vault by ID
    Delete {
        #[arg(long)]
        id: String,
    },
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
        username: Vec<String>,
        #[arg(long)]
        location: Option<String>,
    },
    /// Print current exposure score, triage progress, and vault statistics
    Summary,
    /// Show scan-to-scan delta between snapshots (new, resolved, reappeared)
    Diff {
        /// Optional baseline snapshot index (defaults to previous snapshot)
        #[arg(long)]
        from: Option<usize>,
    },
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
    /// Import browser saved-password CSV locally (passwords stripped immediately)
    ImportPasswords {
        path: PathBuf,
    },
    /// Inspect a local data export directory or JSON/CSV file
    InspectArchive {
        path: PathBuf,
    },
    /// Scan an IMAP inbox read-only (EXAMINE + BODY.PEEK) for signup receipts
    Imap {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        username: Option<String>,
        /// Environment variable containing the IMAP app password
        #[arg(long, default_value = "FPG_IMAP_PASSWORD")]
        password_env: String,
        /// Read IMAP app password from stdin instead of environment variable
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        max_messages: Option<usize>,
    },
    /// Draft (default dry-run) or send (--send) a data-broker GDPR/CCPA erasure email
    BrokerEmail {
        #[arg(long)]
        broker_id: String,
        /// Actually send via SMTP (default is dry-run draft preview)
        #[arg(long)]
        send: bool,
        #[arg(long)]
        smtp_host: Option<String>,
        #[arg(long)]
        smtp_port: Option<u16>,
        #[arg(long)]
        smtp_user: Option<String>,
        /// Environment variable containing the SMTP app password
        #[arg(long, default_value = "FPG_SMTP_PASSWORD")]
        smtp_password_env: String,
        /// Read SMTP app password from stdin instead of environment variable
        #[arg(long)]
        smtp_password_stdin: bool,
        #[arg(long)]
        from_name: Option<String>,
        #[arg(long)]
        from_email: Option<String>,
    },
    /// List, add, update, or delete vault findings
    Triage {
        #[command(subcommand)]
        action: TriageCommands,
    },
    /// Run targeted deletion re-verification probes on marked findings
    Verify {
        /// Specific finding IDs to re-verify
        #[arg(long)]
        id: Vec<String>,
        /// Re-verify all findings with Decision::Delete or ItemStatus::Deleted
        #[arg(long)]
        all_marked: bool,
    },
}

fn read_secret(env_var: &str, from_stdin: bool, fallback: &str) -> anyhow::Result<String> {
    if from_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string());
    }
    if let Ok(val) = std::env::var(env_var)
        && !val.is_empty()
    {
        return Ok(val);
    }
    Ok(fallback.to_string())
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let catalog = Arc::new(Catalog::load()?);
    let vault_path = cli.vault.unwrap_or_else(default_vault_path);
    let (mut vault, corrupt_recovery) = load_vault(&vault_path, &catalog)?.into_parts();
    if let Some((ref backup_path, ref err)) = corrupt_recovery
        && cli.command.is_some()
    {
        eprintln!(
            "WARNING: Vault at {} was corrupt ({err}). Quarantined backup to {} and initialized fresh vault.",
            vault_path.display(),
            backup_path.display()
        );
    }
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
                        corrupt_recovery,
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
                    if !json_mode
                        && let Some(f) = found
                    {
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
                },
            ));
            let n = hits.len();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            }
            upsert_findings_batch(&mut vault, hits);
            record_scan_snapshot(&mut vault);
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
            upsert_findings_batch(&mut vault, hits);
            record_scan_snapshot(&mut vault);
            save_vault(&vault_path, &vault)?;
        }
        Some(Commands::Dorks {
            name,
            email,
            phone,
            username,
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
            let non_empty_users: Vec<String> = username
                .into_iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
            if !non_empty_users.is_empty() {
                id.usernames = non_empty_users;
            }
            if let Some(loc) = location {
                id.state_region = loc;
            }
            let dorks = generate_dorks(&id);
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&dorks)?);
            } else {
                for d in dorks {
                    println!(
                        "[{}] {}: {}\n  Google: {}",
                        d.category, d.label, d.query, d.google_url
                    );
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
                println!("Scan Snapshots : {}", vault.scan_history.len());
            }
        }
        Some(Commands::Diff { from }) => match compute_delta(&vault, from) {
            Some(delta) => {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&delta)?);
                } else {
                    println!(
                        "Scan Delta: {} -> {}",
                        delta.from_timestamp.format("%Y-%m-%d %H:%M UTC"),
                        delta.to_timestamp.format("%Y-%m-%d %H:%M UTC")
                    );
                    println!(
                        "Score: {} -> {} ({:+})",
                        delta.from_score, delta.to_score, delta.score_delta
                    );
                    println!("New Findings ({}):", delta.new.len());
                    for id in &delta.new {
                        println!("  + {id}");
                    }
                    println!("Resolved Findings ({}):", delta.resolved.len());
                    for id in &delta.resolved {
                        println!("  - {id}");
                    }
                    if !delta.reappeared_after_deletion.is_empty() {
                        println!(
                            "REAPPEARED AFTER DELETION ({}):",
                            delta.reappeared_after_deletion.len()
                        );
                        for id in &delta.reappeared_after_deletion {
                            println!("  ! {id}");
                        }
                    }
                }
            }
            None => {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "insufficient_snapshots",
                            "snapshots": vault.scan_history.len()
                        })
                    );
                } else {
                    println!(
                        "At least 2 scan snapshots are required to compute a delta (currently {}).",
                        vault.scan_history.len()
                    );
                }
            }
        },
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
            write_private_atomic(&out, content.as_bytes())?;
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
            let matched: Vec<_> = catalog
                .filter_brokers(&region, &query, email_only)
                .into_iter()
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
                .guides()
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
        Some(Commands::ImportPasswords { path }) => {
            let findings = import_browser_passwords_csv(&path, &catalog)?;
            let count = findings.len();
            let inserted = upsert_findings_batch(&mut vault, findings.clone());
            save_vault(&vault_path, &vault)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "ok",
                        "imported": count,
                        "newly_inserted": inserted,
                        "findings": findings
                    })
                );
            } else {
                println!(
                    "Imported {count} saved logins ({inserted} new) from {} (passwords stripped).",
                    path.display()
                );
            }
        }
        Some(Commands::InspectArchive { path }) => {
            let summary = inspect_data_archive(&path)?;
            vault.archives.push(summary.clone());
            save_vault(&vault_path, &vault)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Inspected '{}' ({} total items, {} categories).",
                    summary.source_name,
                    summary.total_items,
                    summary.category_counts.len()
                );
            }
        }
        Some(Commands::Imap {
            host,
            port,
            username,
            password_env,
            password_stdin,
            max_messages,
        }) => {
            let password = read_secret(&password_env, password_stdin, &vault.imap.password)?;
            let cfg = ImapConfig {
                host: host.unwrap_or_else(|| vault.imap.host.clone()),
                port: port.unwrap_or(vault.imap.port),
                username: username.unwrap_or_else(|| vault.imap.username.clone()),
                password,
                max_messages: max_messages.unwrap_or(vault.imap.max_messages),
            };
            let hits = rt.block_on(scan_imap_signups(&catalog, &cfg))?;
            let count = hits.len();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                for f in &hits {
                    println!("[IMAP] {} ({}) -> {}", f.platform, f.domain, f.metadata);
                }
            }
            upsert_findings_batch(&mut vault, hits);
            record_scan_snapshot(&mut vault);
            save_vault(&vault_path, &vault)?;
            if !cli.json {
                println!("Merged {count} IMAP signup domains into {}", vault_path.display());
            }
        }
        Some(Commands::BrokerEmail {
            broker_id,
            send,
            smtp_host,
            smtp_port,
            smtp_user,
            smtp_password_env,
            smtp_password_stdin,
            from_name,
            from_email,
        }) => {
            let broker = catalog
                .brokers()
                .iter()
                .find(|b| b.id.eq_ignore_ascii_case(&broker_id))
                .ok_or_else(|| anyhow::anyhow!("Broker ID '{broker_id}' not found in catalog."))?
                .clone();

            let password = if send {
                read_secret(&smtp_password_env, smtp_password_stdin, &vault.smtp.password)?
            } else {
                String::new()
            };
            let smtp = SmtpConfig {
                host: smtp_host.unwrap_or_else(|| vault.smtp.host.clone()),
                port: smtp_port.unwrap_or(vault.smtp.port),
                username: smtp_user.unwrap_or_else(|| vault.smtp.username.clone()),
                password,
                from_name: from_name.unwrap_or_else(|| vault.smtp.from_name.clone()),
                from_email: from_email.unwrap_or_else(|| vault.smtp.from_email.clone()),
            };
            let reply_email = resolve_sender_email(&smtp, &vault.identity).to_string();
            let (subject, body) = build_erasure_email(&broker, &vault.identity, &reply_email);

            if send {
                rt.block_on(send_erasure_email(&smtp, &broker, &vault.identity))?;
                let existing_notes = vault
                    .broker_records
                    .get(&broker.id)
                    .map(|r| r.notes.clone())
                    .unwrap_or_default();
                let notes = if existing_notes.trim().is_empty() {
                    "Erasure email dispatched via CLI".to_string()
                } else {
                    existing_notes
                };
                vault.broker_records.insert(
                    broker.id.clone(),
                    BrokerRecord {
                        broker_id: broker.id.clone(),
                        status: BrokerStatus::Emailed,
                        updated_at: Utc::now().format("%Y-%m-%d %H:%M").to_string(),
                        notes,
                    },
                );
                save_vault(&vault_path, &vault)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "mode": "sent",
                            "broker_id": broker.id,
                            "to": broker.email,
                            "from": reply_email,
                            "subject": subject
                        })
                    );
                } else {
                    println!("Sent erasure email to {} <{}>.", broker.name, broker.email);
                }
            } else if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "mode": "draft",
                        "broker_id": broker.id,
                        "broker_name": broker.name,
                        "to": broker.email,
                        "from": reply_email,
                        "subject": subject,
                        "body": body
                    })
                );
            } else {
                println!("=== DRY-RUN DRAFT (pass --send to dispatch via SMTP) ===");
                println!("To     : {} <{}>", broker.name, broker.email);
                println!("From   : {reply_email}");
                println!("Subject: {subject}\n");
                println!("{body}");
            }
        }
        Some(Commands::Triage { action }) => match action {
            TriageCommands::List {
                nsfw_only,
                has_guide,
                open_only,
                query,
            } => {
                let q = query.trim().to_lowercase();
                let items: Vec<_> = vault
                    .findings
                    .iter()
                    .filter(|f| {
                        if nsfw_only && !f.is_nsfw {
                            return false;
                        }
                        if has_guide && f.deletion_url.trim().is_empty() {
                            return false;
                        }
                        if open_only && f.status != ItemStatus::Open {
                            return false;
                        }
                        if !q.is_empty()
                            && !f.platform.to_lowercase().contains(&q)
                            && !f.domain.to_lowercase().contains(&q)
                            && !f.identifier.to_lowercase().contains(&q)
                            && !f.id.to_lowercase().contains(&q)
                        {
                            return false;
                        }
                        true
                    })
                    .collect();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else {
                    for f in items {
                        println!(
                            "{} | [{}] {} ({}) | decision={} status={} nsfw={} guide={}",
                            f.id,
                            f.confidence.label(),
                            f.platform,
                            f.identifier,
                            f.decision.label(),
                            f.status.label(),
                            f.is_nsfw,
                            !f.deletion_url.is_empty()
                        );
                    }
                }
            }
            TriageCommands::Add {
                kind,
                identifier,
                platform,
                url,
                metadata,
                nsfw,
            } => {
                let added = add_manual_finding(
                    &mut vault,
                    &catalog,
                    kind.into(),
                    &identifier,
                    &platform,
                    &url,
                    &metadata,
                    nsfw,
                )?;
                save_vault(&vault_path, &vault)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&added)?);
                } else {
                    println!("Added finding '{}' ({}).", added.id, added.platform);
                }
            }
            TriageCommands::Update {
                id,
                decision,
                status,
            } => {
                let f = vault
                    .findings
                    .iter_mut()
                    .find(|x| x.id == id)
                    .ok_or_else(|| anyhow::anyhow!("Finding ID '{id}' not found."))?;
                if let Some(d) = decision {
                    f.decision = d.into();
                }
                if let Some(s) = status {
                    f.status = s.into();
                }
                let updated = f.clone();
                save_vault(&vault_path, &vault)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&updated)?);
                } else {
                    println!(
                        "Updated '{}': decision={}, status={}",
                        updated.id,
                        updated.decision.label(),
                        updated.status.label()
                    );
                }
            }
            TriageCommands::Delete { id } => {
                let removed = delete_finding_by_id(&mut vault, &id);
                if !removed {
                    anyhow::bail!("Finding ID '{id}' not found.");
                }
                save_vault(&vault_path, &vault)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({ "status": "deleted", "id": id })
                    );
                } else {
                    println!("Deleted finding '{id}'.");
                }
            }
        },
        Some(Commands::Verify { id, all_marked }) => {
            let targets: Vec<_> = if !id.is_empty() {
                vault
                    .findings
                    .iter()
                    .filter(|f| id.iter().any(|want| want == &f.id))
                    .cloned()
                    .collect()
            } else if all_marked {
                vault
                    .findings
                    .iter()
                    .filter(|f| f.decision == Decision::Delete || f.status == ItemStatus::Deleted)
                    .cloned()
                    .collect()
            } else {
                anyhow::bail!("Specify --id <ID> or --all-marked to run deletion verification.");
            };

            let cancel = Arc::new(AtomicBool::new(false));
            let results = rt.block_on(verify_findings_batch(
                catalog.clone(),
                targets,
                cancel,
                |_, _| {},
            ));

            let mut json_rows = Vec::new();
            for (fid, status) in &results {
                if let Some(f) = vault.findings.iter_mut().find(|x| &x.id == fid) {
                    apply_verification_result(f, status.clone());
                }
                json_rows.push(serde_json::json!({
                    "id": fid,
                    "verification_status": status,
                }));
            }
            save_vault(&vault_path, &vault)?;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json_rows)?);
            } else {
                for (fid, status) in results {
                    println!("[{}] {}", status.label(), fid);
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_new_subcommands_and_flags() {
        let c1 = Cli::try_parse_from([
            "fxckprivicy-guard",
            "--json",
            "dorks",
            "--name",
            "Demo Person",
            "--location",
            "Delhi",
            "--username",
            "demo_user",
        ])
        .expect("dorks parse");
        assert!(c1.json);
        assert!(matches!(c1.command, Some(Commands::Dorks { .. })));

        let c2 = Cli::try_parse_from(["fxckprivicy-guard", "--json", "diff", "--from", "0"])
            .expect("diff parse");
        assert!(matches!(c2.command, Some(Commands::Diff { from: Some(0) })));

        let c3 = Cli::try_parse_from([
            "fxckprivicy-guard",
            "import-passwords",
            "/tmp/passwords.csv",
        ])
        .expect("import-passwords parse");
        assert!(matches!(c3.command, Some(Commands::ImportPasswords { .. })));

        let c4 = Cli::try_parse_from([
            "fxckprivicy-guard",
            "inspect-archive",
            "/tmp/takeout",
        ])
        .expect("inspect-archive parse");
        assert!(matches!(c4.command, Some(Commands::InspectArchive { .. })));

        let c5 = Cli::try_parse_from([
            "fxckprivicy-guard",
            "broker-email",
            "--broker-id",
            "spokeo",
        ])
        .expect("broker-email parse");
        assert!(matches!(
            c5.command,
            Some(Commands::BrokerEmail { send: false, .. })
        ));

        let c6 = Cli::try_parse_from([
            "fxckprivicy-guard",
            "triage",
            "add",
            "--identifier",
            "alice",
            "--platform",
            "GitHub",
            "--url",
            "https://github.com/alice",
        ])
        .expect("triage add parse");
        assert!(matches!(c6.command, Some(Commands::Triage { .. })));

        let c7 = Cli::try_parse_from(["fxckprivicy-guard", "verify", "--all-marked"])
            .expect("verify parse");
        assert!(matches!(
            c7.command,
            Some(Commands::Verify {
                all_marked: true,
                ..
            })
        ));
    }
}
