use crate::actions::ai_report::{
    compute_risk_summary, generate_byo_ai_narrative, generate_offline_ai_summary,
    render_csv_findings, render_html_report, render_json_report, render_markdown_report,
};
use crate::actions::broker_mailer::{build_erasure_email, build_mailto_url, send_erasure_email};
use crate::catalog::{BrokerInfo, Catalog};
use crate::connectors::archive_viewer::{import_browser_passwords_csv, inspect_data_archive};
use crate::connectors::imap_inbox::scan_imap_signups;
use crate::models::{
    BrokerRecord, BrokerStatus, Confidence, Decision, Finding, FindingKind, ItemStatus,
    PrivacyVault,
};
use crate::scanner::dorks::{generate_dorks, search_removal_tools};
use crate::scanner::email_breach::run_email_and_breach_scan;
use crate::scanner::username::{
    run_username_scan, select_sites, ScanPreset, UsernameScanOptions,
};
use crate::ui::theme::{
    accent_button, apply_theme, card_frame, danger_button, pill, section_header, subcard_frame,
    Palette,
};
use crate::vault::{save_vault, upsert_finding};
use chrono::Utc;
use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use tokio::runtime::Runtime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    IdentityScan,
    FootprintVault,
    DataExplorer,
    DataBrokers,
    DorksRemoval,
    AiReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultSort {
    Confidence,
    PlatformAsc,
    Difficulty,
    Status,
}

impl VaultSort {
    fn label(&self) -> &'static str {
        match self {
            Self::Confidence => "Confidence",
            Self::PlatformAsc => "Platform (A-Z)",
            Self::Difficulty => "Difficulty",
            Self::Status => "Status",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportPreviewMode {
    Markdown,
    Json,
}

enum WorkerMsg {
    Log(String),
    ScanProgress(usize, usize),
    UsernameScanDone(Vec<Finding>, bool),
    EmailScanDone(Vec<Finding>),
    ImapScanDone(Result<Vec<Finding>, String>),
    BrokerSent(String, Result<(), String>),
    AiDone(Result<String, String>),
}

pub struct GuardApp {
    catalog: Arc<Catalog>,
    vault: PrivacyVault,
    vault_path: PathBuf,
    rt: Arc<Runtime>,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,

    dark_mode: bool,
    palette: Palette,
    tab: Tab,
    busy: bool,
    active_job: String,
    cancel_flag: Arc<AtomicBool>,
    progress: (usize, usize),
    logs: Vec<String>,
    toast: Option<(String, bool)>,

    // Identity draft inputs
    new_username: String,
    new_email: String,
    new_name: String,
    new_phone: String,
    scan_opts: UsernameScanOptions,

    // Vault filters
    vault_search: String,
    filter_conf: Option<Confidence>,
    filter_kind: Option<FindingKind>,
    filter_decision: Option<Decision>,
    filter_status: Option<ItemStatus>,
    vault_sort: VaultSort,
    hide_false_positives: bool,
    only_open_items: bool,

    // Broker tab state
    broker_search: String,
    broker_region: String,
    broker_email_only: bool,
    selected_broker_id: Option<String>,

    // Archive viewer state
    selected_archive_idx: usize,
    archive_filter: String,

    // Report preview mode
    report_preview: ReportPreviewMode,
}

impl GuardApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        catalog: Arc<Catalog>,
        vault: PrivacyVault,
        vault_path: PathBuf,
        rt: Arc<Runtime>,
    ) -> Self {
        let dark_mode = true;
        let palette = apply_theme(&cc.egui_ctx, dark_mode);

        let (tx, rx) = mpsc::channel();
        Self {
            catalog,
            vault,
            vault_path,
            rt,
            tx,
            rx,
            dark_mode,
            palette,
            tab: Tab::Dashboard,
            busy: false,
            active_job: String::new(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress: (0, 0),
            logs: vec![
                "FxckPrivicy Guard initialized locally. Zero telemetry active.".to_string(),
            ],
            toast: None,
            new_username: String::new(),
            new_email: String::new(),
            new_name: String::new(),
            new_phone: String::new(),
            scan_opts: UsernameScanOptions::default(),
            vault_search: String::new(),
            filter_conf: None,
            filter_kind: None,
            filter_decision: None,
            filter_status: None,
            vault_sort: VaultSort::Confidence,
            hide_false_positives: true,
            only_open_items: false,
            broker_search: String::new(),
            broker_region: "all".to_string(),
            broker_email_only: false,
            selected_broker_id: None,
            selected_archive_idx: 0,
            archive_filter: String::new(),
            report_preview: ReportPreviewMode::Markdown,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error));
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        let line = format!("[{}] {}", Utc::now().format("%H:%M:%S"), msg.into());
        self.logs.push(line);
        if self.logs.len() > 300 {
            let drain = self.logs.len() - 300;
            self.logs.drain(..drain);
        }
    }

    fn persist(&mut self) {
        if let Err(e) = save_vault(&self.vault_path, &self.vault) {
            let msg = format!("Save error: {e}");
            self.push_log(&msg);
            self.set_toast(msg, true);
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let ctrl = ctx.input(|i| i.modifiers.command || i.modifiers.ctrl);
        if !ctrl {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::S)) {
            self.persist();
            self.push_log("Vault saved locally.");
            self.set_toast("Vault saved locally.", false);
        }
        let keys = [
            (egui::Key::Num1, Tab::Dashboard),
            (egui::Key::Num2, Tab::IdentityScan),
            (egui::Key::Num3, Tab::FootprintVault),
            (egui::Key::Num4, Tab::DataExplorer),
            (egui::Key::Num5, Tab::DataBrokers),
            (egui::Key::Num6, Tab::DorksRemoval),
            (egui::Key::Num7, Tab::AiReport),
        ];
        for (k, t) in keys {
            if ctx.input(|i| i.key_pressed(k)) {
                self.tab = t;
            }
        }
    }

    fn poll_worker(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Log(s) => self.push_log(s),
                WorkerMsg::ScanProgress(done, total) => self.progress = (done, total),
                WorkerMsg::UsernameScanDone(items, cancelled) => {
                    let count = items.len();
                    for f in items {
                        upsert_finding(&mut self.vault, f);
                    }
                    self.busy = false;
                    self.active_job.clear();
                    self.progress = (0, 0);
                    let status_msg = if cancelled {
                        format!("Username scan cancelled; merged {count} partial hits.")
                    } else {
                        format!("Username scan complete: {count} verified hits merged.")
                    };
                    self.push_log(&status_msg);
                    self.set_toast(status_msg, false);
                    self.persist();
                }
                WorkerMsg::EmailScanDone(items) => {
                    let count = items.len();
                    for f in items {
                        upsert_finding(&mut self.vault, f);
                    }
                    self.busy = false;
                    self.active_job.clear();
                    let status_msg = format!("Email & breach scan complete: {count} items merged.");
                    self.push_log(&status_msg);
                    self.set_toast(status_msg, false);
                    self.persist();
                }
                WorkerMsg::ImapScanDone(res) => {
                    self.busy = false;
                    self.active_job.clear();
                    match res {
                        Ok(items) => {
                            let count = items.len();
                            for f in items {
                                upsert_finding(&mut self.vault, f);
                            }
                            let msg = format!("IMAP read-only scan discovered {count} signup domains.");
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                            self.persist();
                        }
                        Err(e) => {
                            let msg = format!("IMAP scan error: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
                WorkerMsg::BrokerSent(bid, res) => {
                    let now = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                    match res {
                        Ok(()) => {
                            self.vault.broker_records.insert(
                                bid.clone(),
                                BrokerRecord {
                                    broker_id: bid.clone(),
                                    status: BrokerStatus::Emailed,
                                    updated_at: now,
                                    notes: "Erasure email dispatched".to_string(),
                                },
                            );
                            let msg = format!("Sent erasure request to broker: {bid}");
                            self.push_log(&msg);
                            self.set_toast(msg, false);
                        }
                        Err(e) => {
                            let msg = format!("Broker {bid} send failed: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                    self.busy = false;
                    self.active_job.clear();
                    self.persist();
                }
                WorkerMsg::AiDone(res) => {
                    self.busy = false;
                    self.active_job.clear();
                    match res {
                        Ok(text) => {
                            self.vault.ai_narrative = text;
                            self.push_log("AI privacy report updated.");
                            self.set_toast("AI privacy report updated.", false);
                            self.persist();
                        }
                        Err(e) => {
                            let msg = format!("AI error: {e}");
                            self.push_log(&msg);
                            self.set_toast(msg, true);
                        }
                    }
                }
            }
        }
    }

    fn launch_username_scan(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if self.vault.identity.usernames.is_empty() {
            self.set_toast("Add at least one username in Identity & Scan first.", true);
            self.tab = Tab::IdentityScan;
            return;
        }
        self.busy = true;
        self.active_job = format!("Username Scan ({})", self.scan_opts.preset.label());
        self.progress = (0, 0);
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel_flag.clone();
        let catalog = self.catalog.clone();
        let usernames = self.vault.identity.usernames.clone();
        let opts = self.scan_opts.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log(format!("Starting {} scan...", opts.preset.label()));

        self.rt.spawn(async move {
            let mut last_tick = 0usize;
            let hits = run_username_scan(catalog, usernames, opts, cancel.clone(), |done, total, found| {
                if let Some(f) = found {
                    let _ = tx.send(WorkerMsg::Log(format!(
                        "Found [{}] {} -> {}",
                        f.platform, f.identifier, f.url
                    )));
                }
                if done.saturating_sub(last_tick) >= 15 || done == total {
                    last_tick = done;
                    let _ = tx.send(WorkerMsg::ScanProgress(done, total));
                    ctx_c.request_repaint();
                }
            })
            .await;
            let was_cancelled = cancel.load(Ordering::Relaxed);
            let _ = tx.send(WorkerMsg::UsernameScanDone(hits, was_cancelled));
            ctx_c.request_repaint();
        });
    }

    fn launch_email_breach_scan(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        if self.vault.identity.emails.is_empty() {
            self.set_toast("Add at least one email address in Identity & Scan first.", true);
            self.tab = Tab::IdentityScan;
            return;
        }
        self.busy = true;
        self.active_job = "Email & Breach Audit".to_string();
        let catalog = self.catalog.clone();
        let emails = self.vault.identity.emails.clone();
        let tx = self.tx.clone();
        let ctx_c = ctx.clone();
        self.push_log("Running email probes & public breach checks...");

        self.rt.spawn(async move {
            let hits = run_email_and_breach_scan(&catalog, &emails).await;
            let _ = tx.send(WorkerMsg::EmailScanDone(hits));
            ctx_c.request_repaint();
        });
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        let risk = compute_risk_summary(&self.vault);

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            egui::Frame::new()
                .fill(p.accent_soft)
                .stroke(egui::Stroke::new(1.0, p.accent))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new("FPG")
                            .color(p.accent)
                            .size(13.0)
                            .strong(),
                    );
                });
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("FxckPrivicy Guard")
                        .color(p.text_primary)
                        .size(15.5)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new("Local-First Privacy Suite")
                        .size(11.0)
                        .color(p.text_muted),
                );
            });
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        let nav_items: [(Tab, &str, &str, Option<usize>); 7] = [
            (Tab::Dashboard, "Dashboard", "1", None),
            (Tab::IdentityScan, "Identity & Scan", "2", None),
            (Tab::FootprintVault, "Footprint Vault", "3", Some(risk.open_total)),
            (Tab::DataExplorer, "Inbox & Archives", "4", Some(self.vault.archives.len())),
            (Tab::DataBrokers, "Data Brokers", "5", Some(self.vault.broker_records.len())),
            (Tab::DorksRemoval, "Dorks & Removal", "6", None),
            (Tab::AiReport, "AI Report & Export", "7", None),
        ];

        for (t, label, shortcut, badge) in nav_items {
            let selected = self.tab == t;
            let fill = if selected {
                p.accent_soft
            } else {
                egui::Color32::TRANSPARENT
            };
            let stroke = if selected {
                egui::Stroke::new(1.0, p.accent)
            } else {
                egui::Stroke::NONE
            };
            let text_col = if selected { p.accent } else { p.text_primary };

            let resp = egui::Frame::new()
                .fill(fill)
                .stroke(stroke)
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(label).color(text_col).size(13.5).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(n) = badge {
                                if n > 0 {
                                    pill(
                                        ui,
                                        &n.to_string(),
                                        if selected { p.accent } else { p.text_muted },
                                    );
                                }
                            } else {
                                ui.label(
                                    egui::RichText::new(format!("^{shortcut}"))
                                        .size(10.5)
                                        .color(p.text_muted),
                                );
                            }
                        });
                    });
                })
                .response
                .interact(egui::Sense::click());

            if resp.clicked() {
                self.tab = t;
            }
            ui.add_space(2.0);
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Save Vault").clicked() {
                    self.persist();
                    self.push_log("Vault saved locally.");
                    self.set_toast("Vault saved locally.", false);
                }
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                if ui.button(theme_label).clicked() {
                    self.dark_mode = !self.dark_mode;
                    self.palette = apply_theme(ui.ctx(), self.dark_mode);
                }
            });

            ui.add_space(4.0);
            subcard_frame(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new("EMBEDDED CATALOGS")
                        .size(10.0)
                        .color(p.text_muted)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new(format!(
                        "{} sites  •  {} guides\n{} brokers  •  {} regulators",
                        self.catalog.sites.len(),
                        self.catalog.guides.len(),
                        self.catalog.brokers.len(),
                        self.catalog.authorities.len()
                    ))
                    .size(11.0)
                    .color(p.text_muted),
                );
            });

            if self.busy {
                ui.add_space(6.0);
                subcard_frame(&p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            egui::RichText::new(&self.active_job)
                                .size(11.5)
                                .color(p.accent)
                                .strong(),
                        );
                    });
                    if self.progress.1 > 0 {
                        let pct = (self.progress.0 as f32 / self.progress.1 as f32).clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(pct)
                                .fill(p.accent)
                                .text(format!("{}/{}", self.progress.0, self.progress.1)),
                        );
                        if ui.add(danger_button("Cancel Scan", &p)).clicked() {
                            self.cancel_flag.store(true, Ordering::Relaxed);
                            self.push_log("Cancellation requested...");
                        }
                    }
                });
            }
        });
    }

    fn draw_toast(&mut self, ui: &mut egui::Ui) {
        if let Some((msg, is_err)) = self.toast.clone() {
            let p = self.palette;
            let col = if is_err { p.danger } else { p.success };
            let bg = egui::Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 24);
            egui::Frame::new()
                .fill(bg)
                .stroke(egui::Stroke::new(1.0, col))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(msg).color(col).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                self.toast = None;
                            }
                        });
                    });
                });
            ui.add_space(8.0);
        }
    }

    fn draw_dashboard(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        let risk = compute_risk_summary(&self.vault);
        section_header(
            ui,
            &p,
            "Privacy Exposure Dashboard",
            "Local-first command center for your digital footprint, breach audits, and data-broker removals.",
        );

        let score_color = if risk.score >= 70 {
            p.danger
        } else if risk.score >= 35 {
            p.warning
        } else {
            p.success
        };

        card_frame(&p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{}/100", risk.score))
                                .size(36.0)
                                .color(score_color)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        pill(ui, risk.tier, score_color);
                    });
                    ui.label(
                        egui::RichText::new("Overall Exposure Risk Score")
                            .size(13.0)
                            .color(p.text_muted),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Open Vault").clicked() {
                        self.tab = Tab::FootprintVault;
                    }
                    if ui.button("Offline Plan").clicked() {
                        self.vault.ai_narrative = generate_offline_ai_summary(&self.vault);
                        self.persist();
                        self.tab = Tab::AiReport;
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Email & Breach Audit"))
                        .clicked()
                    {
                        self.launch_email_breach_scan(ui.ctx());
                    }
                    if ui
                        .add_enabled(!self.busy, accent_button("Quick Scan Top 500", &p))
                        .clicked()
                    {
                        self.scan_opts.preset = ScanPreset::QuickTop500;
                        self.launch_username_scan(ui.ctx());
                    }
                });
            });
            ui.add_space(8.0);
            ui.add(
                egui::ProgressBar::new(risk.score as f32 / 100.0)
                    .fill(score_color)
                    .desired_height(10.0),
            );
        });

        ui.add_space(10.0);

        ui.columns(4, |cols| {
            Self::kpi_card(
                &mut cols[0],
                &p,
                "OPEN TRACES",
                &risk.open_total.to_string(),
                &format!("{} high confidence", risk.high_risk_open),
                p.info,
            );
            Self::kpi_card(
                &mut cols[1],
                &p,
                "BREACHES & RISK",
                &risk.breaches_open.to_string(),
                &format!("{} adult/NSFW open", risk.nsfw_open),
                if risk.breaches_open > 0 || risk.nsfw_open > 0 {
                    p.danger
                } else {
                    p.success
                },
            );
            Self::kpi_card(
                &mut cols[2],
                &p,
                "TRIAGE & DELETIONS",
                &format!("{}/{}", risk.triage_done, risk.triage_total),
                &format!("{} confirmed deleted", risk.deleted_count),
                p.success,
            );
            Self::kpi_card(
                &mut cols[3],
                &p,
                "DATA BROKERS",
                &format!("{} emailed", risk.brokers_emailed),
                &format!(
                    "{} deleted • {} pending",
                    risk.brokers_deleted, risk.brokers_pending
                ),
                p.accent,
            );
        });

        ui.add_space(10.0);

        ui.columns(2, |cols| {
            card_frame(&p).show(&mut cols[0], |ui| {
                ui.label(
                    egui::RichText::new("Footprint Breakdown by Source")
                        .size(14.5)
                        .strong(),
                );
                ui.add_space(6.0);
                let total_valid = self
                    .vault
                    .findings
                    .iter()
                    .filter(|f| f.confidence != Confidence::FalsePositive)
                    .count()
                    .max(1);

                for kind in FindingKind::all() {
                    let count = self
                        .vault
                        .findings
                        .iter()
                        .filter(|f| f.confidence != Confidence::FalsePositive && &f.kind == kind)
                        .count();
                    let frac = count as f32 / total_valid as f32;
                    let col = match kind {
                        FindingKind::Breach => p.danger,
                        FindingKind::Username => p.accent,
                        FindingKind::Email => p.info,
                        FindingKind::InboxSignup => p.warning,
                        FindingKind::ArchiveAccount => p.success,
                        FindingKind::WebTrace => p.text_muted,
                    };
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(kind.label()).size(12.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(egui::RichText::new(format!("{count}")).color(col).strong());
                        });
                    });
                    ui.add(egui::ProgressBar::new(frac).fill(col).desired_height(6.0));
                    ui.add_space(4.0);
                }

                ui.add_space(6.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Vault: {} handles • {} emails • {} archives",
                            self.vault.identity.usernames.len(),
                            self.vault.identity.emails.len(),
                            self.vault.archives.len()
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );
                });
            });

            card_frame(&p).show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Live Activity Log").size(14.5).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Clear").clicked() {
                            self.logs.clear();
                        }
                    });
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("dash_log_scroll")
                    .max_height(280.0)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(
                                egui::RichText::new("No activity yet.")
                                    .color(p.text_muted)
                                    .italics(),
                            );
                        }
                        for line in self.logs.iter().rev() {
                            ui.label(
                                egui::RichText::new(line)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        }
                    });
            });
        });
    }

    fn kpi_card(
        ui: &mut egui::Ui,
        p: &Palette,
        title: &str,
        value: &str,
        sub: &str,
        accent: egui::Color32,
    ) {
        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(title)
                    .size(10.5)
                    .color(p.text_muted)
                    .strong(),
            );
            ui.add_space(3.0);
            ui.label(egui::RichText::new(value).size(24.0).color(accent).strong());
            ui.label(egui::RichText::new(sub).size(11.5).color(p.text_muted));
        });
    }

    fn draw_identity_scan(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Identity Profile & Discovery Scanner",
            "All identifiers stay strictly in your local vault JSON — nothing is ever uploaded.",
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                card_frame(&p).show(&mut cols[0], |ui| {
                    ui.label(egui::RichText::new("Target Identifiers").size(15.0).strong());
                    ui.add_space(6.0);

                    Self::edit_tag_list(
                        ui,
                        &p,
                        "Usernames / Handles",
                        "e.g. yourhandle",
                        &mut self.vault.identity.usernames,
                        &mut self.new_username,
                    );
                    ui.add_space(8.0);
                    Self::edit_tag_list(
                        ui,
                        &p,
                        "Email Addresses",
                        "e.g. you@example.com",
                        &mut self.vault.identity.emails,
                        &mut self.new_email,
                    );
                    ui.add_space(8.0);
                    Self::edit_tag_list(
                        ui,
                        &p,
                        "Full Names / Aliases",
                        "e.g. Alex Rivera",
                        &mut self.vault.identity.full_names,
                        &mut self.new_name,
                    );
                    ui.add_space(8.0);
                    Self::edit_tag_list(
                        ui,
                        &p,
                        "Phone Numbers",
                        "e.g. +1 555 010 2020",
                        &mut self.vault.identity.phones,
                        &mut self.new_phone,
                    );
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);

                    egui::Grid::new("geo_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Country / Jurisdiction:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.vault.identity.country)
                                    .hint_text("United States, Germany, India..."),
                            );
                            ui.end_row();
                            ui.label("State / Region:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.vault.identity.state_region)
                                    .hint_text("California, Bavaria..."),
                            );
                            ui.end_row();
                        });

                    if let Some(auth) = self.catalog.find_authority(&self.vault.identity.country) {
                        ui.add_space(6.0);
                        subcard_frame(&p).show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Matched Regulator: {} ({}) — {}",
                                    auth.authority, auth.acronym, auth.law
                                ))
                                .size(11.5)
                                .color(p.accent),
                            );
                        });
                    }
                });

                card_frame(&p).show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new("Scan Preset & Engine").size(15.0).strong());
                    ui.add_space(6.0);

                    for preset in ScanPreset::all() {
                        let selected = self.scan_opts.preset == *preset;
                        let frame = if selected {
                            egui::Frame::new()
                                .fill(p.accent_soft)
                                .stroke(egui::Stroke::new(1.2, p.accent))
                                .corner_radius(egui::CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(10, 7))
                        } else {
                            subcard_frame(&p)
                        };
                        let resp = frame
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(preset.label())
                                        .color(if selected { p.accent } else { p.text_primary })
                                        .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(preset.description())
                                        .size(11.5)
                                        .color(p.text_muted),
                                );
                            })
                            .response
                            .interact(egui::Sense::click());
                        if resp.clicked() {
                            self.scan_opts.preset = *preset;
                        }
                        ui.add_space(4.0);
                    }

                    ui.add_space(6.0);
                    ui.checkbox(&mut self.scan_opts.include_nsfw, "Include Adult / NSFW sites");
                    ui.checkbox(
                        &mut self.scan_opts.permute_handles,
                        "Permute handle variants (e.g. handle2026 -> handle_2026)",
                    );
                    ui.checkbox(
                        &mut self.scan_opts.verify_false_positives,
                        "Auto-verify against dummy handle (filters false positives)",
                    );

                    ui.add_space(6.0);
                    egui::Grid::new("scan_tune_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Concurrency:");
                            ui.add(egui::Slider::new(&mut self.scan_opts.concurrency, 8..=150));
                            ui.end_row();
                            ui.label("HTTP Timeout (s):");
                            ui.add(egui::Slider::new(&mut self.scan_opts.timeout_secs, 3..=20));
                            ui.end_row();
                        });

                    let est_sites = select_sites(&self.catalog, &self.scan_opts).len();
                    let est_total = est_sites * self.vault.identity.usernames.len().max(1);
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Estimated probes: {} sites × {} handle(s) = {} checks",
                            est_sites,
                            self.vault.identity.usernames.len(),
                            est_total
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!self.busy, accent_button("Run Username Scan", &p))
                            .clicked()
                        {
                            self.persist();
                            self.launch_username_scan(ui.ctx());
                        }
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("Run Email & Breach Scan"))
                            .clicked()
                        {
                            self.persist();
                            self.launch_email_breach_scan(ui.ctx());
                        }
                        if self.busy && ui.add(danger_button("Cancel", &p)).clicked() {
                            self.cancel_flag.store(true, Ordering::Relaxed);
                        }
                    });
                });
            });
        });
    }

    fn edit_tag_list(
        ui: &mut egui::Ui,
        p: &Palette,
        label: &str,
        hint: &str,
        items: &mut Vec<String>,
        draft: &mut String,
    ) {
        ui.label(egui::RichText::new(label).size(12.5).color(p.text_muted).strong());
        ui.horizontal_wrapped(|ui| {
            let mut remove_idx = None;
            for (i, item) in items.iter().enumerate() {
                if ui.small_button(format!("{item}  ×")).clicked() {
                    remove_idx = Some(i);
                }
            }
            if let Some(i) = remove_idx {
                items.remove(i);
            }
        });
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(draft)
                    .hint_text(hint)
                    .desired_width(240.0),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Add").clicked() || enter) && !draft.trim().is_empty() {
                let val = draft.trim().to_string();
                if !items.contains(&val) {
                    items.push(val);
                }
                draft.clear();
            }
        });
    }

    fn draw_vault(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Footprint Vault & Deletion Triage",
            "Filter, triage, and track every discovered account, email registration, breach, and archive login.",
        );

        card_frame(&p).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.vault_search)
                        .hint_text("Search platform, domain, handle, metadata...")
                        .desired_width(250.0),
                );

                egui::ComboBox::from_id_salt("conf_filter")
                    .selected_text(
                        self.filter_conf
                            .as_ref()
                            .map(|c| c.label())
                            .unwrap_or("All Confidence"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_conf, None, "All Confidence");
                        for c in [Confidence::High, Confidence::Medium, Confidence::Low] {
                            ui.selectable_value(&mut self.filter_conf, Some(c.clone()), c.label());
                        }
                    });

                egui::ComboBox::from_id_salt("kind_filter")
                    .selected_text(
                        self.filter_kind
                            .as_ref()
                            .map(|k| k.label())
                            .unwrap_or("All Types"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_kind, None, "All Types");
                        for k in FindingKind::all() {
                            ui.selectable_value(&mut self.filter_kind, Some(k.clone()), k.label());
                        }
                    });

                egui::ComboBox::from_id_salt("dec_filter")
                    .selected_text(
                        self.filter_decision
                            .as_ref()
                            .map(|d| d.label())
                            .unwrap_or("All Decisions"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_decision, None, "All Decisions");
                        for d in Decision::all() {
                            ui.selectable_value(&mut self.filter_decision, Some(d.clone()), d.label());
                        }
                    });

                egui::ComboBox::from_id_salt("status_filter")
                    .selected_text(
                        self.filter_status
                            .as_ref()
                            .map(|s| s.label())
                            .unwrap_or("All Status"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_status, None, "All Status");
                        for s in ItemStatus::all() {
                            ui.selectable_value(&mut self.filter_status, Some(s.clone()), s.label());
                        }
                    });

                egui::ComboBox::from_id_salt("vault_sort")
                    .selected_text(format!("Sort: {}", self.vault_sort.label()))
                    .show_ui(ui, |ui| {
                        for s in [
                            VaultSort::Confidence,
                            VaultSort::PlatformAsc,
                            VaultSort::Difficulty,
                            VaultSort::Status,
                        ] {
                            ui.selectable_value(&mut self.vault_sort, s, s.label());
                        }
                    });
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.hide_false_positives, "Hide False Positives");
                ui.checkbox(&mut self.only_open_items, "Open Items Only");
                if ui.small_button("Reset Filters").clicked() {
                    self.vault_search.clear();
                    self.filter_conf = None;
                    self.filter_kind = None;
                    self.filter_decision = None;
                    self.filter_status = None;
                    self.only_open_items = false;
                }
            });
        });

        let q = self.vault_search.to_lowercase();
        let mut indices: Vec<usize> = self
            .vault
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if self.hide_false_positives && f.confidence == Confidence::FalsePositive {
                    return false;
                }
                if self.only_open_items && f.status != ItemStatus::Open {
                    return false;
                }
                if let Some(ref c) = self.filter_conf {
                    if &f.confidence != c {
                        return false;
                    }
                }
                if let Some(ref k) = self.filter_kind {
                    if &f.kind != k {
                        return false;
                    }
                }
                if let Some(ref d) = self.filter_decision {
                    if &f.decision != d {
                        return false;
                    }
                }
                if let Some(ref s) = self.filter_status {
                    if &f.status != s {
                        return false;
                    }
                }
                if !q.is_empty() {
                    let hit = f.platform.to_lowercase().contains(&q)
                        || f.domain.to_lowercase().contains(&q)
                        || f.identifier.to_lowercase().contains(&q)
                        || f.metadata.to_lowercase().contains(&q);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .map(|(i, _)| i)
            .collect();

        match self.vault_sort {
            VaultSort::Confidence => {
                indices.sort_by(|&a, &b| {
                    self.vault.findings[a]
                        .confidence
                        .cmp(&self.vault.findings[b].confidence)
                        .then_with(|| {
                            self.vault.findings[a]
                                .platform
                                .to_lowercase()
                                .cmp(&self.vault.findings[b].platform.to_lowercase())
                        })
                });
            }
            VaultSort::PlatformAsc => {
                indices.sort_by(|&a, &b| {
                    self.vault.findings[a]
                        .platform
                        .to_lowercase()
                        .cmp(&self.vault.findings[b].platform.to_lowercase())
                });
            }
            VaultSort::Difficulty => {
                indices.sort_by(|&a, &b| {
                    self.vault.findings[a]
                        .difficulty
                        .cmp(&self.vault.findings[b].difficulty)
                });
            }
            VaultSort::Status => {
                indices.sort_by(|&a, &b| {
                    self.vault.findings[a]
                        .status
                        .label()
                        .cmp(self.vault.findings[b].status.label())
                });
            }
        }

        ui.add_space(6.0);
        let mut bulk_changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Showing {} of {} findings",
                    indices.len(),
                    self.vault.findings.len()
                ))
                .color(p.text_muted)
                .strong(),
            );
            ui.separator();
            ui.label(egui::RichText::new("Bulk:").size(11.5).color(p.text_muted));
            if ui.small_button("Mark Visible Delete").clicked() {
                for &idx in &indices {
                    self.vault.findings[idx].decision = Decision::Delete;
                }
                bulk_changed = true;
            }
            if ui.small_button("Mark Visible Not Mine").clicked() {
                for &idx in &indices {
                    self.vault.findings[idx].decision = Decision::NotMine;
                    self.vault.findings[idx].status = ItemStatus::Ignored;
                }
                bulk_changed = true;
            }
            if ui.small_button("Export Filtered CSV").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("fxckprivicy_guard_findings.csv")
                    .save_file()
                {
                    let refs: Vec<&Finding> =
                        indices.iter().map(|&i| &self.vault.findings[i]).collect();
                    if let Err(e) = std::fs::write(&path, render_csv_findings(&refs)) {
                        self.set_toast(format!("CSV export failed: {e}"), true);
                    } else {
                        let msg = format!("Exported {} rows to {}", refs.len(), path.display());
                        self.push_log(&msg);
                        self.set_toast(msg, false);
                    }
                }
            }
        });
        if bulk_changed {
            self.persist();
            self.set_toast("Bulk triage updated.", false);
        }

        ui.add_space(6.0);
        let mut changed = false;
        egui::ScrollArea::vertical()
            .id_salt("vault_scroll")
            .show(ui, |ui| {
                if indices.is_empty() {
                    card_frame(&p).show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(
                                "No findings match the current filters. Run a scan or import a browser CSV to populate your vault.",
                            )
                            .color(p.text_muted),
                        );
                    });
                }
                for idx in indices {
                    let f = &mut self.vault.findings[idx];
                    card_frame(&p).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let badge_col = match f.confidence {
                                Confidence::High => p.danger,
                                Confidence::Medium => p.warning,
                                _ => p.text_muted,
                            };
                            pill(ui, f.confidence.label(), badge_col);
                            pill(ui, f.kind.label(), p.info);
                            if f.is_nsfw {
                                pill(ui, "NSFW", p.danger);
                            }

                            ui.label(egui::RichText::new(&f.platform).size(14.0).strong());
                            ui.label(
                                egui::RichText::new(&f.identifier)
                                    .monospace()
                                    .color(p.accent),
                            );
                            if !f.domain.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("({})", f.domain))
                                        .size(11.5)
                                        .color(p.text_muted),
                                );
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                egui::ComboBox::from_id_salt(format!("st_{}", f.id))
                                    .width(92.0)
                                    .selected_text(f.status.label())
                                    .show_ui(ui, |ui| {
                                        for s in ItemStatus::all() {
                                            if ui
                                                .selectable_value(&mut f.status, s.clone(), s.label())
                                                .changed()
                                            {
                                                changed = true;
                                            }
                                        }
                                    });

                                egui::ComboBox::from_id_salt(format!("dec_{}", f.id))
                                    .width(110.0)
                                    .selected_text(f.decision.label())
                                    .show_ui(ui, |ui| {
                                        for d in Decision::all() {
                                            if ui
                                                .selectable_value(
                                                    &mut f.decision,
                                                    d.clone(),
                                                    d.label(),
                                                )
                                                .changed()
                                            {
                                                changed = true;
                                            }
                                        }
                                    });
                            });
                        });

                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if !f.url.is_empty() && ui.small_button("Open Trace").clicked() {
                                let _ = open::that(&f.url);
                            }
                            if !f.url.is_empty() && ui.small_button("Copy URL").clicked() {
                                ui.ctx().copy_text(f.url.clone());
                            }
                            if !f.deletion_url.is_empty()
                                && ui
                                    .small_button(format!("Delete Guide ({})", f.difficulty))
                                    .clicked()
                            {
                                let _ = open::that(&f.deletion_url);
                            }
                            if !f.export_url.is_empty() && ui.small_button("Export Data").clicked()
                            {
                                let _ = open::that(&f.export_url);
                            }
                            if !f.deactivate_url.is_empty()
                                && ui.small_button("Deactivate").clicked()
                            {
                                let _ = open::that(&f.deactivate_url);
                            }
                            if !f.discovered_at.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("Seen {}", f.discovered_at))
                                        .size(11.0)
                                        .color(p.text_muted),
                                );
                            }
                        });

                        if !f.metadata.is_empty() || !f.deletion_notes.is_empty() {
                            ui.add_space(2.0);
                            let note_line = if f.deletion_notes.is_empty() {
                                f.metadata.clone()
                            } else if f.metadata.is_empty() {
                                format!("Guide: {}", f.deletion_notes)
                            } else {
                                format!("{}  •  Guide: {}", f.metadata, f.deletion_notes)
                            };
                            ui.label(
                                egui::RichText::new(note_line)
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        }
                    });
                    ui.add_space(5.0);
                }
            });
        if changed {
            self.persist();
        }
    }

    fn draw_data_explorer(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Inbox & Personal Data Explorer",
            "Discover forgotten signups via read-only IMAP or inspect local Takeout / Meta / Discord / Browser exports.",
        );

        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame(&p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Read-Only IMAP Inbox Signup Discovery")
                            .size(15.0)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill(ui, "EXAMINE + BODY.PEEK", p.success);
                    });
                });
                ui.label(
                    egui::RichText::new(
                        "Connects locally over TLS without modifying read flags. Use an App Password.",
                    )
                    .size(12.0)
                    .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                    for (name, host, port) in [
                        ("Gmail", "imap.gmail.com", 993u16),
                        ("Outlook", "outlook.office365.com", 993u16),
                        ("Yahoo", "imap.mail.yahoo.com", 993u16),
                        ("iCloud", "imap.mail.me.com", 993u16),
                        ("Fastmail", "imap.fastmail.com", 993u16),
                    ] {
                        if ui.small_button(name).clicked() {
                            self.vault.imap.host = host.to_string();
                            self.vault.imap.port = port;
                        }
                    }
                });
                ui.add_space(6.0);
                egui::Grid::new("imap_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("IMAP Host:");
                        ui.text_edit_singleline(&mut self.vault.imap.host);
                        ui.end_row();
                        ui.label("Port:");
                        ui.add(egui::DragValue::new(&mut self.vault.imap.port));
                        ui.end_row();
                        ui.label("Email:");
                        ui.text_edit_singleline(&mut self.vault.imap.username);
                        ui.end_row();
                        ui.label("App Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vault.imap.password)
                                .password(true),
                        );
                        ui.end_row();
                        ui.label("Max Messages:");
                        ui.add(egui::Slider::new(&mut self.vault.imap.max_messages, 25..=1000));
                        ui.end_row();
                    });
                ui.add_space(6.0);
                if ui
                    .add_enabled(!self.busy, accent_button("Scan Inbox for Forgotten Accounts", &p))
                    .clicked()
                {
                    self.busy = true;
                    self.active_job = "Read-Only IMAP Scan".to_string();
                    let catalog = self.catalog.clone();
                    let cfg = self.vault.imap.clone();
                    let tx = self.tx.clone();
                    let ctx_c = ui.ctx().clone();
                    self.push_log("Connecting read-only to IMAP inbox...");
                    self.rt.spawn(async move {
                        let res = scan_imap_signups(&catalog, &cfg)
                            .await
                            .map_err(|e| e.to_string());
                        let _ = tx.send(WorkerMsg::ImapScanDone(res));
                        ctx_c.request_repaint();
                    });
                }
            });

            ui.add_space(10.0);

            card_frame(&p).show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Personal Data Archive & Browser Export Explorer")
                        .size(15.0)
                        .strong(),
                );
                ui.label(
                    egui::RichText::new(
                        "Inspect Meta, Google Takeout, Discord, LinkedIn exports, or Browser Saved Passwords CSV locally (passwords are discarded immediately).",
                    )
                    .size(12.0)
                    .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(accent_button("Import Browser Passwords CSV", &p)).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("CSV", &["csv"])
                            .pick_file()
                        {
                            match import_browser_passwords_csv(&path, &self.catalog) {
                                Ok(items) => {
                                    let n = items.len();
                                    for f in items {
                                        upsert_finding(&mut self.vault, f);
                                    }
                                    let msg = format!(
                                        "Imported {n} saved sites from browser CSV (passwords stripped)."
                                    );
                                    self.push_log(&msg);
                                    self.set_toast(msg, false);
                                    self.persist();
                                }
                                Err(e) => {
                                    let msg = format!("Browser CSV error: {e}");
                                    self.push_log(&msg);
                                    self.set_toast(msg, true);
                                }
                            }
                        }
                    }
                    if ui.button("Connect Export Folder").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            match inspect_data_archive(&dir) {
                                Ok(summary) => {
                                    let msg = format!(
                                        "Connected archive '{}' ({} records).",
                                        summary.source_name, summary.total_items
                                    );
                                    self.push_log(&msg);
                                    self.set_toast(msg, false);
                                    self.vault.archives.push(summary);
                                    self.selected_archive_idx =
                                        self.vault.archives.len().saturating_sub(1);
                                    self.persist();
                                }
                                Err(e) => {
                                    let msg = format!("Archive read error: {e}");
                                    self.push_log(&msg);
                                    self.set_toast(msg, true);
                                }
                            }
                        }
                    }
                    if ui.button("Connect Single JSON / CSV").clicked() {
                        if let Some(file) = rfd::FileDialog::new()
                            .add_filter("Data", &["json", "csv"])
                            .pick_file()
                        {
                            match inspect_data_archive(&file) {
                                Ok(summary) => {
                                    let msg = format!(
                                        "Connected '{}' ({} records).",
                                        summary.source_name, summary.total_items
                                    );
                                    self.push_log(&msg);
                                    self.set_toast(msg, false);
                                    self.vault.archives.push(summary);
                                    self.selected_archive_idx =
                                        self.vault.archives.len().saturating_sub(1);
                                    self.persist();
                                }
                                Err(e) => {
                                    let msg = format!("File read error: {e}");
                                    self.push_log(&msg);
                                    self.set_toast(msg, true);
                                }
                            }
                        }
                    }
                });

                if !self.vault.archives.is_empty() {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let mut remove_arch = None;
                    ui.horizontal_wrapped(|ui| {
                        for (i, a) in self.vault.archives.iter().enumerate() {
                            if ui
                                .selectable_label(
                                    self.selected_archive_idx == i,
                                    format!("{} ({})", a.source_name, a.total_items),
                                )
                                .clicked()
                            {
                                self.selected_archive_idx = i;
                            }
                        }
                        if ui.small_button("Remove Selected").clicked() {
                            remove_arch = Some(self.selected_archive_idx);
                        }
                    });
                    if let Some(idx) = remove_arch {
                        if idx < self.vault.archives.len() {
                            self.vault.archives.remove(idx);
                            self.selected_archive_idx = self
                                .selected_archive_idx
                                .min(self.vault.archives.len().saturating_sub(1));
                            self.persist();
                        }
                    }

                    if let Some(arch) = self.vault.archives.get(self.selected_archive_idx) {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.archive_filter)
                                    .hint_text("Filter archive records...")
                                    .desired_width(260.0),
                            );
                            ui.label(
                                egui::RichText::new(format!("Imported {}", arch.imported_at))
                                    .size(11.5)
                                    .color(p.text_muted),
                            );
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            for (cat, cnt) in arch.category_counts.iter().take(12) {
                                pill(ui, &format!("{cat}: {cnt}"), p.info);
                            }
                        });
                        ui.add_space(6.0);
                        let fq = self.archive_filter.to_lowercase();
                        egui::ScrollArea::vertical()
                            .id_salt("archive_rows_scroll")
                            .max_height(260.0)
                            .show(ui, |ui| {
                                for row in &arch.sample_rows {
                                    if !fq.is_empty()
                                        && !row.category.to_lowercase().contains(&fq)
                                        && !row.title.to_lowercase().contains(&fq)
                                        && !row.detail.to_lowercase().contains(&fq)
                                    {
                                        continue;
                                    }
                                    subcard_frame(&p).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            pill(ui, &row.category, p.accent);
                                            ui.label(egui::RichText::new(&row.title).strong());
                                        });
                                        if !row.detail.is_empty() {
                                            ui.label(
                                                egui::RichText::new(&row.detail)
                                                    .size(11.5)
                                                    .color(p.text_muted),
                                            );
                                        }
                                    });
                                    ui.add_space(3.0);
                                }
                            });
                    }
                }
            });
        });
    }

    fn draw_brokers(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Data Broker Erasure Center",
            "Filter 1,340+ data brokers, generate GDPR/CCPA/DPDP erasure emails, dispatch via SMTP or mailto, and track status.",
        );

        if let Some(auth) = self.catalog.find_authority(&self.vault.identity.country) {
            subcard_frame(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    pill(ui, &auth.acronym, p.accent);
                    ui.label(
                        egui::RichText::new(format!(
                            "Regulator for {}: {} ({})",
                            auth.country, auth.authority, auth.law
                        ))
                        .strong(),
                    );
                    if !auth.website.is_empty() && ui.small_button("Open Regulator").clicked() {
                        let _ = open::that(&auth.website);
                    }
                });
            });
            ui.add_space(6.0);
        }

        card_frame(&p).show(ui, |ui| {
            egui::CollapsingHeader::new("SMTP Settings (for Direct Erasure Emails)").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                    for (name, host, port) in [
                        ("Gmail", "smtp.gmail.com", 587u16),
                        ("Outlook", "smtp.office365.com", 587u16),
                        ("Fastmail", "smtp.fastmail.com", 587u16),
                    ] {
                        if ui.small_button(name).clicked() {
                            self.vault.smtp.host = host.to_string();
                            self.vault.smtp.port = port;
                        }
                    }
                });
                egui::Grid::new("smtp_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("SMTP Host:");
                        ui.text_edit_singleline(&mut self.vault.smtp.host);
                        ui.end_row();
                        ui.label("Port (STARTTLS):");
                        ui.add(egui::DragValue::new(&mut self.vault.smtp.port));
                        ui.end_row();
                        ui.label("Username / Email:");
                        ui.text_edit_singleline(&mut self.vault.smtp.username);
                        ui.end_row();
                        ui.label("App Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vault.smtp.password)
                                .password(true),
                        );
                        ui.end_row();
                    });
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.broker_search)
                        .hint_text("Search broker name, category, or email...")
                        .desired_width(250.0),
                );
                ui.checkbox(&mut self.broker_email_only, "Email-capable only");
                for r in ["all", "global", "us", "eu", "uk", "in", "ca", "au"] {
                    ui.selectable_value(&mut self.broker_region, r.to_string(), r.to_uppercase());
                }
            });
        });

        let q = self.broker_search.to_lowercase();
        let filtered: Vec<BrokerInfo> = self
            .catalog
            .brokers
            .iter()
            .filter(|b| {
                if self.broker_email_only && b.email.trim().is_empty() {
                    return false;
                }
                if self.broker_region != "all" && b.region.to_lowercase() != self.broker_region {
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
            .take(150)
            .cloned()
            .collect();

        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(format!(
                "Displaying {} matching brokers (catalog total: {})",
                filtered.len(),
                self.catalog.brokers.len()
            ))
            .size(12.0)
            .color(p.text_muted),
        );
        ui.add_space(4.0);

        egui::ScrollArea::vertical()
            .id_salt("brokers_scroll")
            .max_height(340.0)
            .show(ui, |ui| {
                for b in &filtered {
                    let st = self
                        .vault
                        .broker_records
                        .get(&b.id)
                        .map(|r| r.status.clone())
                        .unwrap_or(BrokerStatus::NotSent);

                    card_frame(&p).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new(&b.name).size(14.0).strong());
                            pill(ui, &b.region.to_uppercase(), p.info);
                            if !b.category.is_empty() {
                                pill(ui, &b.category, p.text_muted);
                            }
                            if !b.email.is_empty() {
                                ui.label(
                                    egui::RichText::new(&b.email)
                                        .monospace()
                                        .size(11.5)
                                        .color(p.accent),
                                );
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let mut new_st = st.clone();
                                egui::ComboBox::from_id_salt(format!("bst_{}", b.id))
                                    .width(110.0)
                                    .selected_text(new_st.label())
                                    .show_ui(ui, |ui| {
                                        for opt in BrokerStatus::all() {
                                            ui.selectable_value(
                                                &mut new_st,
                                                opt.clone(),
                                                opt.label(),
                                            );
                                        }
                                    });
                                if new_st != st {
                                    self.vault.broker_records.insert(
                                        b.id.clone(),
                                        BrokerRecord {
                                            broker_id: b.id.clone(),
                                            status: new_st,
                                            updated_at: Utc::now().format("%Y-%m-%d").to_string(),
                                            notes: String::new(),
                                        },
                                    );
                                    self.persist();
                                }
                            });
                        });

                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if !b.email.is_empty() {
                                if ui
                                    .add_enabled(!self.busy, accent_button("Send via SMTP", &p))
                                    .clicked()
                                {
                                    self.busy = true;
                                    self.active_job = format!("Emailing {}", b.name);
                                    let smtp = self.vault.smtp.clone();
                                    let broker = b.clone();
                                    let id = self.vault.identity.clone();
                                    let tx = self.tx.clone();
                                    let ctx_c = ui.ctx().clone();
                                    self.rt.spawn(async move {
                                        let res = send_erasure_email(&smtp, &broker, &id)
                                            .await
                                            .map_err(|e| e.to_string());
                                        let _ = tx.send(WorkerMsg::BrokerSent(broker.id, res));
                                        ctx_c.request_repaint();
                                    });
                                }
                                if ui.small_button("Open Mail App").clicked() {
                                    if let Some(mailto) = build_mailto_url(
                                        b,
                                        &self.vault.identity,
                                        &self.vault.smtp.username,
                                    ) {
                                        let _ = open::that(mailto);
                                    }
                                }
                            }
                            if !b.opt_out_url.is_empty() && ui.small_button("Opt-Out Form").clicked()
                            {
                                let _ = open::that(&b.opt_out_url);
                            }
                            if ui.small_button("Preview Template").clicked() {
                                self.selected_broker_id = Some(b.id.clone());
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            });

        if let Some(ref bid) = self.selected_broker_id {
            if let Some(b) = self.catalog.brokers.iter().find(|x| &x.id == bid) {
                let (subj, body) =
                    build_erasure_email(b, &self.vault.identity, &self.vault.smtp.username);
                ui.add_space(8.0);
                card_frame(&p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!("Erasure Template — {subj}"))
                                .strong()
                                .color(p.accent),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Copy Body").clicked() {
                                ui.ctx().copy_text(body.clone());
                                self.set_toast("Copied erasure email body to clipboard.", false);
                            }
                        });
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("broker_preview_scroll")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            ui.monospace(body);
                        });
                });
            }
        }
    }

    fn draw_dorks(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "Personal Exposure Dorks & Search De-Indexing",
            "Run targeted Google/DuckDuckGo self-audits for leaked documents, pastes, and phone formats.",
        );

        let dorks = generate_dorks(&self.vault.identity);
        egui::ScrollArea::vertical()
            .id_salt("dorks_scroll")
            .max_height(330.0)
            .show(ui, |ui| {
                if dorks.is_empty() {
                    card_frame(&p).show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(
                                "Add a name, email, username, or phone number in Identity & Scan to generate self-audit dorks.",
                            )
                            .color(p.text_muted),
                        );
                    });
                }
                for d in dorks {
                    card_frame(&p).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            pill(ui, &d.category, p.accent);
                            ui.label(egui::RichText::new(&d.label).strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Copy Query").clicked() {
                                    ui.ctx().copy_text(d.query.clone());
                                    self.set_toast("Copied search query to clipboard.", false);
                                }
                                if ui.small_button("DuckDuckGo").clicked() {
                                    let _ = open::that(&d.ddg_url);
                                }
                                if ui.small_button("Google").clicked() {
                                    let _ = open::that(&d.google_url);
                                }
                            });
                        });
                        ui.add_space(3.0);
                        ui.label(
                            egui::RichText::new(&d.query)
                                .monospace()
                                .size(11.5)
                                .color(p.text_muted),
                        );
                    });
                    ui.add_space(4.0);
                }
            });

        ui.add_space(10.0);
        ui.label(
            egui::RichText::new("Official Search Engine Removal & Cache Purge")
                .size(15.0)
                .strong(),
        );
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            for (idx, (title, desc, url)) in search_removal_tools().into_iter().enumerate() {
                let col = &mut cols[idx % 2];
                card_frame(&p).show(col, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(egui::RichText::new(title).strong());
                    ui.label(egui::RichText::new(desc).size(11.5).color(p.text_muted));
                    ui.add_space(4.0);
                    if ui.small_button("Open Removal Form").clicked() {
                        let _ = open::that(url);
                    }
                });
                col.add_space(6.0);
            }
        });
    }

    fn draw_reports(&mut self, ui: &mut egui::Ui) {
        let p = self.palette;
        section_header(
            ui,
            &p,
            "AI Privacy Report & Multi-Format Export",
            "Generate an offline risk plan or connect local Ollama / OpenAI-compatible models, then export Markdown, HTML, JSON, or CSV.",
        );

        card_frame(&p).show(ui, |ui| {
            egui::CollapsingHeader::new(
                "Optional BYO AI Settings (Local Ollama, LM Studio, or OpenAI-Compatible)",
            )
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Presets:").size(11.5).color(p.text_muted));
                    for (label, ep, model) in [
                        ("Ollama Local", "http://localhost:11434/v1/chat/completions", "llama3.2"),
                        ("LM Studio", "http://localhost:1234/v1/chat/completions", "local-model"),
                        ("OpenAI", "https://api.openai.com/v1/chat/completions", "gpt-4o-mini"),
                        ("OpenRouter", "https://openrouter.ai/api/v1/chat/completions", "openai/gpt-4o-mini"),
                    ] {
                        if ui.small_button(label).clicked() {
                            self.vault.ai.endpoint = ep.to_string();
                            self.vault.ai.model = model.to_string();
                        }
                    }
                });
                ui.add_space(4.0);
                egui::Grid::new("ai_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Chat Completions Endpoint:");
                        ui.text_edit_singleline(&mut self.vault.ai.endpoint);
                        ui.end_row();
                        ui.label("Model:");
                        ui.text_edit_singleline(&mut self.vault.ai.model);
                        ui.end_row();
                        ui.label("API Key (optional for local):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.vault.ai.api_key).password(true),
                        );
                        ui.end_row();
                    });
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add(accent_button("Generate Offline Plan", &p)).clicked() {
                    self.vault.ai_narrative = generate_offline_ai_summary(&self.vault);
                    self.persist();
                    self.set_toast("Generated offline privacy action plan.", false);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Generate with BYO AI"))
                    .clicked()
                {
                    self.busy = true;
                    self.active_job = "Generating AI Report".to_string();
                    let vault_c = self.vault.clone();
                    let ai_c = self.vault.ai.clone();
                    let tx = self.tx.clone();
                    let ctx_c = ui.ctx().clone();
                    self.push_log("Generating AI narrative...");
                    self.rt.spawn(async move {
                        let res = generate_byo_ai_narrative(&vault_c, &ai_c)
                            .await
                            .map_err(|e| e.to_string());
                        let _ = tx.send(WorkerMsg::AiDone(res));
                        ctx_c.request_repaint();
                    });
                }
                if ui.button("Export Markdown (.md)").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.md")
                        .save_file()
                    {
                        let _ = std::fs::write(&path, render_markdown_report(&self.vault));
                        let msg = format!("Exported Markdown to {}", path.display());
                        self.push_log(&msg);
                        self.set_toast(msg, false);
                    }
                }
                if ui.button("Export HTML (.html)").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.html")
                        .save_file()
                    {
                        let _ = std::fs::write(&path, render_html_report(&self.vault));
                        let msg = format!("Exported HTML to {}", path.display());
                        self.push_log(&msg);
                        self.set_toast(msg, false);
                    }
                }
                if ui.button("Export JSON (.json)").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("FxckPrivicy_Guard_Report.json")
                        .save_file()
                    {
                        let _ = std::fs::write(&path, render_json_report(&self.vault));
                        let msg = format!("Exported JSON to {}", path.display());
                        self.push_log(&msg);
                        self.set_toast(msg, false);
                    }
                }
                if ui.button("Copy Report").clicked() {
                    let content = match self.report_preview {
                        ReportPreviewMode::Markdown => render_markdown_report(&self.vault),
                        ReportPreviewMode::Json => render_json_report(&self.vault),
                    };
                    ui.ctx().copy_text(content);
                    self.set_toast("Copied report to clipboard.", false);
                }
            });
        });

        ui.add_space(8.0);
        egui::ScrollArea::vertical()
            .id_salt("report_scroll")
            .show(ui, |ui| {
                card_frame(&p).show(ui, |ui| {
                    ui.label(egui::RichText::new("Action Plan Narrative (Editable)").strong());
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut self.vault.ai_narrative)
                            .desired_width(f32::INFINITY)
                            .desired_rows(10),
                    );
                });

                ui.add_space(8.0);
                card_frame(&p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Live Report Preview").strong());
                        ui.selectable_value(
                            &mut self.report_preview,
                            ReportPreviewMode::Markdown,
                            "Markdown",
                        );
                        ui.selectable_value(
                            &mut self.report_preview,
                            ReportPreviewMode::Json,
                            "JSON (AI-Ready)",
                        );
                    });
                    ui.add_space(4.0);
                    let preview = match self.report_preview {
                        ReportPreviewMode::Markdown => render_markdown_report(&self.vault),
                        ReportPreviewMode::Json => render_json_report(&self.vault),
                    };
                    ui.monospace(preview);
                });
            });
    }
}

impl eframe::App for GuardApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.handle_shortcuts(ui.ctx());

        let sidebar_frame = egui::Frame::new()
            .fill(self.palette.bg_sidebar)
            .stroke(egui::Stroke::new(1.0, self.palette.border))
            .inner_margin(egui::Margin::symmetric(12, 8));

        egui::Panel::left("fpg_sidebar")
            .frame(sidebar_frame)
            .resizable(false)
            .min_size(236.0)
            .show(ui, |ui| {
                self.draw_sidebar(ui);
            });

        let main_frame = egui::Frame::new()
            .fill(self.palette.bg_canvas)
            .inner_margin(egui::Margin::symmetric(18, 14));

        egui::CentralPanel::default()
            .frame(main_frame)
            .show(ui, |ui| {
                self.draw_toast(ui);
                match self.tab {
                    Tab::Dashboard => self.draw_dashboard(ui),
                    Tab::IdentityScan => self.draw_identity_scan(ui),
                    Tab::FootprintVault => self.draw_vault(ui),
                    Tab::DataExplorer => self.draw_data_explorer(ui),
                    Tab::DataBrokers => self.draw_brokers(ui),
                    Tab::DorksRemoval => self.draw_dorks(ui),
                    Tab::AiReport => self.draw_reports(ui),
                }
            });
    }
}
