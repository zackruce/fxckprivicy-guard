use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    Username,
    Email,
    Breach,
    InboxSignup,
    WebTrace,
    ArchiveAccount,
}

impl FindingKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Username => "Username",
            Self::Email => "Email",
            Self::Breach => "Breach",
            Self::InboxSignup => "Inbox Signup",
            Self::WebTrace => "Web Trace",
            Self::ArchiveAccount => "Saved/Export",
        }
    }

    pub fn all() -> &'static [FindingKind] {
        &[
            FindingKind::Username,
            FindingKind::Email,
            FindingKind::Breach,
            FindingKind::InboxSignup,
            FindingKind::WebTrace,
            FindingKind::ArchiveAccount,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Medium,
    Low,
    FalsePositive,
}

impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::FalsePositive => "FALSE POSITIVE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Pending,
    Keep,
    ScrubAndKeep,
    Delete,
    NotMine,
}

impl Decision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Keep => "Keep",
            Self::ScrubAndKeep => "Scrub & Keep",
            Self::Delete => "Delete",
            Self::NotMine => "Not Mine",
        }
    }

    pub fn all() -> &'static [Decision] {
        &[
            Decision::Pending,
            Decision::Delete,
            Decision::ScrubAndKeep,
            Decision::Keep,
            Decision::NotMine,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemStatus {
    Open,
    Wiped,
    Deleted,
    Ignored,
}

impl ItemStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Wiped => "Wiped",
            Self::Deleted => "Deleted",
            Self::Ignored => "Ignored",
        }
    }

    pub fn all() -> &'static [ItemStatus] {
        &[
            ItemStatus::Open,
            ItemStatus::Wiped,
            ItemStatus::Deleted,
            ItemStatus::Ignored,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    VerifiedGone,
    StillPresent,
    ProbeError,
}

impl VerificationStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::VerifiedGone => "Verified Gone",
            Self::StillPresent => "Still Present",
            Self::ProbeError => "Probe Error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub kind: FindingKind,
    pub identifier: String,
    pub platform: String,
    pub domain: String,
    pub url: String,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub metadata: String,
    pub confidence: Confidence,
    #[serde(default)]
    pub is_nsfw: bool,
    #[serde(default)]
    pub deletion_url: String,
    #[serde(default)]
    pub export_url: String,
    #[serde(default)]
    pub deactivate_url: String,
    #[serde(default)]
    pub difficulty: String,
    #[serde(default)]
    pub deletion_notes: String,
    pub decision: Decision,
    pub status: ItemStatus,
    #[serde(default)]
    pub discovered_at: String,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_verified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub verification_status: Option<VerificationStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrokerStatus {
    NotSent,
    Emailed,
    FormRequired,
    ConfirmedDeleted,
    Escalated,
}

impl BrokerStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotSent => "Not Sent",
            Self::Emailed => "Emailed",
            Self::FormRequired => "Form Required",
            Self::ConfirmedDeleted => "Deleted",
            Self::Escalated => "Escalated",
        }
    }

    pub fn all() -> &'static [BrokerStatus] {
        &[
            BrokerStatus::NotSent,
            BrokerStatus::Emailed,
            BrokerStatus::FormRequired,
            BrokerStatus::ConfirmedDeleted,
            BrokerStatus::Escalated,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerRecord {
    pub broker_id: String,
    pub status: BrokerStatus,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveRow {
    pub category: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub source_name: String,
    pub source_path: String,
    pub imported_at: String,
    pub total_items: usize,
    #[serde(default)]
    pub category_counts: Vec<(String, usize)>,
    #[serde(default)]
    pub sample_rows: Vec<ArchiveRow>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityProfile {
    #[serde(default)]
    pub usernames: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub full_names: Vec<String>,
    #[serde(default)]
    pub phones: Vec<String>,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub state_region: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub from_name: String,
    #[serde(default)]
    pub from_email: String,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: "smtp.gmail.com".to_string(),
            port: 587,
            username: String::new(),
            password: String::new(),
            from_name: String::new(),
            from_email: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImapConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub max_messages: usize,
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            host: "imap.gmail.com".to_string(),
            port: 993,
            username: String::new(),
            password: String::new(),
            max_messages: 200,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key: String,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://localhost:11434/v1/chat/completions".to_string(),
            model: "llama3.2".to_string(),
            api_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub timestamp: DateTime<Utc>,
    pub overall_score: u8,
    pub finding_count: usize,
    pub active_broker_count: usize,
    #[serde(default)]
    pub finding_ids: Vec<String>,
    #[serde(default)]
    pub deleted_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDelta {
    pub from_timestamp: DateTime<Utc>,
    pub to_timestamp: DateTime<Utc>,
    pub from_score: u8,
    pub to_score: u8,
    pub score_delta: i16,
    pub new: Vec<String>,
    pub resolved: Vec<String>,
    pub reappeared_after_deletion: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrivacyVault {
    #[serde(default)]
    pub identity: IdentityProfile,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub broker_records: HashMap<String, BrokerRecord>,
    #[serde(default)]
    pub archives: Vec<ArchiveSummary>,
    #[serde(default)]
    pub ai_narrative: String,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub imap: ImapConfig,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub scan_history: Vec<ScanSnapshot>,
}
