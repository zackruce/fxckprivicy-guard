use crate::catalog::{AuthorityInfo, BrokerInfo};
use crate::models::{BrokerRecord, BrokerStatus, IdentityProfile, SmtpConfig};
use crate::net_guard::percent_encode_url_component;
use anyhow::Result;
use chrono::{NaiveDate, NaiveDateTime};
use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// Resolves the best sender email address: `smtp.from_email` -> `smtp.username` (if email-like)
/// -> `identity.emails[0]` -> `smtp.username`.
pub fn resolve_sender_email<'a>(smtp: &'a SmtpConfig, identity: &'a IdentityProfile) -> &'a str {
    let from = smtp.from_email.trim();
    if !from.is_empty() {
        return from;
    }
    let user = smtp.username.trim();
    if user.contains('@') {
        return user;
    }
    if let Some(first) = identity.emails.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return first;
    }
    user
}

pub fn build_erasure_email(
    broker: &BrokerInfo,
    identity: &IdentityProfile,
    reply_email: &str,
) -> (String, String) {
    let full_name = identity
        .full_names
        .first()
        .cloned()
        .unwrap_or_else(|| "Data Subject".to_string());
    let location = if !identity.state_region.is_empty() && !identity.country.is_empty() {
        format!("{}, {}", identity.state_region, identity.country)
    } else if !identity.country.is_empty() {
        identity.country.clone()
    } else {
        "Applicable Jurisdiction".to_string()
    };

    let subject = format!("Formal Data Erasure & Opt-Out Request — {full_name}");

    let all_emails = if identity.emails.is_empty() {
        if reply_email.trim().is_empty() {
            "N/A".to_string()
        } else {
            reply_email.to_string()
        }
    } else {
        identity.emails.join(", ")
    };
    let phones = if identity.phones.is_empty() {
        "N/A".to_string()
    } else {
        identity.phones.join(", ")
    };
    let names = if identity.full_names.is_empty() {
        full_name.clone()
    } else {
        identity.full_names.join(" / ")
    };

    let body = format!(
        "Hello {broker_name} Privacy Team,\n\n\
I am writing to formally exercise my right to erasure, deletion, and opt-out of the sale or sharing of my personal information under applicable data protection laws (including GDPR Article 17, CCPA/CPRA, and other regional privacy statutes where applicable).\n\n\
Please permanently delete all personal records, profiles, contact details, inferences, and non-exempt copies associated with me, and suppress my identity from future resale or directory publication:\n\n\
- Full Name(s): {names}\n\
- Email Address(es): {all_emails}\n\
- Phone Number(s): {phones}\n\
- Location / Region: {location}\n\n\
Please confirm in writing once deletion and suppression are complete, or let me know if any minimal verification is required.\n\n\
Regards,\n\
{full_name}\n\
{reply_email}\n",
        broker_name = broker.name,
    );

    (subject, body)
}

/// Builds an RFC 6068 compliant `mailto:` URL using `%20` percent-encoding instead of `+`.
pub fn format_mailto(to: &str, subject: &str, body: &str) -> Option<String> {
    let recipient = to.trim();
    if recipient.is_empty() || !recipient.contains('@') {
        return None;
    }
    let subj_enc = percent_encode_url_component(subject);
    let body_enc = percent_encode_url_component(body);
    Some(format!("mailto:{recipient}?subject={subj_enc}&body={body_enc}"))
}

pub fn build_mailto_url(
    broker: &BrokerInfo,
    identity: &IdentityProfile,
    reply_email: &str,
) -> Option<String> {
    let to = broker.email.trim();
    if to.is_empty() {
        return None;
    }
    let (subject, body) = build_erasure_email(broker, identity, reply_email);
    format_mailto(to, &subject, &body)
}

/// Parses both `%Y-%m-%d` and `%Y-%m-%d %H:%M` date formats stored in `BrokerRecord.updated_at`.
pub fn parse_broker_date(updated_at: &str) -> Option<NaiveDate> {
    let s = updated_at.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M") {
        return Some(dt.date());
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(d);
    }
    if s.len() >= 10
        && let Ok(d) = NaiveDate::parse_from_str(&s[..10], "%Y-%m-%d")
    {
        return Some(d);
    }
    None
}

/// Statutory response window: 45 days for US CCPA, 30 days for EU/UK GDPR and default.
pub fn statutory_deadline_days(broker: &BrokerInfo) -> i64 {
    if broker.region.eq_ignore_ascii_case("us") {
        45
    } else {
        30
    }
}

/// Returns `Some(days_elapsed)` if the broker record is `Emailed` and past its statutory deadline.
pub fn broker_overdue_days(
    broker: &BrokerInfo,
    record: &BrokerRecord,
    today: NaiveDate,
) -> Option<i64> {
    if record.status != BrokerStatus::Emailed {
        return None;
    }
    let sent_date = parse_broker_date(&record.updated_at)?;
    let elapsed = (today - sent_date).num_days();
    if elapsed > statutory_deadline_days(broker) {
        Some(elapsed)
    } else {
        None
    }
}

/// Generates a follow-up / regulatory escalation template for an overdue broker.
pub fn build_escalation_email(
    broker: &BrokerInfo,
    record: &BrokerRecord,
    identity: &IdentityProfile,
    authority: Option<&AuthorityInfo>,
    reply_email: &str,
) -> (String, String) {
    let full_name = identity
        .full_names
        .first()
        .cloned()
        .unwrap_or_else(|| "Data Subject".to_string());
    let deadline = statutory_deadline_days(broker);
    let sent_on = if record.updated_at.trim().is_empty() {
        "previously recorded date"
    } else {
        record.updated_at.trim()
    };
    let (reg_name, reg_law, reg_web) = match authority {
        Some(a) => (
            if a.acronym.is_empty() {
                a.authority.clone()
            } else {
                format!("{} ({})", a.authority, a.acronym)
            },
            a.law.clone(),
            a.website.clone(),
        ),
        None => (
            "the relevant Data Protection Authority".to_string(),
            "GDPR / CCPA".to_string(),
            String::new(),
        ),
    };
    let subject = format!(
        "OVERDUE Data Erasure Escalation Notice ({deadline}-day statutory limit) — {full_name}"
    );
    let reg_line = if reg_web.is_empty() {
        format!("Regulator: {reg_name} ({reg_law})")
    } else {
        format!("Regulator: {reg_name} ({reg_law}) — {reg_web}")
    };
    let body = format!(
        "Hello {broker_name} Privacy & Legal Compliance Team,\n\n\
On {sent_on}, I submitted a formal data erasure and opt-out request under {reg_law}. More than {deadline} days have elapsed without confirmation of deletion.\n\n\
Please treat this message as a final notice prior to filing a formal regulatory complaint with {reg_name}.\n\
{reg_line}\n\n\
- Full Name: {full_name}\n\
- Contact Email: {reply_email}\n\
- Original Request Date: {sent_on}\n\
- Notes / Reference: {notes}\n\n\
Please confirm permanent erasure and suppression in writing within 7 business days.\n\n\
Regards,\n\
{full_name}\n\
{reply_email}\n",
        broker_name = broker.name,
        notes = if record.notes.trim().is_empty() {
            "N/A"
        } else {
            record.notes.trim()
        }
    );
    (subject, body)
}

pub fn build_escalation_mailto(
    broker: &BrokerInfo,
    record: &BrokerRecord,
    identity: &IdentityProfile,
    authority: Option<&AuthorityInfo>,
    reply_email: &str,
) -> Option<String> {
    let to = broker.email.trim();
    if to.is_empty() {
        return None;
    }
    let (subj, body) = build_escalation_email(broker, record, identity, authority, reply_email);
    format_mailto(to, &subj, &body)
}

pub fn build_smtp_transport(smtp: &SmtpConfig) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    let creds = Credentials::new(smtp.username.trim().to_string(), smtp.password.clone());
    let host = smtp.host.trim();
    let builder = if smtp.port == 465 {
        // Implicit TLS (SMTPS)
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)?
    } else {
        // Explicit STARTTLS (587, 25, etc.)
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?
    };
    Ok(builder.port(smtp.port).credentials(creds).build())
}

pub async fn send_erasure_email(
    smtp: &SmtpConfig,
    broker: &BrokerInfo,
    identity: &IdentityProfile,
) -> Result<()> {
    if broker.email.trim().is_empty() {
        anyhow::bail!(
            "Broker {} has no direct privacy email; use web opt-out URL.",
            broker.name
        );
    }
    if smtp.host.trim().is_empty() || smtp.username.trim().is_empty() || smtp.password.is_empty() {
        anyhow::bail!("SMTP host, username, and app password are required.");
    }

    let from_addr = resolve_sender_email(smtp, identity);
    let from_name = if smtp.from_name.trim().is_empty() {
        identity
            .full_names
            .first()
            .map(|s| s.as_str())
            .unwrap_or("Privacy Request")
    } else {
        smtp.from_name.trim()
    };

    let (subject, body) = build_erasure_email(broker, identity, from_addr);

    let from_mailbox = Mailbox::new(Some(from_name.to_string()), from_addr.parse()?);
    let email = Message::builder()
        .from(from_mailbox)
        .to(broker.email.trim().parse()?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)?;

    let mailer = build_smtp_transport(smtp)?;
    mailer.send(email).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_broker(region: &str) -> BrokerInfo {
        BrokerInfo {
            id: "demo-broker".into(),
            name: "Demo Broker".into(),
            email: "privacy@demobroker.example".into(),
            website: "https://demobroker.example".into(),
            opt_out_url: "https://demobroker.example/optout".into(),
            region: region.into(),
            category: "people-search".into(),
            countries: vec![],
            notes: String::new(),
        }
    }

    #[test]
    fn builds_clean_erasure_email_and_rfc6068_mailto() {
        let broker = demo_broker("us");
        let id = IdentityProfile {
            full_names: vec!["Alex Rivera".into()],
            emails: vec!["alex@example.com".into()],
            phones: vec!["+1 555 010 2020".into()],
            country: "United States".into(),
            state_region: "California".into(),
            ..Default::default()
        };
        let (subj, body) = build_erasure_email(&broker, &id, "alex@example.com");
        assert!(subj.contains("Alex Rivera"));
        assert!(body.contains("Demo Broker Privacy Team"));
        assert!(body.contains("California, United States"));
        assert!(!body.contains("        I am writing"));

        let mailto = build_mailto_url(&broker, &id, "alex@example.com").expect("mailto");
        assert!(mailto.starts_with("mailto:privacy@demobroker.example?"));
        assert!(mailto.contains("%20"), "RFC 6068 mailto must use %20 for spaces");
        assert!(
            !mailto.contains('+'),
            "RFC 6068 mailto must not contain form '+' space encoding"
        );
    }

    #[test]
    fn smtp_port_465_and_587_transport_and_sender_fallback() {
        let id = IdentityProfile {
            full_names: vec!["Rivera, Alex".into()],
            emails: vec!["fallback@example.com".into()],
            ..Default::default()
        };
        let smtp_no_from = SmtpConfig {
            host: "smtp.example.com".into(),
            port: 465,
            username: "login_user_no_at".into(),
            password: "pw".into(),
            from_name: String::new(),
            from_email: String::new(),
        };
        assert_eq!(resolve_sender_email(&smtp_no_from, &id), "fallback@example.com");
        assert!(build_smtp_transport(&smtp_no_from).is_ok());

        let smtp_587 = SmtpConfig {
            port: 587,
            from_email: "custom@example.com".into(),
            ..smtp_no_from
        };
        assert_eq!(resolve_sender_email(&smtp_587, &id), "custom@example.com");
        assert!(build_smtp_transport(&smtp_587).is_ok());

        // Quoted display name with comma works via Mailbox::new
        let mb = Mailbox::new(
            Some("Rivera, Alex".to_string()),
            "custom@example.com".parse().unwrap(),
        );
        assert!(mb.to_string().contains("custom@example.com"));
    }

    #[test]
    fn broker_date_parsing_overdue_deadlines_and_escalation() {
        assert_eq!(
            parse_broker_date("2026-01-15"),
            Some(NaiveDate::from_ymd_opt(2026, 1, 15).unwrap())
        );
        assert_eq!(
            parse_broker_date("2026-01-15 14:30"),
            Some(NaiveDate::from_ymd_opt(2026, 1, 15).unwrap())
        );

        let eu_broker = demo_broker("eu");
        let us_broker = demo_broker("us");
        let rec = BrokerRecord {
            broker_id: "demo-broker".into(),
            status: BrokerStatus::Emailed,
            updated_at: "2026-01-01 10:00".into(),
            notes: "Ticket #42".into(),
        };
        let day_35 = NaiveDate::from_ymd_opt(2026, 2, 5).unwrap();
        assert_eq!(broker_overdue_days(&eu_broker, &rec, day_35), Some(35));
        assert_eq!(broker_overdue_days(&us_broker, &rec, day_35), None);

        let day_50 = NaiveDate::from_ymd_opt(2026, 2, 20).unwrap();
        assert_eq!(broker_overdue_days(&us_broker, &rec, day_50), Some(50));

        let auth = AuthorityInfo {
            country: "United Kingdom".into(),
            code: "GB".into(),
            region: "United Kingdom".into(),
            authority: "Information Commissioner's Office".into(),
            acronym: "ICO".into(),
            law: "UK GDPR".into(),
            website: "https://ico.org.uk".into(),
        };
        let (subj, body) = build_escalation_email(
            &eu_broker,
            &rec,
            &IdentityProfile::default(),
            Some(&auth),
            "me@example.com",
        );
        assert!(subj.contains("OVERDUE"));
        assert!(body.contains("ICO"));
        assert!(body.contains("Ticket #42"));
    }
}
