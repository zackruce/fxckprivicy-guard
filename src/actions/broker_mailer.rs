use crate::catalog::BrokerInfo;
use crate::models::{IdentityProfile, SmtpConfig};
use anyhow::Result;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use url::Url;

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
    let mut url = Url::parse(&format!("mailto:{to}")).ok()?;
    url.query_pairs_mut()
        .append_pair("subject", &subject)
        .append_pair("body", &body);
    Some(url.to_string())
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

    let from_addr = if smtp.from_email.trim().is_empty() {
        smtp.username.trim()
    } else {
        smtp.from_email.trim()
    };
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

    let email = Message::builder()
        .from(format!("{from_name} <{from_addr}>").parse()?)
        .to(broker.email.trim().parse()?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body)?;

    let creds = Credentials::new(smtp.username.trim().to_string(), smtp.password.clone());
    let mailer: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(smtp.host.trim())?
            .port(smtp.port)
            .credentials(creds)
            .build();

    mailer.send(email).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_clean_erasure_email_and_mailto() {
        let broker = BrokerInfo {
            id: "demo-broker".into(),
            name: "Demo Broker".into(),
            email: "privacy@demobroker.example".into(),
            website: "https://demobroker.example".into(),
            opt_out_url: "https://demobroker.example/optout".into(),
            region: "us".into(),
            category: "people-search".into(),
            countries: vec![],
            notes: String::new(),
        };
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
    }
}
