use crate::catalog::Catalog;
use crate::models::{Confidence, Decision, Finding, FindingKind, ImapConfig, ItemStatus};
use crate::vault::{enrich_finding, make_finding_id};
use anyhow::{Context, Result};
use chrono::Utc;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_native_tls::TlsConnector;

const IMAP_IO_TIMEOUT: Duration = Duration::from_secs(20);

async fn read_until_tag<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    tag: &str,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = timeout(IMAP_IO_TIMEOUT, reader.read_line(&mut line))
            .await
            .context("IMAP read timed out")??;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        let is_done = trimmed.starts_with(tag);
        lines.push(trimmed);
        if is_done {
            break;
        }
    }
    Ok(lines)
}

fn quote_imap(s: &str) -> String {
    let sanitized: String = s.chars().filter(|&c| c != '\r' && c != '\n' && c != '\0').collect();
    let escaped = sanitized.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn extract_email_domain(from_header: &str) -> Option<(String, String)> {
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    let re = EMAIL_RE.get_or_init(|| Regex::new(r"[\w.+\-]+@([\w.\-]+\.[a-zA-Z]{2,})").unwrap());
    let cap = re.captures(from_header)?;
    let full = cap.get(0)?.as_str().to_lowercase();
    let dom = cap.get(1)?.as_str().to_lowercase();
    let parts: Vec<&str> = dom.split('.').collect();
    let root = if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        dom
    };
    Some((full, root))
}

pub async fn scan_imap_signups(catalog: &Catalog, cfg: &ImapConfig) -> Result<Vec<Finding>> {
    if cfg.host.trim().is_empty() || cfg.username.trim().is_empty() || cfg.password.is_empty() {
        anyhow::bail!("IMAP host, username, and app password are required.");
    }

    let addr = format!("{}:{}", cfg.host.trim(), cfg.port);
    let tcp = timeout(IMAP_IO_TIMEOUT, TcpStream::connect(&addr))
        .await
        .with_context(|| format!("Timed out connecting to {addr}"))?
        .with_context(|| format!("Failed connecting to {addr}"))?;
    let tls_cx = TlsConnector::from(native_tls::TlsConnector::new()?);
    let tls_stream = timeout(IMAP_IO_TIMEOUT, tls_cx.connect(cfg.host.trim(), tcp))
        .await
        .context("TLS handshake with IMAP server timed out")?
        .with_context(|| "TLS handshake with IMAP server failed")?;

    let (read_half, mut write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);

    // Read server greeting
    let mut greeting = String::new();
    timeout(IMAP_IO_TIMEOUT, reader.read_line(&mut greeting))
        .await
        .context("IMAP greeting timed out")??;

    // Login
    let login_cmd = format!(
        "A001 LOGIN {} {}\r\n",
        quote_imap(cfg.username.trim()),
        quote_imap(&cfg.password)
    );
    write_half.write_all(login_cmd.as_bytes()).await?;
    let login_resp = read_until_tag(&mut reader, "A001 ").await?;
    if !login_resp.last().is_some_and(|l| l.contains("A001 OK")) {
        anyhow::bail!(
            "IMAP login rejected: {}",
            login_resp.last().cloned().unwrap_or_default()
        );
    }

    // Strictly read-only mailbox open
    write_half.write_all(b"A002 EXAMINE INBOX\r\n").await?;
    let _ = read_until_tag(&mut reader, "A002 ").await?;

    // Search common account registration subjects
    let search_cmd = "A003 SEARCH OR SUBJECT \"verify\" OR SUBJECT \"welcome\" OR SUBJECT \"confirm\" SUBJECT \"activate\"\r\n";
    write_half.write_all(search_cmd.as_bytes()).await?;
    let search_lines = read_until_tag(&mut reader, "A003 ").await?;

    let mut msg_ids: Vec<String> = Vec::new();
    for line in search_lines {
        if let Some(rest) = line.strip_prefix("* SEARCH") {
            for tok in rest.split_whitespace() {
                if tok.chars().all(|c| c.is_ascii_digit()) {
                    msg_ids.push(tok.to_string());
                }
            }
        }
    }

    // Take most recent N messages
    let cap = cfg.max_messages.clamp(10, 1000);
    if msg_ids.len() > cap {
        msg_ids = msg_ids[msg_ids.len() - cap..].to_vec();
    }

    let mut findings = Vec::new();
    let mut seen_domains = HashSet::new();
    let now = Utc::now().format("%Y-%m-%d").to_string();

    for (idx, chunk) in msg_ids.chunks(25).enumerate() {
        let seq = chunk.join(",");
        let tag = format!("F{idx:03}");
        let fetch_cmd =
            format!("{tag} FETCH {seq} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n");
        write_half.write_all(fetch_cmd.as_bytes()).await?;
        let lines = read_until_tag(&mut reader, &format!("{tag} ")).await?;

        let mut cur_from = String::new();
        let mut cur_subj = String::new();
        let mut cur_date = String::new();

        for l in lines {
            if l.starts_with("* ") && l.contains("FETCH") {
                cur_from.clear();
                cur_subj.clear();
                cur_date.clear();
            } else if l.to_ascii_lowercase().starts_with("from:") {
                cur_from = l[5..].trim().to_string();
            } else if l.to_ascii_lowercase().starts_with("subject:") {
                cur_subj = l[8..].trim().to_string();
            } else if l.to_ascii_lowercase().starts_with("date:") {
                cur_date = l[5..].trim().to_string();
            } else if l.trim() == ")" && !cur_from.is_empty() {
                if let Some((_sender_addr, root_dom)) = extract_email_domain(&cur_from) {
                    if !matches!(
                        root_dom.as_str(),
                        "gmail.com" | "outlook.com" | "yahoo.com" | "icloud.com"
                    ) && seen_domains.insert(root_dom.clone())
                    {
                        let platform = root_dom
                            .split('.')
                            .next()
                            .unwrap_or(&root_dom)
                            .to_string();
                        let id = make_finding_id(
                            &FindingKind::InboxSignup,
                            &root_dom,
                            cfg.username.trim(),
                        );
                        findings.push(enrich_finding(
                            Finding {
                                id,
                                kind: FindingKind::InboxSignup,
                                identifier: cfg.username.trim().to_string(),
                                platform,
                                domain: root_dom.clone(),
                                url: format!("https://{root_dom}"),
                                sources: vec!["imap_inbox".to_string()],
                                metadata: format!("subject={cur_subj}; date={cur_date}"),
                                confidence: Confidence::High,
                                is_nsfw: false,
                                deletion_url: String::new(),
                                export_url: String::new(),
                                deactivate_url: String::new(),
                                difficulty: String::new(),
                                deletion_notes: String::new(),
                                decision: Decision::Pending,
                                status: ItemStatus::Open,
                                discovered_at: now.clone(),
                            },
                            catalog,
                        ));
                    }
                }
            }
        }
    }

    let _ = write_half.write_all(b"A999 LOGOUT\r\n").await;
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_imap_strips_crlf_and_escapes_quotes() {
        assert_eq!(quote_imap("user\r\nA002 DELETE INBOX"), "\"userA002 DELETE INBOX\"");
        assert_eq!(quote_imap("pa\"ss\\wd"), "\"pa\\\"ss\\\\wd\"");
    }

    #[test]
    fn extract_email_domain_parses_root_domain() {
        let (addr, root) = extract_email_domain("Team <no-reply@mail.github.com>").unwrap();
        assert_eq!(addr, "no-reply@mail.github.com");
        assert_eq!(root, "github.com");
    }
}
