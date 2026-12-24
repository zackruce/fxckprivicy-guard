use crate::catalog::Catalog;
use crate::models::{Confidence, Decision, Finding, FindingKind, ImapConfig, ItemStatus};
use crate::vault::{enrich_finding, make_finding_id};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_native_tls::TlsConnector;

const IMAP_IO_TIMEOUT: Duration = Duration::from_secs(20);
const IMAP_MAX_LINE_BYTES: usize = 64 * 1024;
const IMAP_MAX_LITERAL_BYTES: usize = 256 * 1024;
const IMAP_MAX_LINES_PER_RESPONSE: usize = 5_000;

const MULTI_PART_TLDS: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.br", "org.br", "net.br", "gov.br",
    "co.nz", "org.nz", "net.nz", "govt.nz",
    "co.in", "org.in", "net.in", "gov.in", "ac.in",
    "co.za", "org.za", "gov.za",
    "com.sg", "com.hk", "co.kr", "com.mx", "com.tr", "com.tw", "com.cn",
];

/// Normalizes a hostname into its registrable domain, preserving common two-part public suffixes
/// such as `co.uk`, `com.au`, `org.uk`, `co.jp`, `com.br`, `co.nz`, and `co.in`.
pub fn normalize_registrable_domain(host: &str) -> String {
    let dom = host.trim().trim_end_matches('.').to_lowercase();
    let parts: Vec<&str> = dom.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return dom;
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if MULTI_PART_TLDS.contains(&last_two.as_str()) {
        if parts.len() >= 3 {
            format!("{}.{last_two}", parts[parts.len() - 3])
        } else {
            last_two
        }
    } else {
        last_two
    }
}

/// Parses an RFC 3501 trailing literal marker `{N}` or `{N+}` at the end of a response line.
fn parse_trailing_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('}') {
        return None;
    }
    let open = trimmed.rfind('{')?;
    let inside = &trimmed[open + 1..trimmed.len() - 1];
    let digits = inside.strip_suffix('+').unwrap_or(inside);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    io_timeout: Duration,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = timeout(io_timeout, reader.fill_buf())
            .await
            .context("IMAP read timed out")??;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                bail!("IMAP response line exceeded {max_bytes} bytes");
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len().saturating_add(len) > max_bytes {
                bail!("IMAP response line exceeded {max_bytes} bytes");
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    let line = String::from_utf8_lossy(&buf)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    Ok(Some(line))
}

async fn read_exact_timed<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    len: usize,
    io_timeout: Duration,
) -> Result<Vec<u8>> {
    if len > IMAP_MAX_LITERAL_BYTES {
        bail!("IMAP literal of {len} bytes exceeded maximum of {IMAP_MAX_LITERAL_BYTES} bytes");
    }
    let mut buf = vec![0u8; len];
    timeout(io_timeout, reader.read_exact(&mut buf))
        .await
        .context("IMAP literal read timed out")?
        .context("Unexpected EOF while reading IMAP literal")?;
    Ok(buf)
}

async fn write_all_timed<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> Result<()> {
    timeout(io_timeout, writer.write_all(data))
        .await
        .context("IMAP write timed out")??;
    Ok(())
}

/// Reads an RFC 3501 IMAP response until the tagged completion line (`{tag} OK|NO|BAD ...`),
/// honoring `{N}` literal byte counts and returning an explicit error on premature EOF or
/// tagged `NO`/`BAD` responses.
async fn read_until_tag_with_limits<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    tag: &str,
    max_line_bytes: usize,
    max_lines: usize,
    io_timeout: Duration,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let tag_prefix = if tag.ends_with(' ') {
        tag.to_string()
    } else {
        format!("{tag} ")
    };

    loop {
        let Some(trimmed) = read_bounded_line(reader, max_line_bytes, io_timeout).await? else {
            bail!("IMAP connection closed (EOF) before tagged response '{tag_prefix}'");
        };
        if lines.len() >= max_lines {
            bail!("IMAP response exceeded maximum of {max_lines} lines");
        }

        let literal_len = parse_trailing_literal_len(&trimmed);
        let is_done = literal_len.is_none() && trimmed.starts_with(&tag_prefix);
        lines.push(trimmed);

        if let Some(lit_len) = literal_len {
            let lit_bytes = read_exact_timed(reader, lit_len, io_timeout).await?;
            let lit_text = String::from_utf8_lossy(&lit_bytes);
            for lit_line in lit_text.split('\n') {
                if lines.len() >= max_lines {
                    bail!("IMAP response exceeded maximum of {max_lines} lines");
                }
                lines.push(lit_line.trim_end_matches('\r').to_string());
            }
            continue;
        }

        if is_done {
            let status_line = lines.last().map(String::as_str).unwrap_or_default();
            let rest = status_line.strip_prefix(&tag_prefix).unwrap_or("");
            let status_word = rest.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
            match status_word.as_str() {
                "OK" => return Ok(lines),
                "NO" | "BAD" => bail!("IMAP command failed: {status_line}"),
                _ => bail!("Unexpected IMAP tagged status: {status_line}"),
            }
        }
    }
}

async fn read_until_tag<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    tag: &str,
) -> Result<Vec<String>> {
    read_until_tag_with_limits(
        reader,
        tag,
        IMAP_MAX_LINE_BYTES,
        IMAP_MAX_LINES_PER_RESPONSE,
        IMAP_IO_TIMEOUT,
    )
    .await
}

fn quote_imap(s: &str) -> String {
    let sanitized: String = s
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    let escaped = sanitized.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn extract_email_domain(from_header: &str) -> Option<(String, String)> {
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    let re = EMAIL_RE.get_or_init(|| Regex::new(r"[\w.+\-]+@([\w.\-]+\.[a-zA-Z]{2,})").unwrap());
    let cap = re.captures(from_header)?;
    let full = cap.get(0)?.as_str().to_lowercase();
    let dom = cap.get(1)?.as_str().to_lowercase();
    let root = normalize_registrable_domain(&dom);
    Some((full, root))
}

pub async fn scan_imap_signups(catalog: &Catalog, cfg: &ImapConfig) -> Result<Vec<Finding>> {
    if cfg.host.trim().is_empty() || cfg.username.trim().is_empty() || cfg.password.is_empty() {
        bail!("IMAP host, username, and app password are required.");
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

    // Read server greeting (bounded)
    let greeting = read_bounded_line(&mut reader, IMAP_MAX_LINE_BYTES, IMAP_IO_TIMEOUT)
        .await
        .context("IMAP greeting failed")?;
    if greeting.is_none() {
        bail!("IMAP server closed connection before sending greeting");
    }

    // Login
    let login_cmd = format!(
        "A001 LOGIN {} {}\r\n",
        quote_imap(cfg.username.trim()),
        quote_imap(&cfg.password)
    );
    write_all_timed(&mut write_half, login_cmd.as_bytes(), IMAP_IO_TIMEOUT).await?;
    read_until_tag(&mut reader, "A001 ")
        .await
        .context("IMAP login rejected")?;

    // Strictly read-only mailbox open
    write_all_timed(&mut write_half, b"A002 EXAMINE INBOX\r\n", IMAP_IO_TIMEOUT).await?;
    read_until_tag(&mut reader, "A002 ")
        .await
        .context("IMAP EXAMINE INBOX failed")?;

    // Search common account registration subjects
    let search_cmd = "A003 SEARCH OR SUBJECT \"verify\" OR SUBJECT \"welcome\" OR SUBJECT \"confirm\" SUBJECT \"activate\"\r\n";
    write_all_timed(&mut write_half, search_cmd.as_bytes(), IMAP_IO_TIMEOUT).await?;
    let search_lines = read_until_tag(&mut reader, "A003 ")
        .await
        .context("IMAP SEARCH failed")?;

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
        write_all_timed(&mut write_half, fetch_cmd.as_bytes(), IMAP_IO_TIMEOUT).await?;
        let lines = read_until_tag(&mut reader, &format!("{tag} "))
            .await
            .with_context(|| format!("IMAP FETCH batch {idx} failed"))?;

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
            } else if l.trim() == ")"
                && !cur_from.is_empty()
                && let Some((_sender_addr, root_dom)) = extract_email_domain(&cur_from)
                && !matches!(
                    root_dom.as_str(),
                    "gmail.com" | "outlook.com" | "yahoo.com" | "icloud.com"
                )
                && seen_domains.insert(root_dom.clone())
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
                        last_seen_at: None,
                        last_verified_at: None,
                        verification_status: None,
                    },
                    catalog,
                ));
            }
        }
    }

    let _ = write_all_timed(&mut write_half, b"A999 LOGOUT\r\n", IMAP_IO_TIMEOUT).await;
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_imap_strips_crlf_and_escapes_quotes() {
        assert_eq!(
            quote_imap("user\r\nA002 DELETE INBOX"),
            "\"userA002 DELETE INBOX\""
        );
        assert_eq!(quote_imap("pa\"ss\\wd"), "\"pa\\\"ss\\\\wd\"");
    }

    #[test]
    fn extract_email_domain_parses_standard_and_multipart_tlds() {
        let (addr, root) = extract_email_domain("Team <no-reply@mail.github.com>").unwrap();
        assert_eq!(addr, "no-reply@mail.github.com");
        assert_eq!(root, "github.com");

        let (_, uk) = extract_email_domain("BBC <alerts@mail.bbc.co.uk>").unwrap();
        assert_eq!(uk, "bbc.co.uk");

        let (_, au) = extract_email_domain("Shop <no-reply@sub.store.com.au>").unwrap();
        assert_eq!(au, "store.com.au");

        let (_, org_uk) = extract_email_domain("Charity <info@charity.org.uk>").unwrap();
        assert_eq!(org_uk, "charity.org.uk");

        let (_, jp) = extract_email_domain("News <hi@mail.example.co.jp>").unwrap();
        assert_eq!(jp, "example.co.jp");
    }

    #[tokio::test]
    async fn imap_reader_handles_rfc3501_literals_eof_and_tagged_errors() {
        // Literal containing fake tag line inside literal body must NOT terminate early!
        let literal_body = "From: noreply@bbc.co.uk\r\nSubject: F001 OK fake tag\r\n\r\n";
        let resp = format!(
            "* 1 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{})\r\nF001 OK FETCH completed\r\n",
            literal_body.len(),
            literal_body
        );
        let mut reader = BufReader::new(resp.as_bytes());
        let lines = read_until_tag(&mut reader, "F001 ").await.expect("valid literal response");
        assert!(lines.iter().any(|l| l.contains("noreply@bbc.co.uk")));
        assert!(lines.last().unwrap().starts_with("F001 OK"));

        // Premature EOF must return Err
        let truncated = "* 1 FETCH (BODY[HEADER] {100}\r\npartial";
        let mut reader_eof = BufReader::new(truncated.as_bytes());
        assert!(read_until_tag(&mut reader_eof, "F001 ").await.is_err());

        // Tagged NO / BAD must return Err
        let bad = "A002 NO Mailbox does not exist\r\n";
        let mut reader_no = BufReader::new(bad.as_bytes());
        let err_no = read_until_tag(&mut reader_no, "A002 ").await.unwrap_err();
        assert!(err_no.to_string().contains("A002 NO"));

        let bad2 = "A003 BAD Syntax error\r\n";
        let mut reader_bad = BufReader::new(bad2.as_bytes());
        assert!(read_until_tag(&mut reader_bad, "A003 ").await.is_err());
    }

    #[tokio::test]
    async fn imap_read_rejects_overlong_line_and_excessive_lines() {
        let endless = vec![b'X'; 2048];
        let mut reader = BufReader::new(endless.as_slice());
        let err = read_bounded_line(&mut reader, 512, Duration::from_secs(1))
            .await
            .expect_err("overlong line must fail");
        assert!(err.to_string().contains("exceeded 512 bytes"));

        let many_lines = "* OK line\r\n".repeat(20);
        let mut reader2 = BufReader::new(many_lines.as_bytes());
        let err2 = read_until_tag_with_limits(&mut reader2, "A001 ", 1024, 5, Duration::from_secs(1))
            .await
            .expect_err("excessive line count must fail");
        assert!(err2.to_string().contains("maximum of 5 lines"));
    }

    #[tokio::test]
    async fn imap_write_times_out_on_stalled_peer() {
        let (mut client, _server_unpolled) = tokio::io::duplex(16);
        let payload = vec![b'A'; 1024];
        let err = write_all_timed(&mut client, &payload, Duration::from_millis(50))
            .await
            .expect_err("stalled write must time out");
        assert!(err.to_string().contains("timed out"));
    }
}
