# Changelog

All notable changes to **FxckPrivicy Guard** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] — 2026-12-15

Initial public release of **FxckPrivicy Guard** — local-first Rust desktop app (`eframe`/`egui`) and `--json` CLI for digital footprint discovery, offline data-archive inspection, breach auditing, and automated GDPR/CCPA/DPDP data-broker erasure.

### Added
- Embedded offline catalogs: **27,577 OSINT sites**, **1,346 global data brokers**, **4,017 account deletion guides**, **50 Data Protection Authorities**, and **16 email probes**.
- Native `eframe`/`egui` desktop UI (Dark & Light themes, 0–100 exposure risk scoring, bulk Vault triage) and full `--json` CLI (`scan`, `email`, `dorks`, `summary`, `report`, `brokers`, `guides`).
- Offline archive inspector for Google Takeout, Meta, Discord, and LinkedIn exports + password-stripping browser CSV importer + read-only TLS IMAP signup scanner.
- Multi-format report exporter (HTML, Markdown, JSON, CSV) + offline deterministic action plan & optional BYO OpenAI-compatible AI narrative.
- `SECURITY.md`, `.gitattributes`, and GitHub Actions CI (`ubuntu-latest`, `windows-latest`).

### Security & Hardening
- Atomic temp-file + rename vault persistence (`save_vault`) with `0600` permissions on Unix.
- CR/LF/NUL sanitization in `quote_imap`, 20s IMAP I/O timeouts, and compiled `OnceLock<Regex>` in `imap_inbox.rs`.
- Safe `http://`/`https://` `href` validation in exported HTML reports and `\r` quoting in CSV exports.
- Proper URL encoding for `+`-tagged emails in XposedOrNot breach queries and 25 MB per-file cap in archive inspection.
