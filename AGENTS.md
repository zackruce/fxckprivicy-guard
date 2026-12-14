# AGENTS.md — AI Agent Guide for FxckPrivicy Guard

This file explains how AI coding assistants and automation agents should navigate, build, test, and operate **FxckPrivicy Guard** safely.

## Project Overview

**FxckPrivicy Guard** (`fxckprivicy-guard`) is a local-first Rust desktop application (`eframe` / `egui`) and CLI (`clap`) for personal digital footprint discovery, data-archive inspection, public breach auditing, and GDPR / CCPA / DPDP data-broker erasure.

## Repository Layout

- `Cargo.toml` — Crate manifest (`fxckprivicy-guard`), dependencies (`eframe`, `egui`, `clap`, `tokio`, `reqwest`, `lettre`, `async-imap`, `serde`, `flate2`).
- `assets/` — Embedded compressed and JSON catalogs loaded via `include_bytes!`:
  - `sites.json.gz` — 27k+ OSINT site definitions
  - `deletion_guides.json.gz` — 4,000+ account deletion / export guides
  - `brokers.json.gz` — Data broker directory with opt-out URLs and privacy emails
  - `email_checks.json` — Email registration probe definitions
  - `authorities.json` — Data protection authorities by region
- `src/main.rs` — CLI entrypoint (`clap`) and native GUI launcher (`eframe::run_native`).
- `src/models.rs` — Core serializable types (`PrivacyVault`, `IdentityProfile`, `Finding`, `BrokerRecord`, `ArchiveSummary`).
- `src/catalog.rs` — Embedded asset decompression, indexing, and domain/guide matching.
- `src/vault.rs` — Local vault persistence (`data/vault.json`), deduplication (`upsert_finding`), and guide enrichment.
- `src/scanner/`:
  - `username.rs` — Async username scanner, handle permutation, false-positive verification, and `AtomicBool` cancellation.
  - `email_breach.rs` — Email registration probes and public breach lookup.
  - `dorks.rs` — Self-audit Google / DuckDuckGo PII search dork generator.
- `src/connectors/`:
  - `archive_viewer.rs` — Local archive inspector (Takeout/Meta/Discord/LinkedIn) and browser password CSV importer (strips passwords immediately).
  - `imap_inbox.rs` — Read-only TLS IMAP header scanner for signup receipts.
- `src/actions/`:
  - `broker_mailer.rs` — GDPR / CCPA / DPDP erasure email builder, `mailto:` URL generator, and SMTP sender.
  - `ai_report.rs` — Risk score calculation, offline deterministic privacy action plan, optional BYO OpenAI-compatible AI narrative, and Markdown/HTML/JSON/CSV exporters.
- `src/ui/`:
  - `theme.rs` — Dark/Light `Palette` and `egui` component helpers (`card_frame`, `pill`, `accent_button`, `danger_button`).
  - `app.rs` — Full `eframe::App` UI (`GuardApp`) with 7 tabs, background worker channel, toast feedback, and keyboard shortcuts.

## Build & Test Commands

```bash
cargo check --all-targets
cargo test
cargo build --release
```

## Agent-Friendly CLI Usage

Always pass `--vault <temp_path>` when running smoke tests or isolated audits so you do not overwrite a user's personal `data/vault.json`, and pass `--json` for structured output:

```bash
fxckprivicy-guard --vault /tmp/test_vault.json --json summary
fxckprivicy-guard --vault /tmp/test_vault.json --json brokers --region us --query spokeo --limit 10
fxckprivicy-guard --vault /tmp/test_vault.json --json guides --query github --limit 10
fxckprivicy-guard --vault /tmp/test_vault.json --json dorks --name "Jane Doe" --email "jane@example.com"
fxckprivicy-guard --vault /tmp/test_vault.json --json report -o /tmp/report.json
```

## Privacy & Safety Rules for Agents

1. **Never commit personal data**: Do not commit `data/`, `vault.json`, `targets.json`, `accounts_inventory.csv`, IMAP/SMTP credentials, or generated personal reports.
2. **Never send external emails without explicit user approval**: Do not invoke SMTP erasure sends or modify remote accounts unless the user explicitly confirms.
3. **Self-audit only**: Username scans, email checks, and dorks are intended strictly for auditing the user's own accounts and authorized targets.
4. **Preserve zero-BOM UTF-8 on compressed JSON assets**: If editing any `assets/*.json.gz` file, ensure it is valid UTF-8 without a UTF-8 BOM (`\xef\xbb\xbf`), then verify with `cargo test`.
