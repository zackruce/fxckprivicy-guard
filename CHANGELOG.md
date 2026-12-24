# Changelog

All notable changes to **FxckPrivicy Guard** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.1] — 2026-12-25

P1 concurrency, UI performance, and security hardening release ([#1](https://github.com/zackruce/fxckprivicy-guard/pull/1)) with zero new dependencies and zero breaking changes to the `PrivacyVault` JSON schema.

### Performance & Concurrency
- **Deadlock-free sliding-window scanner (`src/scanner/username.rs`, `src/catalog.rs`):** Replaced up-front task spawning + blocking `mpsc` queue with a bounded streaming `tokio::task::JoinSet` sliding window (tested at 500+ sites with clean cancellation), zero-clone `(Arc<Catalog>, usize)` worker dispatch, precompiled regex/pattern matching via `SiteProbe::prepare()`, `OnceLock<Regex>` title extraction, and lazy HTTP body reads when status codes already decide the result.
- **Concurrent email & breach scanning (`src/scanner/email_breach.rs`):** Runs email site probes concurrently alongside per-email XposedOrNot checks while preserving sequential `breach-analytics` → `check-email` fallback.
- **Cached, virtualized `egui` UI (`src/ui/app.rs`):** Added revision-tracked `UiViewCache` (`vault_version`, `identity_version`, `narrative_version`), single-pass summaries, precomputed search/sort keys, semantic `difficulty_rank` sorting, and `ScrollArea::show_rows` row virtualization for Vault and Data Brokers lists.

### Security & Hardening
- **Centralized URL scheme validation (`src/url_guard.rs`, `src/ui/app.rs`, `src/vault.rs`, `src/actions/ai_report.rs`):** Rejects dangerous schemes (`javascript:`, `file:`, `data:`, `vbscript:`) and control characters across all external browser launches, vault loads, legacy CSV imports, XposedOrNot breach URLs, and Markdown/HTML report links.
- **Bounded network reads & SSRF-safe redirects (`src/net_guard.rs`):** Added decompressed byte caps (`read_text_bounded`, `read_bytes_strict`) blocking gzip/body OOM bombs, SSRF-safe redirect policy blocking loopback/private/link-local IPs, context-aware URL/JSON/header encoding, and bounded AI narrative response reads.
- **Bounded & timed IMAP I/O (`src/connectors/imap_inbox.rs`):** Enforced 64 KiB max line length, 5,000 max lines per response, and timed writes (`write_all_timed`).

### Verification
- Expanded test suite to **33/33 passing** (+21 regression tests covering concurrency, virtualization, URL sanitization, SSRF/bounded reads, and IMAP limits).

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
