<p align="center">
  <img src="docs/assets/banner.svg" alt="FxckPrivicy Guard — Local-First Digital Footprint & Privacy Control Suite" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/zackruce/fxckprivicy-guard/actions/workflows/ci.yml"><img src="https://github.com/zackruce/fxckprivicy-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/version-v0.2.1-0d9488?style=flat" alt="Version v0.2.1" />
  <img src="https://img.shields.io/badge/Rust-2024-f97316?logo=rust&logoColor=white" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/UI-eframe%20%2F%20egui-2dd4bf" alt="eframe / egui" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local--First-34d399" alt="100% Local-First" />
  <img src="https://img.shields.io/badge/Telemetry-Zero-10b981" alt="Zero Telemetry" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-60a5fa" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>Own your digital footprint without handing your PII to another SaaS.</strong><br />
  A blazing-fast, local-first Rust desktop app &amp; JSON CLI that maps your accounts across <strong>27,577+ sites</strong>, inspects personal data archives, checks public breaches, and automates <strong>GDPR / CCPA / DPDP</strong> data-broker erasure.
</p>

<p align="center">
  <a href="#ui-preview"><strong>UI Preview</strong></a> &nbsp;·&nbsp;
  <a href="#why-fxckprivicy-guard"><strong>Why Local-First</strong></a> &nbsp;·&nbsp;
  <a href="#features"><strong>Features</strong></a> &nbsp;·&nbsp;
  <a href="#use-with-your-ai"><strong>Use with AI</strong></a> &nbsp;·&nbsp;
  <a href="#2-minute-quickstart"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="#cli--automation"><strong>CLI</strong></a> &nbsp;·&nbsp;
  <a href="#architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#privacy--security-guarantees"><strong>Security</strong></a>
</p>

---

## Why FxckPrivicy Guard?

Most "data removal" services charge $120+/year and ask you to upload your full name, home address, email, and phone number to *their* cloud servers. **FxckPrivicy Guard flips that model:** everything runs natively on your machine as a single Rust binary with embedded offline catalogs.

| | FxckPrivicy Guard | Typical Cloud Removal SaaS |
| :--- | :--- | :--- |
| **Where Your PII Lives** | **100% local** (`data/vault.json`) | Uploaded to vendor cloud |
| **Telemetry & Tracking** | **Zero** — no analytics, no account required | Account + recurring billing |
| **Embedded Offline Catalogs** | **27,577 sites · 1,346 brokers · 4,017 guides · 50 DPAs** | Closed proprietary lists |
| **Automation & AI Ready** | Native GUI + **`--json` CLI** + `AGENTS.md` + `llms.txt` | Web dashboard only |
| **Cost & License** | **Free & Open Source (MIT)** | Subscription lock-in |

---

## UI Preview

<p align="center">
  <img src="docs/assets/ui-preview.svg" alt="FxckPrivicy Guard Desktop UI Preview — Privacy Exposure Dashboard" width="100%" />
</p>

<p align="center">
  <sub>Native <code>eframe / egui</code> desktop interface with Dark &amp; Light themes, live exposure risk scoring (0–100), 4 KPI cards, source breakdown bars, bulk Vault triage, and keyboard shortcuts (<code>Ctrl+1</code>–<code>7</code> to switch tabs, <code>Ctrl+S</code> to save).</sub>
</p>

---

## Features

| Module | What It Gives You |
| :--- | :--- |
| **Username OSINT Scanner** | Scans handles (+ separator/case permutations) across **27,577 embedded sites** with false-positive verification, presets (`Quick`, `Standard`, `Risk`, `Forums`, `Full`), and instant cancellation. |
| **Email & Breach Audit** | Probes **16 registration endpoints** and public breach lookup APIs without ever touching or storing your passwords. |
| **Footprint Vault & Bulk Triage** | Deduplicated local JSON vault with **0–100 exposure score**, confidence/status/decision filters, bulk triage (`Keep` / `Delete` / `Ignore`), and one-click links to **4,017 embedded deletion guides**. |
| **Inbox & Archive Explorer** | Inspects local **Google Takeout, Meta, Discord, and LinkedIn** exports, imports browser password CSVs (Chrome, Edge, Firefox, Bitwarden) while **immediately stripping passwords**, and scans read-only TLS IMAP headers for signup receipts. |
| **Data-Broker Erasure Mailer** | **1,346 embedded global data brokers** + **50 data protection authorities**, region/category filters, pre-filled **GDPR / CCPA / DPDP** erasure letters, direct SMTP sending, and a **zero-config `mailto:` fallback**. |
| **Self-Audit Search Dorks** | Generates targeted Google &amp; DuckDuckGo self-audit queries for exposed PDFs/spreadsheets, people-search sites, paste dumps, and phone formats. |
| **Reports & AI Audit** | Exports filterable dark-mode **HTML**, **Markdown**, **JSON**, and **CSV** reports — plus a **100% offline deterministic action plan** and optional BYO OpenAI-compatible AI narrative (Ollama, LM Studio, OpenAI, OpenRouter, Groq). |

<details>
<summary><strong>Deep Dive: Scanner Presets, Archive Formats &amp; Erasure Mailer Details</strong></summary>

- **Username Scanner Presets**:
  - `quick` — Top 500 high-signal platforms for fast triage
  - `standard` — Broad everyday social, dev, and community coverage
  - `risk` — High-risk, legacy, and sensitive footprint targets
  - `forums` — Niche forums and long-tail communities
  - `full` — Complete 27,577-site catalog with live progress and `AtomicBool` cancellation
- **Archive & CSV Safety**:
  - Browser CSV imports read only domain/URL and username/email columns; password fields are discarded immediately in memory and never written to `vault.json`.
  - IMAP scanning uses read-only TLS connections and inspects only `FROM` and `SUBJECT` headers.
- **SMTP Presets + Zero-Config Fallback**:
  - Built-in templates for Gmail, Outlook, Fastmail, and Proton Bridge, plus one-click `mailto:` handoff if you prefer sending from your desktop mail client.

</details>

---

## Use With Your AI

<p align="center">
  <img src="docs/assets/ai-quickstart.svg" alt="Use FxckPrivicy Guard with Claude, Codex, Cursor, Ollama, and JSON CLI" width="100%" />
</p>

FxckPrivicy Guard is engineered from the ground up to work seamlessly with AI assistants and local LLMs:

- **[`AGENTS.md`](AGENTS.md)** — Complete agent operating manual (architecture map, build/test commands, `--json` CLI recipes, and strict privacy guardrails).
- **[`llms.txt`](llms.txt)** — Compact module &amp; command index for instant LLM context loading.
- **Zero-Cloud Local AI Audit** — In the GUI's **AI Report &amp; Export** tab, point the endpoint at **Ollama** (`http://localhost:11434/v1/chat/completions`) or **LM Studio** (`http://localhost:1234/v1/chat/completions`) so even AI-written remediation plans stay 100% offline.

<details open>
<summary><strong>Copy-Paste Prompts for Claude Code, Codex, Cursor, or ChatGPT</strong></summary>

**1. Guided Footprint Triage &amp; Broker Lookup**
> *"Read `AGENTS.md` and `llms.txt`, build `fxckprivicy-guard`, then use `--vault /tmp/audit.json --json` to look up US/EU data brokers and deletion guides for my top accounts without committing anything inside `data/`."*

**2. Automated Weekly Exposure Diff**
> *"Run `fxckprivicy-guard --json summary` and `fxckprivicy-guard report -o data/privacy_report.md`, summarize my top 5 highest-risk open findings, and draft a prioritized weekend cleanup checklist."*

**3. Safe Code Contribution / Custom Probe**
> *"Read `AGENTS.md`, add a new unit test in `src/catalog.rs` verifying domain matching, and run `cargo check --all-targets && cargo test`."*

</details>

---

## 2-Minute Quickstart

### Prerequisites
- [Rust toolchain](https://rustup.rs/) (stable, edition 2024)
- **Linux only**: `sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev pkg-config`

### Launch the Native Desktop App

```bash
git clone https://github.com/zackruce/fxckprivicy-guard.git
cd fxckprivicy-guard
cargo run --release
```

> Running `fxckprivicy-guard` with no subcommand opens the native GUI.

### Build a Standalone Release Binary

```bash
cargo build --release
# Windows:     target\release\fxckprivicy-guard.exe
# Linux/macOS: target/release/fxckprivicy-guard
```

---

## CLI & Automation

Every CLI subcommand supports **`--json`** for structured output and **`--vault <path>`** for isolated runs (ideal for scripts, CI smoke checks, and AI agents).

```bash
# View all commands & flags
fxckprivicy-guard --help

# Print exposure score & vault stats as JSON
fxckprivicy-guard --json summary

# Run a username footprint scan (quick preset, skip NSFW, save to vault)
fxckprivicy-guard scan -u yourhandle --preset quick --no-nsfw

# Run an email registration & public breach check
fxckprivicy-guard email -a you@example.com

# Look up embedded account deletion guides (4,017 included offline)
fxckprivicy-guard --json guides --query github --limit 5

# Search embedded data brokers by region & query (1,346 included offline)
fxckprivicy-guard --json brokers --region us --query spokeo --email-only

# Generate PII self-audit search dorks
fxckprivicy-guard --json dorks --name "Jane Doe" --email "jane@example.com" --phone "+1-555-0100"

# Export reports in interactive HTML, Markdown, JSON, or CSV
fxckprivicy-guard report -o data/privacy_report.html
fxckprivicy-guard report -o data/privacy_report.md
fxckprivicy-guard report -o data/privacy_report.json
fxckprivicy-guard report -o data/privacy_report.csv
```

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="FxckPrivicy Guard 4-Stage Local-First Pipeline and AI Agent Integration" width="100%" />
</p>

---

## Privacy & Security Guarantees

1. **100% Local Storage** — Your vault lives in `data/vault.json` (or `%LOCALAPPDATA%\FxckPrivicy-Guard\vault.json` when run outside the repo). Nothing is synced to any cloud.
2. **Passwords Are Never Stored** — Browser CSV imports strip password columns immediately in memory; only domain and username are kept for account triage.
3. **Read-Only IMAP** — Inbox signup discovery only reads `FROM` and `SUBJECT` headers over TLS IMAP and never modifies or deletes emails.
4. **Strict `.gitignore`** — `data/`, `*.vault.json`, `targets.json`, `accounts_inventory.csv`, and exported reports are ignored by default so personal data cannot be accidentally committed.

<details>
<summary><strong>Testing &amp; Verification Commands</strong></summary>

```bash
# Type-check all targets
cargo check --all-targets

# Run all unit tests (catalogs, scanner presets, vault dedup, CSV password stripping, reports, broker mailer)
cargo test

# Build optimized release binary
cargo build --release
```

</details>

<details>
<summary><strong>FAQ: Local Data-Broker Removal, Offline Archive Inspection &amp; Privacy</strong></summary>

- **How does FxckPrivicy Guard compare to cloud data-broker removal services (DeleteMe, Incogni, Optery)?**  
  FxckPrivicy Guard is a free, open-source (MIT), local-first desktop app and CLI. Instead of uploading your full name, address, phone number, and email to a third-party SaaS, everything runs locally on your machine with **1,346 embedded data brokers**, **50 data protection authorities**, and pre-filled **GDPR / CCPA / DPDP** erasure letters sent via your own SMTP or `mailto:`.
- **Can I inspect Google Takeout, Discord, Meta, and LinkedIn data exports offline?**  
  Yes. The **Inbox &amp; Archive Explorer** parses local **Google Takeout**, **Discord**, **Meta**, and **LinkedIn** export folders directly on disk—no files are ever uploaded.
- **Can I generate AI privacy audits with zero cloud API calls?**  
  Yes. You get a **100% offline deterministic action plan** out of the box, and you can optionally connect the **AI Report &amp; Export** tab to a local **Ollama** (`http://localhost:11434/v1/chat/completions`) or **LM Studio** (`http://localhost:1234/v1/chat/completions`) server so your audit stays completely offline.
- **Is it safe to import browser password CSV exports (Chrome, Edge, Firefox, Bitwarden)?**  
  Yes. During CSV import, password columns are **stripped immediately in memory** and never written to `data/vault.json`—only domains and usernames/emails are kept so you can map and close forgotten accounts.

</details>

---

<p align="center">
  <strong>Found FxckPrivicy Guard useful?</strong> Drop a ⭐ on the repo to help others discover local-first privacy tools.<br />
  Issues, PRs, and catalog updates are welcome · Licensed under <a href="LICENSE">MIT</a>.
</p>
