<p align="center">
  <img src="docs/assets/banner.svg" alt="FxckPrivicy Guard — Local-First Privacy Control Suite" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/zackruce/fxckprivicy-guard/actions/workflows/ci.yml"><img src="https://github.com/zackruce/fxckprivicy-guard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-orange?logo=rust&logoColor=white" alt="Rust 2021" />
  <img src="https://img.shields.io/badge/UI-eframe%20%2F%20egui-2dd4bf" alt="eframe / egui" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local--First-34d399" alt="100% Local-First" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-60a5fa" alt="MIT License" /></a>
</p>

**FxckPrivicy Guard** is a fast, local-first Rust desktop app and JSON-capable CLI for auditing your digital footprint, inspecting personal data exports, checking public breaches, and automating GDPR / CCPA / DPDP data-broker erasure requests — with **zero cloud backend, zero telemetry, and zero third-party SaaS**.

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="FxckPrivicy Guard Local-First Architecture" width="100%" />
</p>

---

## Features

| Capability | What It Does |
| :--- | :--- |
| **Username OSINT Scanner** | Scans handles (with optional separator/case permutations) across an embedded **27,000+ site catalog**, with built-in false-positive verification, presets (`Quick`, `Standard`, `Risk`, `Forums`, `Full`), and live scan cancellation. |
| **Email & Breach Audit** | Probes public registration endpoints and public breach lookup APIs without storing or uploading your passwords. |
| **Local Vault & Bulk Triage** | Deduplicated local JSON vault (`data/vault.json`) with exposure score (`0–100`), search/status/decision/confidence filters, sorting, bulk triage actions, and one-click links to **4,000+ embedded account deletion guides**. |
| **Personal Data Explorer** | Inspects local Google Takeout, Meta, Discord, and LinkedIn JSON/CSV exports, imports browser password CSVs (Chrome, Edge, Firefox, Bitwarden) while **immediately stripping passwords**, and optionally scans read-only IMAP headers for signup receipts. |
| **Data-Broker Erasure Mailer** | Embedded global data-broker directory with region/category filtering, pre-filled GDPR / CCPA / DPDP erasure templates, direct SMTP sending (with Gmail/Outlook/Fastmail/Proton Bridge presets), and a **zero-config `mailto:` fallback**. |
| **Self-Audit Search Dorks** | Generates targeted Google & DuckDuckGo self-audit queries for leaked PDFs/spreadsheets, people-search directories, paste sites, and exposed phone formats. |
| **Reports & AI Audit** | Exports clean **Markdown (`.md`)**, interactive filterable dark-mode **HTML (`.html`)**, **JSON (`.json`)**, and **CSV (`.csv`)** reports. Includes both a **100% offline deterministic action plan** and an optional BYO OpenAI-compatible AI narrative (Ollama, LM Studio, OpenAI, OpenRouter, Groq). |
| **Modern Native UI + Shortcuts** | Dark and Light themes, KPI overview cards, source breakdown bars, toast feedback, and keyboard shortcuts (`Ctrl+1`..`7` for tabs, `Ctrl+S` to save vault). |

---

## Quick Start (Humans)

### Prerequisites
- [Rust toolchain](https://rustup.rs/) (stable, edition 2021)
- On Linux: `sudo apt-get install libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libgtk-3-dev pkg-config`

### Build & Launch the Desktop App

```bash
git clone https://github.com/zackruce/fxckprivicy-guard.git
cd fxckprivicy-guard
cargo run --release
```

Running `fxckprivicy-guard` with no subcommand opens the native GUI.

### Build Standalone Release Binary

```bash
cargo build --release
# Windows: target\release\fxckprivicy-guard.exe
# Linux/macOS: target/release/fxckprivicy-guard
```

---

## CLI & Automation (Humans + AI Agents)

Every CLI subcommand supports `--json` for machine-readable output and `--vault <path>` to target an isolated vault file (making it safe for scripts and AI coding/privacy agents).

```bash
# View all commands & flags
fxckprivicy-guard --help

# Print exposure score & vault stats as JSON
fxckprivicy-guard --json summary

# Run a username footprint scan (quick preset, skip NSFW, save to vault)
fxckprivicy-guard scan -u yourhandle --preset quick --no-nsfw

# Run an email registration & public breach check
fxckprivicy-guard email -a you@example.com

# Look up embedded account deletion guides
fxckprivicy-guard --json guides --query github --limit 5

# Search embedded data brokers by region & query
fxckprivicy-guard --json brokers --region us --query spokeo --email-only

# Generate PII self-audit search dorks (from vault or explicit flags)
fxckprivicy-guard --json dorks --name "Jane Doe" --email "jane@example.com" --phone "+1-555-0100"

# Export reports in Markdown, interactive HTML, JSON, or CSV
fxckprivicy-guard report -o data/privacy_report.html
fxckprivicy-guard report -o data/privacy_report.md
fxckprivicy-guard report -o data/privacy_report.json
fxckprivicy-guard report -o data/privacy_report.csv
```

---

## Using FxckPrivicy Guard with Your AI

This repository is structured to be immediately usable by AI coding assistants and local privacy agents:

- **`AGENTS.md`** — Operating guide for AI agents (architecture map, build/test commands, `--json` CLI recipes, and strict privacy guardrails).
- **`llms.txt`** — Concise index of modules, commands, and workflows for fast LLM context loading.
- **Zero-cloud AI audit mode** — Inside the GUI's **Reports** tab, point the optional AI Audit endpoint at a local server like **Ollama** (`http://localhost:11434/v1/chat/completions`) or **LM Studio** (`http://localhost:1234/v1/chat/completions`) so even AI summaries never leave your machine.

Example prompt to give your AI assistant after cloning:

> *"Read `AGENTS.md` and `llms.txt`, build `fxckprivicy-guard`, then help me look up deletion guides and data brokers for my region using `--json` without committing anything inside `data/`."*

---

## Privacy & Security Guarantees

1. **100% Local Storage** — Your vault lives in `data/vault.json` (or `%LOCALAPPDATA%\FxckPrivicy-Guard\vault.json` when run outside the repo). Nothing is synced to any cloud.
2. **Passwords Are Never Stored** — Browser password CSV imports strip the password column immediately in memory; only domain and username are kept for account triage.
3. **Read-Only IMAP** — Inbox signup discovery only reads `FROM` and `SUBJECT` headers via TLS IMAP and never modifies or deletes emails.
4. **Strict `.gitignore`** — `data/`, `*.vault.json`, `targets.json`, `accounts_inventory.csv`, and exported reports are ignored by default so personal data cannot be accidentally committed.

---

## Testing & Verification

```bash
# Type-check all targets
cargo check --all-targets

# Run all unit tests (catalogs, scanner presets, vault dedup, CSV password stripping, reports, broker mailer)
cargo test

# Build optimized release binary
cargo build --release
```

---

## License

MIT License — see [`LICENSE`](LICENSE).
