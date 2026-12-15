# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |

## Security & Privacy Guarantees

- **100% Local Vault Storage:** `vault.json` is written atomically via temp-file + rename (`0600` on Unix) and never synced to external servers.
- **Immediate Password Stripping:** Browser CSV imports discard password fields in memory and never persist them to disk.
- **Read-Only TLS IMAP:** Inbox scanning connects over TLS with bounded I/O timeouts, strips CR/LF from credentials to prevent IMAP command injection, and opens mailboxes read-only (`EXAMINE INBOX`).
- **Safe Exported Reports:** HTML report links restrict `href` strictly to `http://` and `https://` schemes and escape HTML entities.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, submit a private report via the repository's **Security -> Advisories -> Report a vulnerability** tab on GitHub (`zackruce/fxckprivicy-guard`).
