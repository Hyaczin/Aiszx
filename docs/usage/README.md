# Usage guide

Global options work before or after the command: `--data-dir`, `--config-dir`, `-e/--engagement`, `-v`, `-q`, `-y/--yes`.

| Page | Covers |
|------|--------|
| [Getting started](getting-started.md) | `init`, engagements, scope, targets, tools |
| [Reconnaissance](reconnaissance.md) | `recon`, profiles, `services`, `discover` |
| [Web enumeration](web.md) | web modules, virtual hosts, host-name hints |
| [Service enumeration](services.md) | SMB, DNS, MSRPC, SSH, FTP, LDAP, NFS, SNMP, NSE, … |
| [Findings](findings.md) | `assess`, severity, confidence, classification, rules |
| [Reports](reports.md) | Markdown/HTML/JSON reports, redaction, `coverage`, engagement report (`report --all`), `compare` |
| [Runs and maintenance](runs.md) | `run`, `history`, `resume`, workspaces, `doctor`, backups, crash recovery |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | general error / cancelled / not initialised |
| 2 | invalid input or configuration |
| 3 | out of scope |
| 4 | not found |
| 5 | database problem (e.g. schema needs `init`) |
| 6 | workspace problem |
