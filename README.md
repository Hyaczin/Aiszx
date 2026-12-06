<div align="center">

<img src="docs/assets/logo.svg" alt="Aiszx" width="140">

# Aiszx

**Survey, excavate, assay: reconnaissance and enumeration that never exploits.**

A modular recon, enumeration and assessment framework for authorised penetration testing,<br>
HTB Academy and lab work on Parrot Security OS. Every finding comes with the evidence behind it.

[![release](https://img.shields.io/badge/release-v1.2.2-8c4f33)](https://github.com/Hyaczin/Aiszx/releases)
[![license](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)
[![ci](https://github.com/Hyaczin/Aiszx/actions/workflows/ci.yml/badge.svg)](https://github.com/Hyaczin/Aiszx/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)](docs/INSTALLATION.md#requirements)
[![platform](https://img.shields.io/badge/platform-Parrot%20OS-05a5c4?logo=linux&logoColor=white)](docs/INSTALLATION.md#requirements)

[Quick start](#quick-start) · [Features](#features) · [Install](docs/INSTALLATION.md) · [Usage guide](docs/usage/README.md) · [Configuration](docs/CONFIGURATION.md) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md)

</div>

---

## Quick start

```bash
git clone https://github.com/Hyaczin/Aiszx.git && cd Aiszx
bash install.sh                                           # project .venv + health check
python3 pentest.py init
python3 pentest.py engagement add htb-labs --name "HTB labs"
python3 pentest.py -e htb-labs target add <ip> --scope    # put exactly that address in scope
python3 pentest.py -e htb-labs full <ip>                  # recon + enumeration + assessment
python3 pentest.py -e htb-labs report <ip>                # Markdown, HTML and JSON report
```

Needs Parrot Security OS and Python 3.11+. Details: [Installation](docs/INSTALLATION.md).

## What it is

Aiszx assists a human tester. It automates the repetitive parts: target and scope bookkeeping, workspaces, reconnaissance, service enumeration, evidence handling and reporting. It never runs exploitation, credential attacks or destructive actions on its own.

## Features

- **Scope first.** Nothing is in scope until you add include rules, and exclusions always win. Every command is checked against scope right before it starts. → [Getting started](docs/usage/getting-started.md)
- **Reconnaissance.** Nmap host discovery, full TCP, top UDP and service identification, driven by profiles. Interrupted scans resume with `nmap --resume`. → [Reconnaissance](docs/usage/reconnaissance.md)
- **Web enumeration.** HTTP probe, WhatWeb, EyeWitness screenshots, content discovery, Nikto and virtual-host discovery, with host-name hints that you accept before they are used. → [Web](docs/usage/web.md)
- **Service enumeration.** SMB, DNS, MSRPC, SSH, FTP, LDAP/AD, NFS, SNMP, Redis, MongoDB, Elasticsearch and more, with no credentials and no brute force. → [Services](docs/usage/services.md)
- **Findings with evidence.** Observations become findings with severity, confidence and classification. An open port alone is never a finding. → [Findings](docs/usage/findings.md)
- **Reports.** Markdown, HTML and JSON, with secrets redacted and every finding linked to its evidence files. A coverage ledger shows what was checked, including checks that found nothing, and takes your own verdicts. `report --all` writes an engagement-wide overview. `compare` shows what changed between runs. → [Reports](docs/usage/reports.md)
- **Built to survive crashes.** Checkpoints in SQLite, hashed evidence, `resume`, `doctor` health checks and backups. → [Runs and maintenance](docs/usage/runs.md)

## Documentation

| Guide | What's in it |
|-------|--------------|
| [Installation](docs/INSTALLATION.md) | requirements, `install.sh` options, VMware notes, upgrading |
| [Deployment checklist](docs/DEPLOYMENT.md) | fresh install step by step, backup and restore, offline use, troubleshooting |
| [Configuration](docs/CONFIGURATION.md) | where files and data live, overrides, key settings |
| [Usage guide](docs/usage/README.md) | every command, with examples and exit codes |
| [Tools](docs/TOOLS.md) | tool detection, install policy, nmap privileges |
| [Architecture](docs/ARCHITECTURE.md) | design, schema, module interface, recovery strategy |
| [Module development](docs/MODULE_DEVELOPMENT.md) | writing your own module |
| [Development](docs/DEVELOPMENT.md) | tests, project layout, differences from the specification |
| [Roadmap](docs/ROADMAP.md) · [Limitations](docs/LIMITATIONS.md) | milestones, and what Aiszx doesn't do yet |

## Optional: HackTheBox VPN helper

[contrib/htb-start](contrib/htb-start/README.md) is an optional helper for Parrot desktops. It keeps your HackTheBox `.ovpn` files imported into NetworkManager, connects the exam, academy or labs profile, and sets `$LHOST` in your bash terminals. At login it reconnects the last profile and keeps watching the VPN folder in the background. Your settings stay in `~/.config/aiszx/htb-start.conf`, outside the repository. Aiszx itself does not depend on it.

## License

Aiszx is released under the [MIT License](LICENSE). Use it only against systems you are authorised to test.
