# Roadmap

| # | Milestone | Status |
|---|-----------|--------|
| 1 | Foundation: CLI, engagements, scope, targets, workspaces, SQLite, logging | **done** |
| 2 | Tool management: Parrot tool inventory (APT/dpkg/PATH/pipx/pyenv/go/git), versions, health checks, install plans, nmap `setcap` step | **done** |
| 3 | Orchestrator: module interface, execution states, checkpoints, retries, resume, locks | **done** |
| 4 | Nmap reconnaissance: host discovery, TCP/UDP, service ID, XML parsing | **done** |
| 5 | HTTP: web probe, WhatWeb, EyeWitness, content discovery | **done** |
| 6 | Service enumeration: SMB, DNS, SSH, FTP, LDAP/AD, databases, others | **done** |
| 7 | Assessment: findings, correlation, confidence, investigation paths | **done** |
| 8 | Reporting and history: Markdown/HTML/JSON, run comparison | **done** |
| 9 | Hardening and deployment | **done** |
| 10 | Coverage expansion: host-name hints and accepted vhosts, vhost discovery, AD without credentials, MSRPC, more services ([ARCHITECTURE §20–21](ARCHITECTURE.md#21-milestone-10-implementation-notes)) | **done** |
| 11 | Coverage ledger and engagement report: derived coverage outcomes with analyst verdicts, Coverage section in target reports, engagement-wide report, unit durations in history ([ARCHITECTURE §22](ARCHITECTURE.md#22-milestone-11-plan-coverage-ledger-and-engagement-report-proposed-2026-12-06)) | planned |
