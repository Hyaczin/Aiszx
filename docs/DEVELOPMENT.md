# Development

Writing a new module: see [MODULE_DEVELOPMENT.md](MODULE_DEVELOPMENT.md).

```bash
bash install.sh --dev
.venv/bin/python -m pytest                    # unit tests; no network, no external targets
.venv/bin/python -m pytest -m integration -v  # real nmap/curl against a local web server on 127.0.0.1 (Linux)
```
Unit tests use temporary directories, fake tools and a fake DNS resolver. They run on Linux and Windows on Python 3.11+. Integration tests are opt-in. They scan only a web server they start on 127.0.0.1, and they are skipped without nmap and curl.

Project layout:

```
pentest.py            entry point (re-execs into .venv)
aiszx/app.py          composition root (config → DB → services)
aiszx/cli/            argparse CLI; one module per command group
aiszx/core/           config, logging, errors, time/ids/fs helpers, audit trail
aiszx/db/             SQLite connection, migrations (aiszx/db/migrations/NNNN_*.sql)
aiszx/targets/        identity, scope rules, engagements, target manager, workspace layout
aiszx/tools/          tool registry, inventory/probes, health checks, capabilities, installer, nmap caps
aiszx/modules/        module interface (base.py), discovery (registry.py), built-in modules (core/)
aiszx/orchestrator/   planner, executor, tool runner + scope guard, state, locks, recovery/resume, settings
aiszx/modules/recon/  nmap modules: host_discovery, tcp_ports, service_id, udp
aiszx/modules/http/   web modules: probe, whatweb, screenshots, content_discovery, nikto
aiszx/modules/{smb,dns,ssh,ftp,ldap,nfs,snmp,nse,rservices}/   service enumeration modules
aiszx/assessment/     knowledge consolidation, rules, Exploit-DB hypotheses, findings engine
aiszx/reporting/      report model (builder), redaction, Jinja2 templates, renderers, run comparison
aiszx/maintenance/    doctor, workspace stats, backup/verify
aiszx/parsers/        nmap XML (incremental, truncation-tolerant) + grepable fallback
aiszx/classify/       service → category classification
aiszx/recon/          nmap command construction, host/port/service store, range discovery
config/               shipped defaults (framework, tools, modules, profiles, service_map, reporting) + templates
tests/unit/           pytest suite (fakes for every external tool)
tests/integration/    opt-in end-to-end tests with real tools on 127.0.0.1
docs/ARCHITECTURE.md  design, schema, module interface, recovery strategy, roadmap
docs/DEPLOYMENT.md    fresh-install checklist, upgrade, backup/restore, offline use, troubleshooting
```

## Differences from the original specification (by design)

- Workspaces are grouped by engagement: `engagements/<e>/targets/<t>/`, not a global `targets/<t>/` (see ARCHITECTURE §1.2 W1).
- Runtime data lives in `~/.local/share/aiszx`, not inside the repository.
- The tool registry is `config/tools.yaml` (overridable like every other config file), with code in `aiszx/tools/`.
- `tools nmap-caps` is an extra command for the one-time nmap capability setup.
- `run TARGET -m MODULE` is the generic way to run modules. `recon`, `enumerate` and `full` are shortcuts over it.
- `services TARGET`, `web TARGET`, `observations TARGET`, `findings …`, `hints …` and `discover CIDR` are additional commands.
- `full` runs recon, enumeration and assessment in sequence. `report` is separate, so you choose when to write one.
- `history TARGET` lists all runs (scans, assessments, reports). `compare TARGET` shows what changed.
- `compare --from RUN --to RUN` complements the spec's `compare --latest`.
