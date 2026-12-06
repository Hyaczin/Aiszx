# Runs, resume, workspaces and maintenance

[← Usage guide](README.md)

## Running modules, history and resume

```bash
python3 pentest.py modules list                                  # available modules, safety class, tools
python3 pentest.py -e htb-box-reset run 10.129.73.247 -m recon.tcp_ports -m recon.service_id
python3 pentest.py -e htb-box-reset run 10.129.73.247 -m core.connectivity
python3 pentest.py -e htb-box-reset history 10.129.73.247        # all runs of the target, with durations
python3 pentest.py -e htb-box-reset history 10.129.73.247 --run 2026-11-25_160000   # units, state, duration, reason
python3 pentest.py -e htb-box-reset resume 10.129.73.247         # continue the last run
```
```
$ python3 pentest.py -e htb-box-reset run 10.129.73.247 -m core.connectivity
Run 2026-11-25_160000: 10.129.73.247 (engagement htb-box-reset, profile standard)
  address   : 10.129.73.247
  workspace : /home/user/.local/share/aiszx/engagements/htb-box-reset/targets/10.129.73.247/runs/2026-11-25_160000
  MODULE             UNIT  SAFETY       ACTION  NOTE
  -----------------  ----  -----------  ------  ----
  core.connectivity  host  active_safe  run

[ ok ] core.connectivity [host] (1.2s): route via tun0 (src 10.10.14.5); ICMP 2/2 replies, avg 26.05 ms

Run 2026-11-25_160000: COMPLETED (1 completed)
```

What happens on every run:
- **Preflight.** The engagement must be inside its validity window. The target is re-resolved and re-checked against scope, and the address used is pinned and recorded in `<run>/scope/scope.json`.
- **Plan.** Each module is checked against the safety ceiling (profile `max_safety`, lowered by `engagement update --max-safety`) and against its required tools. Anything that can't run is **skipped with the reason shown**. `intrusive` modules need explicit approval every run: an interactive prompt, or `--approve MODULE`. `--yes` deliberately does **not** approve them.
- **Execute.**
  - Every command is checked against scope immediately before it starts.
  - Output streams to `attempt-NN/raw/`.
  - Timeouts kill the whole process tree.
  - Transient errors (e.g. "Network is unreachable") are retried with backoff.
  - A failed module doesn't stop unrelated ones; only modules that depend on it are skipped.
- **Checkpoint and evidence.** Unit states are stored in SQLite as they change. Every output file (failed attempts included) is hashed and registered as evidence, and `<run>/manifest.json` is updated.
- **Ctrl+C.** The first press stops running tools, keeps partial output and marks the run `INTERRUPTED`. A second press forces an exit.

`resume` verifies every completed unit before reusing it: files present, SHA-256 unchanged, same inputs, options and module version. It shows what it will reuse or re-run and asks first. Runs whose process died (crash, reboot, killed terminal) are detected automatically and marked `INTERRUPTED`. Nothing is ever overwritten: re-runs go to a new `attempt-NN` directory.

Profiles: `conservative` (up to `active_safe`), `standard` (default, up to `active_noisy`) and `comprehensive` (up to `intrusive`, still with approval). They are defined in `config/profiles.yaml`. Module options go in `config/modules.yaml`, or in `~/.config/aiszx/modules.yaml`, or per engagement in `<data>/engagements/<e>/overrides.yaml`.

## Workspaces

```bash
python3 pentest.py workspace verify [TARGET] [--repair]
python3 pentest.py workspace stats [--all] [--top 10]      # disk usage per target and largest runs
```
`--repair` recreates missing directories and tightens protected-directory permissions. It never modifies or deletes files. Aiszx never deletes evidence automatically. Runs refuse to start when the data disk has less than `orchestrator.min_free_mb` (default 200 MiB) free.

## Health check, backups and crash recovery

```bash
python3 pentest.py doctor                 # read-only; exit code 1 if anything FAILs
python3 pentest.py backup                 # consistent DB snapshot + workspaces → aiszx-backups/*.tar.gz (0600)
python3 pentest.py backup --verify ARCHIVE
```

`doctor` checks:
- Python, the venv and dependencies;
- every configuration file;
- the data directory's ownership, permissions and filesystem (it warns about VMware shared folders);
- free space and database integrity;
- interrupted runs and locks;
- workspaces and logs;
- tools and nmap privileges.

Each problem comes with the command that fixes it. Restore steps are in [docs/DEPLOYMENT.md](../DEPLOYMENT.md#5-backup-and-restore).

**If Aiszx is killed** (crash, VM reset, kill -9), the next command notices that the owning process is gone. It marks the run's running units `INTERRUPTED` and releases the stale locks. `resume TARGET` then:
- verifies completed units by their output hashes and reuses them;
- continues interrupted nmap scans with `nmap --resume`;
- writes every new attempt to a new `attempt-NN` directory, so earlier output is never overwritten, even when the crash happened before the attempt was recorded.

A test suite kills a real Aiszx process mid-scan to check this.
