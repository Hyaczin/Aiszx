# Getting started: engagements, scope, targets and tools

[← Usage guide](README.md)

## First run

```bash
python3 pentest.py init
```
```
Aiszx 0.1.0 initialised
  data directory : /home/user/.local/share/aiszx
  database       : /home/user/.local/share/aiszx/aiszx.db — schema v1 (applied 0001_foundation)
  journal mode   : wal
  configuration  : /home/user/Aiszx/config/framework.yaml
  user overrides : /home/user/.config/aiszx/framework.yaml (not present)
  engagement     : default (created)
  workspaces     : 0 target(s) checked, 0 director(y/ies) repaired

Next: define scope, e.g. `python3 pentest.py scope add 10.10.10.0/24`, then `target add <ip>`.
```

`init` is idempotent. Re-run it after upgrading Aiszx: it migrates the database (backing it up first) and recreates any missing workspace directories.

## Engagements

An engagement groups scope and targets. IPs are reused across HTB labs, so the same IP in two engagements gets two separate workspaces.

```bash
python3 pentest.py engagement add htb-academy --name "HTB Academy CPTS" \
    --auth-ref "HTB Academy lab" --valid-until 2026-12-31 \
    --scope-file config/templates/scope.example.yaml
python3 pentest.py engagement list
python3 pentest.py engagement show htb-academy
```

## Scope

Nothing is in scope until you add include rules. Exclusions always win.

```bash
python3 pentest.py scope add 10.10.10.0/24 --note "HTB lab"
python3 pentest.py scope add 10.10.10.1 --exclude --note "gateway"
python3 pentest.py scope add '*.inlanefreight.htb'     # subdomains only
python3 pentest.py scope show
python3 pentest.py scope check 10.10.10.9             # exit 0 = in scope, 3 = out
python3 pentest.py scope import scope.yaml [--replace]
python3 pentest.py scope remove 10.10.10.1 --exclude
```
```
$ python3 pentest.py scope show
Scope for engagement 'default'
  validity            : active
  valid from          : -
  valid until         : -
  hostname resolution : strict
ACTION   TYPE  VALUE          NOTE
-------  ----  -------------  -------
include  cidr  10.10.10.0/24  HTB lab
exclude  ip    10.10.10.1
```
If a scope change leaves a registered target out of scope, you get a warning. Every scope change is written to the audit trail.

## Targets

```bash
python3 pentest.py target add 10.10.10.5
python3 pentest.py target add app.inlanefreight.htb     # resolved now; addresses recorded with timestamps
python3 pentest.py target add 10.129.2.15 --scope       # also adds an include rule for exactly this IP
python3 pentest.py target list [--all] [--json]
python3 pentest.py target show 10.10.10.5 [--json]
python3 pentest.py scope show 10.10.10.5                 # scope decision with reasons
python3 pentest.py target remove 10.10.10.5             # archive (workspace kept; `target add` reactivates)
python3 pentest.py target remove 10.10.10.5 --purge     # irreversible; asks you to type the target
```
```
$ python3 pentest.py target add 10.10.10.5
Registered 10.10.10.5 in engagement 'default'
  kind      : ipv4
  workspace : /home/user/.local/share/aiszx/engagements/default/targets/10.10.10.5
  10.10.10.5: IN SCOPE
    reason : included by include cidr 10.10.10.0/24

$ python3 pentest.py target add 10.10.10.1
error: 10.10.10.1 is out of scope for engagement 'default':
  - excluded by exclude ip 10.10.10.1
add a covering rule with `scope add <ip|cidr|hostname>`, or rerun with --scope to include exactly this target
```

Target identities are normalised, so `DC01.Corp.Local.` and `dc01.corp.local` are the same target. IPv6 is compressed, and IPv4-mapped IPv6 becomes IPv4. CIDRs, URLs and `host:port` are rejected with a hint.

## Tools

```bash
python3 pentest.py tools inventory          # what is installed, versions, sources (apt/pipx/go/git/venv)
python3 pentest.py tools check              # health + readiness of each capability (exit 1 if broken/outdated)
python3 pentest.py tools missing            # why each tool is missing, what needs it, how to install it
python3 pentest.py tools install whatweb    # shows the command, asks before running it
python3 pentest.py tools nmap-caps --apply  # one-time: lets nmap do SYN/UDP/OS scans without root
```
See [docs/TOOLS.md](../TOOLS.md) for detection rules, the install policy, the nmap capability trade-offs and how to add your own tools (including pyenv Python 2.7 tools).
