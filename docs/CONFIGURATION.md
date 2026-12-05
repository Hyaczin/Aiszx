# Configuration

## Where things live

| What | Default location | Override |
|------|------------------|----------|
| Code | this repository | — |
| Shipped defaults | `config/*.yaml` (framework, tools, modules, profiles, service_map, reporting) | — (don't edit; override instead) |
| Your overrides | `~/.config/aiszx/framework.yaml`, `~/.config/aiszx/tools.yaml` | `--config-dir`, `$AISZX_CONFIG_DIR`, `$XDG_CONFIG_HOME` |
| Data (DB, logs, workspaces) | `~/.local/share/aiszx/` | `--data-dir`, `$AISZX_DATA_DIR`, `paths.data_dir`, `$XDG_DATA_HOME` |

Precedence, highest first: CLI flag → environment variable → user config → XDG default.

```
~/.local/share/aiszx/
├── aiszx.db                         # SQLite: engagements, scope, targets, audit trail
├── logs/aiszx.log                   # central JSON-lines log (rotated)
└── engagements/<engagement>/
    ├── engagement.yaml  scope.yaml  # human-readable mirrors of the database
    ├── runs/                        # range-level runs (later milestones)
    └── targets/<target>/
        ├── target.yaml
        ├── history/                 # compare_<time>.json
        ├── consolidated/            # report.{md,html,json}: latest view, rewritten by each `report`
        ├── runs/ logs/target.log
        └── runs/<YYYY-MM-DD_HHMMSS>/  scope/ reconnaissance/ enumeration/{http,smb,...}/
                                       evidence/{screenshots,supporting,protected}/ findings/
                                       assessment/ logs/ reports/
```

The mirrors (`*.yaml` under engagements) are regenerated from the database. Edits to them are not read back. Use the CLI, or `scope import` for scope files.

## Configuration

See what's in effect, and check that it's valid:

```bash
python3 pentest.py config show
```

Override only what you need. Copy [config/templates/framework.user.example.yaml](../config/templates/framework.user.example.yaml) to `~/.config/aiszx/framework.yaml`. Mappings merge and lists replace. Unknown keys and wrong types are errors, so typos don't fail silently.

Key settings:

| Key | Default | Meaning |
|-----|---------|---------|
| `engagements.default_slug` | `default` | engagement used when `-e` is not given |
| `scope.resolve_hostnames` | `true` | resolve hostname targets at registration (system resolver, honours `/etc/hosts`) |
| `scope.strict_hostname_resolution` | `true` | a hostname is in scope only if **every** resolved address is covered by an IP/CIDR include rule |
| `workspace.*` | see file | directory layout and permissions (`evidence/protected` is `0700`) |
| `logging.*` | INFO to file, WARNING to console | `-v`, `-vv` and `-q` adjust the console |
