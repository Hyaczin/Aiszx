# Installation

For a fresh machine, the step-by-step checklist with expected results is in [DEPLOYMENT.md](DEPLOYMENT.md).

## Requirements

- Parrot Security OS (Debian-based; tested target: Parrot 6.x in a VMware VM)
- Python **3.11+**, either Parrot's `python3` or a pyenv-managed interpreter
- The `python3-venv` package if you use Parrot's system Python (`sudo apt install python3-venv`)

Runtime Python dependencies: **PyYAML** and **Jinja2** (reports), installed into the project `.venv` by `install.sh`. Everything else uses the standard library.

## Installation

```bash
git clone https://github.com/Hyaczin/Aiszx.git Aiszx     # or copy the folder into the VM
cd Aiszx
bash install.sh --dry-run           # optional: show what would be done
bash install.sh                     # add --dev to also install pytest
python3 pentest.py doctor           # health check (install.sh runs it too)
```

`install.sh` follows the Python isolation rules of the *Python Version Management on Parrot OS* guide:

| Rule | How |
|------|-----|
| Never modify system Python | no `sudo`, no `pip` outside the project venv; refuses to run as root |
| Choose the interpreter deliberately | `$AISZX_PYTHON`, else the newest pyenv-managed **3.11+**, else Parrot's `python3` (3.11+) |
| Isolate project dependencies | creates `./.venv` and installs with `.venv/bin/python -m pip install -r requirements.txt` |
| No silent OS changes | missing OS packages (e.g. `python3-venv`) are reported with the command to run; apt is never called |

Options:

- `--dev`: install test dependencies.
- `--recreate`: rebuild `.venv`, for example after switching interpreter.
- `--system-site-packages`: reuse APT's `python3-yaml` and `python3-jinja2`, for an offline install.
- `--dry-run`: print every step without changing anything.
- `--check`: change nothing; verify `.venv` and its dependencies and run `doctor`.

You don't need to activate the venv. `python3 pentest.py …` re-executes itself inside `./.venv` automatically. Set `AISZX_NO_VENV_REEXEC=1` to disable this.

To pin a pyenv interpreter explicitly:

```bash
AISZX_PYTHON=~/.pyenv/versions/3.11.11/bin/python bash install.sh --recreate
```

### VMware notes
- Keep the **data directory on the VM's local disk** (the default `~/.local/share/aiszx` is). SQLite locking is unreliable on VMware shared folders (`/mnt/hgfs`), and `init` warns if WAL mode is unavailable.
- If you edit the code on the host and share it into the VM, that's fine for the code. Create `.venv` from inside the VM.

## Upgrading an existing installation

Run `python3 pentest.py backup`, then `git pull`, `bash install.sh` (reuses `.venv`, installs any new requirements) and `python3 pentest.py init`. It applies new database migrations (Milestone 2 adds schema v2) after backing up the database. Until you do, other commands stop and tell you to run it.
