"""contrib/htb-start: profile matching, config safety and the public template.

The launcher itself needs NetworkManager, tmux and a desktop, so only the parts that
work without them are tested here.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "contrib" / "htb-start" / "htb-start"
TEMPLATE = ROOT / "contrib" / "htb-start" / "htb-start.conf.example"
BASH = shutil.which("bash")

needs_bash = pytest.mark.skipif(BASH is None, reason="needs bash")


def _posix(p: Path) -> str:
    return p.as_posix()


def _run(tmp_path: Path, *args: str, conf_text: str | None = None, vpn_files=()) -> subprocess.CompletedProcess:
    vpn = tmp_path / "vpn"
    vpn.mkdir(exist_ok=True)
    for name in vpn_files:
        (vpn / name).write_text("client\n")
    conf = tmp_path / "htb-start.conf"
    conf.write_text(conf_text if conf_text is not None else f'HTB_VPN_DIR="{_posix(vpn)}"\n', newline="\n")
    if os.name == "posix":
        conf.chmod(0o600)
    env = {**os.environ, "HOME": _posix(tmp_path), "HTB_START_CONFIG": _posix(conf),
           "XDG_STATE_HOME": _posix(tmp_path / "state"), "XDG_CONFIG_HOME": _posix(tmp_path / "config")}
    return subprocess.run([BASH, _posix(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=30)


HTB_FILES = ("academy-exam.ovpn", "academy-regular.ovpn", "machines_sg-dedivip-1.ovpn", "lab_someone.ovpn", "notes.txt")


@needs_bash
def test_script_and_template_parse():
    for f in (SCRIPT, TEMPLATE):
        res = subprocess.run([BASH, "-n", _posix(f)], capture_output=True, text=True, timeout=30)
        assert res.returncode == 0, res.stderr


@needs_bash
@pytest.mark.parametrize("mode, expected", [
    ("exam", ["academy-exam.ovpn"]),
    ("academy", ["academy-regular.ovpn"]),
    ("labs", ["lab_someone.ovpn", "machines_sg-dedivip-1.ovpn"]),
])
def test_modes_match_their_files(tmp_path, mode, expected):
    res = _run(tmp_path, "__match", mode, vpn_files=HTB_FILES)
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == expected


@needs_bash
def test_unknown_mode_is_rejected(tmp_path):
    res = _run(tmp_path, "__match", "nope", vpn_files=HTB_FILES)
    assert res.returncode == 2


@needs_bash
def test_user_config_can_add_a_mode(tmp_path):
    vpn = _posix(tmp_path / "vpn")
    conf = f'HTB_VPN_DIR="{vpn}"\nHTB_PATTERNS[prolabs]="pro_labs_*.ovpn"\n'
    res = _run(tmp_path, "__match", "prolabs", conf_text=conf, vpn_files=("pro_labs_dante.ovpn", *HTB_FILES))
    assert res.returncode == 0, res.stderr
    assert res.stdout.split() == ["pro_labs_dante.ovpn"]
    assert _run(tmp_path, "__mode", "pro_labs_dante.ovpn", conf_text=conf).stdout.strip() == "prolabs"
    assert _run(tmp_path, "__mode", "academy-exam.ovpn", conf_text=conf).stdout.strip() == "exam"


@needs_bash
def test_help_names_the_modes(tmp_path):
    res = _run(tmp_path, "--help")
    assert res.returncode == 0, res.stderr
    assert "academy | exam | labs |" in res.stdout


@pytest.mark.skipif(BASH is None or os.name != "posix", reason="needs bash on Linux")
def test_writable_config_is_refused(tmp_path):
    conf = tmp_path / "htb-start.conf"
    conf.write_text("HTB_VPN_DIR=/tmp\n")
    conf.chmod(0o666)
    env = {**os.environ, "HOME": str(tmp_path), "HTB_START_CONFIG": str(conf),
           "XDG_STATE_HOME": str(tmp_path / "state")}
    res = subprocess.run([BASH, str(SCRIPT), "__match", "labs"], capture_output=True, text=True, env=env, timeout=30)
    assert res.returncode == 1 and "refusing to load" in res.stderr


def test_template_is_neutral_and_matches_the_script():
    template = TEMPLATE.read_text(encoding="utf-8")
    script = SCRIPT.read_text(encoding="utf-8")
    # nothing machine- or person-specific in what forks inherit
    assert "/home/" not in template and "/home/" not in script
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", template)
    # every setting the template documents exists in the script's defaults
    names = set(re.findall(r"^(HTB_[A-Z_]+)(?:\[\w+\])?=", template, re.M))
    assert names, "template has no settings"
    for name in names:
        assert re.search(rf"^(?:declare -A )?{name}(?:=|\[)", script, re.M), f"{name} is not a script default"


def test_files_use_lf_and_vpn_files_are_ignored():
    for f in (SCRIPT, TEMPLATE):
        assert b"\r\n" not in f.read_bytes(), f"{f.name} has CRLF line endings"
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "*.ovpn" in ignore and "contrib/htb-start/htb-start.conf" in ignore
