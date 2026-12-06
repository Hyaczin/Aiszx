"""Milestone 11: coverage ledger, analyst verdicts, Coverage report section, engagement report, durations."""

import json
import os

import pytest

from aiszx.app import AppContext
from aiszx.assessment import coverage as C
from aiszx.modules.registry import discover
from aiszx.orchestrator.orchestrator import Orchestrator
from aiszx.reporting.service import Reporter
from tests.unit.test_reporting import TARGET, assess, resolver, scan

OTHER, GONE = "10.129.73.248", "10.129.73.249"


@pytest.fixture
def app(tmp_path, monkeypatch):
    # same setup as tests/unit/test_reporting.py
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("FAKE_NMAP_WIDE", raising=False)
    monkeypatch.delenv("FAKE_SVC_SIGNING", raising=False)
    ctx = AppContext.create(data_dir=tmp_path / "data", config_dir=tmp_path / "cfg")
    ctx.layout.ensure_data_dir()
    ctx.open_db(migrate_schema=True)
    eng, _ = ctx.engagements().ensure("default")
    ctx.scope().add(eng, "10.129.0.0/16")
    ctx.scope().add(eng, "10.129.73.250", action="exclude")
    ctx.targets().add("default", TARGET)
    yield ctx
    ctx.close()


def tid(app):
    return app.targets().get(app.engagements().get("default"), TARGET).id


def by_module(items):
    return {(i.module, i.unit): i for i in items}


# --- derivation ------------------------------------------------------------------

def test_duration_helpers():
    assert C.duration_seconds("2026-12-06T10:00:00Z", "2026-12-06T10:01:05Z") == 65
    assert C.duration_seconds(None, "2026-12-06T10:00:00Z") is None and C.duration_seconds("x", "y") is None
    assert [C.fmt_duration(s) for s in (None, 7, 65, 3725)] == ["-", "7s", "1m05s", "1h02m"]
    assert C.worst(["no_issue_found", "failed", "reported"]) == "failed" and C.worst([]) is None


def test_coverage_outcomes(app):
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    assess(app)
    items = C.for_target(app, app.targets().get(app.engagements().get("default"), TARGET))
    outcomes = {i.outcome for i in items}
    assert {"no_issue_found", "not_applicable"} <= outcomes
    cited = [i for i in items if i.findings]
    assert cited and all(i.outcome in ("reported", "needs_follow_up") for i in cited)
    smb = [i for i in items if i.family == "smb" and i.unit]
    assert smb and all(i.run_id and i.duration_s is not None for i in smb)
    # a family whose categories match no identified service is not applicable; http matches port 80 but never ran
    na = {i.family: i for i in items if i.outcome == "not_applicable"}
    assert "snmp" in na and "snmp" in na["snmp"].reason
    assert any(i.family == "http" and i.outcome == "not_run" for i in items)
    assert C.summary(items)["no_issue_found"] >= 1

    # a finding marked false positive no longer counts as reported
    fid = cited[0].findings[0]
    app.db.execute("UPDATE findings SET analyst_classification = 'false_positive' WHERE id = ?", (fid,))
    again = by_module(C.for_target(app, app.targets().get(app.engagements().get("default"), TARGET)))
    assert fid not in again[(cited[0].module, cited[0].unit)].findings


def test_failed_and_newer_attempt(app):
    first = scan(app, "recon.tcp_ports", "recon.service_id")
    second = scan(app, "recon.tcp_ports", "recon.service_id")
    e2 = app.db.query_one("SELECT id FROM executions WHERE run_id = ?", (second.run_id,))["id"]
    app.db.execute("UPDATE module_executions SET state = 'FAILED', error_message = 'nmap died' WHERE execution_id = ?"
                   " AND module_id = 'recon.service_id'", (e2,))
    items = by_module(C.derive(app.db, tid(app), None))
    svc = [i for k, i in items.items() if k[0] == "recon.service_id"]
    assert svc and all(i.outcome == "no_issue_found" and i.run_id == first.run_id for i in svc)
    assert all(i.newer_attempt["state"] == "FAILED" and i.newer_attempt["reason"] == "nmap died" for i in svc)

    e1 = app.db.query_one("SELECT id FROM executions WHERE run_id = ?", (first.run_id,))["id"]
    app.db.execute("UPDATE module_executions SET state = 'FAILED', error_message = 'nmap died' WHERE execution_id = ?"
                   " AND module_id = 'recon.service_id'", (e1,))
    app.db.execute("UPDATE module_executions SET state = 'SKIPPED', skip_reason = 'tool missing' WHERE execution_id = ?"
                   " AND module_id = 'recon.tcp_ports'", (e2,))
    items = C.derive(app.db, tid(app), None)
    assert {i.outcome for i in items if i.module == "recon.service_id"} == {"failed"}
    assert all(i.reason == "nmap died" for i in items if i.module == "recon.service_id")
    # tcp_ports still has a completed result from the first run
    assert {i.outcome for i in items if i.module == "recon.tcp_ports"} == {"no_issue_found"}
    # nothing is called not applicable while services are unknown
    assert not [i for i in items if i.outcome == "not_applicable"]


# --- verdicts --------------------------------------------------------------------

def test_verdict_precedence_staleness_and_clear(app):
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    t = tid(app)
    unit = next(i for i in C.derive(app.db, t, None) if i.family == "smb" and i.unit)
    assert C.set_verdict(app.db, t, "smb", "", "needs_follow_up", "check shares by hand", "tester") == "set"
    assert C.set_verdict(app.db, t, unit.module, unit.unit, "ruled_out", "checked manually", "tester") == "set"
    items = by_module(C.derive(app.db, t, None))
    assert items[(unit.module, unit.unit)].verdict == "ruled_out"
    assert items[(unit.module, unit.unit)].effective == "ruled_out"
    assert items[(unit.module, unit.unit)].outcome == unit.outcome   # derived outcome stays visible
    others = [i for k, i in items.items() if i.family == "smb" and k != (unit.module, unit.unit)]
    assert others and all(i.verdict == "needs_follow_up" and i.verdict_scope == "smb" for i in others)
    assert not items[(unit.module, unit.unit)].verdict_stale

    # the check runs again after the verdict: flagged stale
    app.db.execute("UPDATE coverage_verdicts SET updated_at = '2000-01-01T00:00:00Z'")
    assert by_module(C.derive(app.db, t, None))[(unit.module, unit.unit)].verdict_stale

    assert C.set_verdict(app.db, t, unit.module, unit.unit, "not_applicable", None, "tester") == "updated"
    row = app.db.query_one("SELECT note FROM coverage_verdicts WHERE scope = ? AND unit_key = ?", (unit.module, unit.unit))
    assert row["note"] == "checked manually"   # a new verdict without a note keeps the old note
    assert C.set_verdict(app.db, t, unit.module, unit.unit, None, None, "tester") == "cleared"
    assert by_module(C.derive(app.db, t, None))[(unit.module, unit.unit)].verdict == "needs_follow_up"


# --- report section --------------------------------------------------------------

def test_report_coverage_section(app):
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    assess(app)
    t = tid(app)
    unit = next(i for i in C.derive(app.db, t, None) if i.family == "smb" and i.unit)
    C.set_verdict(app.db, t, unit.module, unit.unit, "ruled_out", "verified <b>by hand</b>", "tester")
    res = Reporter(app).run("default", TARGET, ("json", "markdown", "html"))
    model = res.model
    assert model["schema_version"] == 2
    cov = model["coverage"]
    assert cov["summary"] and cov["families"]
    rows = [i for f in cov["families"] for i in f["items"]]
    assert any(i["verdict"] == "ruled_out" and i["module"] == unit.module for i in rows)
    assert all("duration" in i for i in rows)
    md, html = res.files["markdown"].read_text(encoding="utf-8"), res.files["html"].read_text(encoding="utf-8")
    assert "## 15. Coverage" in md and "## 16. Limitations and incomplete checks" in md
    assert "<h2>15. Coverage</h2>" in html and "ruled_out" in html
    assert "<b>by hand</b>" not in html and "&lt;b&gt;by hand&lt;/b&gt;" in html   # analyst note is escaped


# --- engagement report -----------------------------------------------------------

def scan_other(app, target, *tokens):
    return Orchestrator(app, registry=discover(), resolve_tools=resolver, handle_signals=False).start(
        "default", target, list(tokens))


def test_engagement_report(app):
    eng = app.engagements().get("default")
    app.targets().add("default", OTHER)
    app.targets().add("default", GONE)
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    assess(app)
    first = Reporter(app).run("default", TARGET, ("markdown", "html", "json"))
    scan_other(app, OTHER, "recon.tcp_ports", "recon.service_id")
    app.scope().add(eng, GONE, action="exclude")

    res = Reporter(app).run_engagement("default", ("markdown", "html", "json"))
    # TARGET's report is current; OTHER had none; GONE is out of scope and only listed
    assert res.refreshed == {OTHER: "no report yet"}
    m = res.model
    assert m["kind"] == "engagement" and m["summary"]["targets"] == 3 and m["summary"]["reported"] == 2
    inv = {t["target"]: t for t in m["targets"]["entries"]}
    assert inv[GONE]["reported"] is False and inv[GONE]["in_scope"] is False
    assert inv[OTHER]["stale_warning"].startswith("No assessment")
    assert m["findings"]["entries"] and all(f["target"] == TARGET for f in m["findings"]["entries"])
    sev = [f["severity"] for f in m["findings"]["entries"]]
    order = ["critical", "high", "medium", "low", "info"]
    assert sev == sorted(sev, key=order.index)
    matrix = m["coverage"]["matrix"]
    assert {r["target"] for r in matrix["rows"]} == {TARGET, OTHER} and "smb" in matrix["families"]
    reports = {r["target"]: r for r in m["reports"]["entries"]}
    assert reports[TARGET]["run_id"] == first.run_id and reports[TARGET]["refreshed"] is None
    assert reports[OTHER]["refreshed"] == "no report yet" and set(reports[OTHER]["files"]) == {"markdown", "html", "json"}

    # stored as an engagement-level run; links resolve from where the report is
    eng_dir = app.layout.engagement_dir("default")
    assert res.run_dir.parent == eng_dir / "runs"
    row = app.db.query_one("SELECT target_id, command, status FROM executions WHERE run_id = ? AND target_id IS NULL",
                           (res.run_id,))
    assert row["command"] == "report" and row["status"] == "COMPLETED"
    kinds = {r["kind"] for r in app.db.query("SELECT v.kind FROM evidence v JOIN executions e ON e.id = v.execution_id"
                                               " WHERE e.run_id = ? AND e.target_id IS NULL", (res.run_id,))}
    assert kinds == {"report"}
    for r in reports.values():
        for path in r["files"].values():
            assert (eng_dir / path).is_file()
    md = res.files["markdown"].read_text(encoding="utf-8")
    html = res.files["html"].read_text(encoding="utf-8")
    for n, title in enumerate(["Engagement information", "Scope", "Summary", "Target inventory",
                               "Findings across targets", "Coverage across targets", "Target reports",
                               "Limitations"], 1):
        assert f"## {n}. {title}" in md and f"<h2>{n}. {title}</h2>" in html
    link = next(p for p in reports[OTHER]["files"].values() if p.endswith(".md"))
    rel = os.path.relpath(eng_dir / link, res.files["markdown"].parent).replace(os.sep, "/")
    assert f"]({rel})" in md
    assert json.loads(res.files["json"].read_text(encoding="utf-8"))["meta"]["engagement"] == "default"

    # nothing changed: the next overview regenerates nothing
    assert Reporter(app).run_engagement("default", ("json",)).refreshed == {}

    # a coverage verdict recorded after TARGET's report makes it stale (dated ahead to avoid same-second ties)
    unit = next(i for i in C.derive(app.db, tid(app), None) if i.family == "smb" and i.unit)
    C.set_verdict(app.db, tid(app), unit.module, unit.unit, "ruled_out", None, "tester")
    app.db.execute("UPDATE coverage_verdicts SET updated_at = '2999-01-01T00:00:00Z'")
    again = Reporter(app).run_engagement("default", ("json",))
    assert again.refreshed == {TARGET: "coverage verdicts changed since the report"}


# --- CLI -------------------------------------------------------------------------

def test_cli_coverage_report_all_and_history(cli, monkeypatch, capsys):
    monkeypatch.setattr("aiszx.orchestrator.orchestrator.inventory_tool_resolver", lambda app: resolver)
    monkeypatch.setattr("aiszx.assessment.engine.Assessor._searchsploit_launch", lambda self: None)
    assert cli("init") == 0 and cli("scope", "add", "10.129.0.0/16") == 0 and cli("target", "add", TARGET) == 0
    assert cli("run", TARGET, "-m", "recon.tcp_ports", "-m", "recon.service_id") == 0
    assert cli("assess", TARGET) == 0
    capsys.readouterr()

    assert cli("coverage", "list", TARGET) == 0
    out = capsys.readouterr().out
    assert "Coverage of" in out and "recon.service_id" in out and "not_applicable" in out
    assert cli("coverage", "list", TARGET, "--json") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target"] == TARGET and data["items"]
    assert cli("coverage", "mark", TARGET, "smb", "--as", "not_applicable", "--note", "no SMB here") == 0
    assert "not_applicable (set)" in capsys.readouterr().out
    assert cli("coverage", "list", TARGET, "--open") == 0
    capsys.readouterr()
    assert cli("coverage", "mark", TARGET, "nosuch.module", "--as", "ruled_out") == 2
    assert cli("coverage", "mark", TARGET, "smb:tcp/445", "--as", "ruled_out") == 2   # unit needs a module id
    assert cli("coverage", "mark", TARGET, "smb", "--as", "clear") == 0
    capsys.readouterr()

    assert cli("report", "--all", "-f", "md") == 0
    out = capsys.readouterr().out
    assert "Engagement report" in out and "regenerated the report of" in out and "engagement.md" in out
    assert cli("report", "--all", TARGET) == 2 and cli("report") == 2

    assert cli("history", TARGET) == 0
    assert "DURATION" in capsys.readouterr().out
    assert cli("history", TARGET, "--json") == 0
    runs = json.loads(capsys.readouterr().out)
    assert all("duration_s" in r for r in runs)
    app_run_id = next(r["run_id"] for r in runs if r["command"] == "run")
    assert cli("history", TARGET, "--run", app_run_id) == 0
    out = capsys.readouterr().out
    assert "DURATION" in out and "duration" in out


def test_migration_adds_verdict_table(app):
    assert app.db.user_version() >= 8
    assert app.db.query_one("SELECT name FROM sqlite_master WHERE name = 'coverage_verdicts'")


@pytest.mark.parametrize("bad", ["", "a:b"])
def test_cli_mark_rejects_malformed_check(cli, bad, capsys):
    assert cli("init") == 0 and cli("scope", "add", "10.129.0.0/16") == 0 and cli("target", "add", TARGET) == 0
    assert cli("coverage", "mark", TARGET, bad, "--as", "ruled_out") == 2


def _finding(app, fid, *, cls, service_key=None, evidence="[]"):
    app.db.execute("INSERT INTO findings (id, target_id, fingerprint, rule_id, title, service_key, description, severity,"
                   " confidence, classification, evidence_json, first_seen_at, last_seen_at) VALUES"
                   " (?, ?, ?, 'TEST', ?, ?, 'd', 'info', 'low', ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                   (fid, tid(app), fid, f"title {fid}", service_key, cls, evidence))


def test_follow_up_is_never_hidden(app):
    # seen on a live lab run: a unit cited by confirmed findings AND a requires_manual_validation one, plus an
    # Exploit-DB hypothesis without evidence refs; `coverage list --open` must show both
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    assess(app)
    t = tid(app)
    items = C.derive(app.db, t, None)
    reported = next(i for i in items if i.outcome == "no_issue_found" and i.module != "recon.service_id")
    ref = json.dumps([{"run_id": reported.run_id, "module": reported.module, "unit": reported.unit,
                       "observation": "x", "files": []}])
    _finding(app, "F-confirm001", cls="confirmed_observation", evidence=ref)
    assert by_module(C.derive(app.db, t, None))[(reported.module, reported.unit)].outcome == "reported"
    _finding(app, "F-validate01", cls="requires_manual_validation", evidence=ref)
    _finding(app, "F-hypo000001", cls="unverified_hypothesis", service_key="tcp/445")
    _finding(app, "F-loose00001", cls="unverified_hypothesis")
    _finding(app, "F-conf000001", cls="confirmed_observation")   # unattributed but definite: not an open item

    items = by_module(C.derive(app.db, t, None))
    assert items[(reported.module, reported.unit)].outcome == "needs_follow_up"
    assert "F-validate01" in items[(reported.module, reported.unit)].findings
    svc = [i for k, i in items.items() if k[0] == "recon.service_id"]
    assert svc and all(i.outcome == "needs_follow_up" and "F-hypo000001" in i.findings for i in svc)
    loose = items[("assessment", "F-loose00001")]
    assert loose.outcome == "needs_follow_up" and "not tied to a check" in loose.reason
    assert ("assessment", "F-conf000001") not in items

    # an analyst decision clears it: the hypothesis marked confirmed makes the unit plainly reported again
    app.db.execute("UPDATE findings SET analyst_classification = 'confirmed_observation' WHERE id = 'F-validate01'")
    assert by_module(C.derive(app.db, t, None))[(reported.module, reported.unit)].outcome == "reported"
