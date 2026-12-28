"""A finding only becomes ``not_reproduced`` when its check ran again; otherwise it stays open with a reason."""

import json
from pathlib import Path

import pytest

from aiszx.assessment import exploitdb
from aiszx.assessment.engine import Assessor
from aiszx.assessment.recheck import _covers
from aiszx.assessment.rules import RULES
from aiszx.modules.registry import discover
from aiszx.orchestrator.orchestrator import Orchestrator
from aiszx.reporting.compare import Comparator
from aiszx.reporting.service import Reporter
from tests.unit import test_http, test_reporting

TARGET = "10.129.73.247"
app = test_http.app            # recon + web fakes, wordlist, log files
HIT = json.dumps({"RESULTS_EXPLOIT": [{"Title": "Some exploit", "EDB-ID": "1", "Type": "remote"}]})
MISS = json.dumps({"RESULTS_EXPLOIT": []})


@pytest.fixture(autouse=True)
def service_mix(monkeypatch):
    monkeypatch.delenv("FAKE_NMAP_WIDE", raising=False)
    monkeypatch.delenv("FAKE_SVC_SIGNING", raising=False)


def scan(app, *modules):
    report = Orchestrator(app, registry=discover(), resolve_tools=test_reporting.resolver, handle_signals=False,
                          settings=test_http.load_settings(user_config_dir=app.config.user_config_dir,
                                                           engagement_dir=None)).start("default", TARGET, list(modules))
    return app.db.query_one("SELECT id FROM executions WHERE run_id = ?", (report.run_id,))["id"]


def assess(app, runner=None, **kw):
    launch = (lambda: ["searchsploit"]) if runner else (lambda: None)
    return Assessor(app, runner=runner, searchsploit=launch).run("default", TARGET, **kw)


def ids(report, rule):
    return {f.id for f in report.findings if f.draft.rule_id == rule}


def status(app, fid):
    return app.db.query_one("SELECT status FROM findings WHERE id = ?", (fid,))["status"]


def output_file(app, execution, module, *parts) -> Path:
    u = app.db.query_one("SELECT u.output_dir, e.workspace_path FROM module_executions u JOIN executions e"
                         " ON e.id = u.execution_id WHERE e.id = ? AND u.module_id = ?", (execution, module))
    return Path(app.config.data_dir, u["workspace_path"], u["output_dir"], *parts)


def test_port_list():
    assert _covers("1-65535", 3306) and _covers("22,80,8000-8100", 8050) and _covers("22", 22)
    assert not _covers("22,80,8000-8100", 3306) and not _covers("", 22)


def test_failed_rule_keeps_its_findings_open(app, monkeypatch):
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    (fid,) = ids(assess(app), "SMB-001")
    good = RULES["SMB-001"]

    def broken(k):
        raise KeyError("boom")

    monkeypatch.setitem(RULES, "SMB-001", broken)
    report = assess(app)
    assert report.not_checked == {fid: "rule SMB-001 failed"} and report.not_reproduced == []
    assert status(app, fid) == "open"
    stored = json.loads((report.run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))
    assert stored["not_checked"] == {fid: "rule SMB-001 failed"} and stored["not_reproduced"] == []

    monkeypatch.setitem(RULES, "SMB-001", good)
    monkeypatch.setenv("FAKE_SVC_SIGNING", "1")   # really fixed, and really checked
    scan(app, "smb")
    report = assess(app)
    assert fid in report.not_reproduced and report.not_checked == {} and status(app, fid) == "not_reproduced"


def test_exploitdb_findings_need_a_working_lookup(app, fakerunner):
    scan(app, "recon.tcp_ports", "recon.service_id")
    fakerunner.on("searchsploit", stdout=HIT)
    found = ids(assess(app, fakerunner), exploitdb.RULE_ID)
    assert found

    def lookup_with(**result):
        runner = type(fakerunner)()
        runner.on("searchsploit", **result)
        return runner

    for report, why in ((assess(app, fakerunner, exploitdb_lookup=False), "skipped"),
                        (assess(app), "not available"),
                        (assess(app, lookup_with(stdout="")), "failed"),
                        (assess(app, lookup_with(stdout="not json")), "failed")):
        assert set(report.not_checked) == found and report.not_reproduced == [], why
        assert all(why in reason for reason in report.not_checked.values())
        assert {status(app, f) for f in found} == {"open"}

    report = assess(app, lookup_with(stdout=MISS))
    assert set(report.not_reproduced) == found and report.not_checked == {}


def test_unreadable_result_is_not_a_fix(app):
    execution = scan(app, "recon.tcp_ports", "recon.service_id", "ftp", "smb")
    before = assess(app)
    (fid,) = ids(before, "SMB-003")
    for module in ("smb.netexec", "smb.enum4linux_ng", "smb.smbclient"):
        output_file(app, execution, module, "parsed", "result.json").write_text("{truncated", encoding="utf-8")
    report = assess(app)
    assert "could not be read" in report.not_checked[fid] and report.not_reproduced == []


def test_partial_web_run_keeps_paths_and_technologies(app, fakerunner):
    fakerunner.on("searchsploit", stdout=MISS)
    scan(app, "recon.tcp_ports", "recon.service_id")
    scan(app, "http.probe", "http.whatweb", "http.content_discovery")
    paths = ids(assess(app, fakerunner), "HTTP-006")
    assert paths
    scan(app, "http.probe")      # robots.txt paths are checked again, brute-forced ones are not
    report = assess(app, fakerunner)
    assert report.not_checked and set(report.not_checked) < paths and report.not_reproduced == []
    assert all("http.content_discovery did not complete" in r for r in report.not_checked.values())

    execution = scan(app, "http.probe", "http.content_discovery")
    app.db.execute("DELETE FROM web_resources WHERE execution_id = ?", (execution,))   # ran, found nothing
    report = assess(app, fakerunner)
    assert set(report.not_reproduced) == paths and report.not_checked == {}


def test_certificate_finding_needs_a_new_handshake(app):
    scan(app, "recon.tcp_ports", "recon.service_id")
    execution = scan(app, "http.probe")
    found = ids(assess(app), "TLS-001")
    assert found
    app.db.execute("UPDATE web_endpoints SET tls_json = '{}' WHERE execution_id = ?", (execution,))  # e.g. no openssl
    report = assess(app)
    assert set(report.not_checked) == found and report.not_reproduced == []
    app.db.execute("UPDATE web_endpoints SET tls_json = ? WHERE execution_id = ?",
                   (json.dumps({"verification": "OK"}), execution))
    assert set(assess(app).not_reproduced) == found


def test_service_finding_needs_a_scan_of_that_port(app, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_WIDE", "1")
    scan(app, "recon.tcp_ports", "recon.service_id")
    databases = ids(assess(app), "SVC-001")
    assert databases
    monkeypatch.delenv("FAKE_NMAP_WIDE")            # the databases no longer answer ...
    execution = scan(app, "recon.tcp_ports", "recon.service_id")
    xml = output_file(app, execution, "recon.tcp_ports", "raw", "tcp.xml")
    full = xml.read_text(encoding="utf-8")
    assert 'services="1-65535"' in full
    xml.write_text(full.replace('services="1-65535"', 'services="1-1000"'), encoding="utf-8")
    report = assess(app)                            # ... but this scan never looked at their ports
    assert set(report.not_checked) == databases
    assert all("did not cover tcp/" in r for r in report.not_checked.values())

    xml.write_text(full.replace('exit="success"', 'exit="error"'), encoding="utf-8")
    assert set(assess(app).not_checked) == databases   # an unfinished scan proves nothing either
    xml.write_text(full, encoding="utf-8")
    report = assess(app)
    assert databases <= set(report.not_reproduced) and report.not_checked == {}


def test_compare_and_report_do_not_claim_a_fix(app, monkeypatch):
    scan(app, "recon.tcp_ports", "recon.service_id", "smb")
    (fid,) = ids(assess(app), "SMB-001")
    good = RULES["SMB-001"]
    monkeypatch.setitem(RULES, "SMB-001", lambda k: 1 / 0)
    assess(app)
    comparator = Comparator(app.db, app.targets().get(app.engagements().get("default"), TARGET).id)
    c = comparator.compare()["categories"]["findings"]
    assert c["not_reproduced"] == [] and [(f["id"], f["reason"]) for f in c["not_checked"]] == [(fid, "rule SMB-001 failed")]
    res = Reporter(app).run("default", TARGET, ("json", "markdown", "html"))
    entries = {f["id"]: f for g in res.model["findings"]["groups"] for f in g["entries"]}
    assert entries[fid]["not_checked"] == "rule SMB-001 failed" and res.model["findings"]["not_reproduced"] == []
    for kind in ("markdown", "html"):
        assert "Not checked in the latest assessment" in res.files[kind].read_text(encoding="utf-8")

    monkeypatch.setitem(RULES, "SMB-001", good)
    assess(app)                                   # checked again and still there: not "new"
    c = comparator.compare()["categories"]["findings"]
    assert c["new"] == [] and c["not_checked"] == []

    monkeypatch.setitem(RULES, "SMB-001", lambda k: 1 / 0)
    assess(app)
    monkeypatch.setitem(RULES, "SMB-001", good)
    monkeypatch.setenv("FAKE_SVC_SIGNING", "1")
    scan(app, "smb")
    assess(app)                                   # fixed after an unchecked assessment: still reported
    c = comparator.compare()["categories"]["findings"]
    assert fid in {f["id"] for f in c["not_reproduced"]}


def test_cli_names_unchecked_findings(cli, monkeypatch, capsys):
    monkeypatch.setattr("aiszx.orchestrator.orchestrator.inventory_tool_resolver", lambda app: test_reporting.resolver)
    monkeypatch.setattr("aiszx.assessment.engine.Assessor._searchsploit_launch", lambda self: None)
    assert cli("init") == 0 and cli("scope", "add", "10.129.0.0/16") == 0 and cli("target", "add", TARGET) == 0
    assert cli("run", TARGET, "-m", "recon.tcp_ports", "-m", "recon.service_id", "-m", "smb") == 0
    assert cli("assess", TARGET) == 0
    monkeypatch.setitem(RULES, "SMB-001", lambda k: 1 / 0)
    capsys.readouterr()
    assert cli("assess", TARGET) == 0
    out = capsys.readouterr().out
    assert "0 no longer reproduced, 1 not checked" in out and "kept open" in out and "rule SMB-001 failed" in out
    assert cli("history", TARGET) == 0
    assert "1 not_checked" in capsys.readouterr().out
    assert cli("compare", TARGET, "--latest") == 0
    assert "(not checked: rule SMB-001 failed)" in capsys.readouterr().out


def test_open_port_without_identification_is_not_a_fix(app, monkeypatch):
    monkeypatch.setenv("FAKE_NMAP_WIDE", "1")
    scan(app, "recon.tcp_ports", "recon.service_id")
    databases = ids(assess(app), "SVC-001")
    execution = scan(app, "recon.tcp_ports", "recon.service_id")
    # the port scan saw the ports, but identification failed for them
    app.db.execute("DELETE FROM services WHERE execution_id = ? AND port IN (1433, 3306, 5432)", (execution,))
    app.db.execute("UPDATE module_executions SET state = 'FAILED' WHERE execution_id = ? AND module_id ="
                   " 'recon.service_id'", (execution,))
    report = assess(app)
    assert databases and set(report.not_checked) == databases and report.not_reproduced == []
    assert all("was not identified" in r for r in report.not_checked.values())
