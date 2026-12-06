"""Engagement-wide report: one overview across every target of an engagement (Milestone 11).

It is an overview with links, not a merged document. Per target it uses the same model as the target
report (``ReportBuilder``), so findings, coverage and freshness read the same in both. Before the
overview is written, every in-scope target whose latest report is missing or older than its data
(module results, assessments, analyst classifications or coverage verdicts) gets a fresh target
report, so the links are never stale. Out-of-scope targets are listed with their scope decision only.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from aiszx import __version__
from aiszx.assessment import coverage as C
from aiszx.assessment.model import HYPOTHESIS, SEVERITIES
from aiszx.core.timeutil import iso
from aiszx.reporting.builder import STANDARD_LIMITATIONS, ReportBuilder
from aiszx.reporting.redact import Redactor
from aiszx.reporting.settings import EXTENSIONS

SCHEMA_VERSION = 1
SECTIONS = [
    ("engagement", "Engagement information"),
    ("scope", "Scope"),
    ("summary", "Summary"),
    ("targets", "Target inventory"),
    ("findings", "Findings across targets"),
    ("coverage", "Coverage across targets"),
    ("reports", "Target reports"),
    ("limitations", "Limitations"),
]
SEVERITY_ORDER = list(reversed(SEVERITIES))  # critical first


def latest_report(db, target_id: str):
    return db.query_one("SELECT rowid AS seq, * FROM executions WHERE target_id = ? AND command = 'report'"
                        " AND status = 'COMPLETED' ORDER BY started_at DESC, run_id DESC LIMIT 1", (target_id,))


def report_is_stale(db, target_id: str, report) -> str | None:
    """Why the target's latest report no longer reflects its data (None = current)."""
    if report is None:
        return "no report yet"
    at, seq = report["started_at"], report["seq"]
    if db.query_one("SELECT 1 FROM module_executions u JOIN executions e ON e.id = u.execution_id"
                    " WHERE e.target_id = ? AND u.state = 'COMPLETED' AND (u.ended_at > ? OR e.rowid > ?) LIMIT 1",
                    (target_id, at, seq)):
        return "module results newer than the report"
    if db.query_one("SELECT 1 FROM executions WHERE target_id = ? AND command = 'assess' AND status = 'COMPLETED'"
                    " AND (ended_at > ? OR rowid > ?) LIMIT 1", (target_id, at, seq)):
        return "an assessment newer than the report"
    if db.query_one("SELECT 1 FROM findings WHERE target_id = ? AND analyst_updated_at > ? LIMIT 1", (target_id, at)):
        return "analyst classifications changed since the report"
    if db.query_one("SELECT 1 FROM coverage_verdicts WHERE target_id = ? AND updated_at > ? LIMIT 1", (target_id, at)):
        return "coverage verdicts changed since the report"
    return None


class EngagementReportBuilder:
    def __init__(self, app, settings) -> None:
        self.app = app
        self.db = app.db
        self.settings = settings
        self.data_dir: Path = app.config.data_dir

    def build(self, eng, targets: list[dict[str, Any]]) -> dict[str, Any]:
        """``targets``: one entry per target with keys ``target``, ``decision``, ``model`` (target report model,
        None when out of scope), ``report`` (dict with run_id and files relative to the engagement dir, or None)
        and ``refreshed`` (why a new report was written, or None)."""
        eng_dir = self.app.layout.engagement_dir(eng.slug)
        rules = [r.to_dict() for r in self.app.scope().rules(eng)]
        inventory, findings, open_items, reports = [], [], [], []
        matrix_rows, families = [], set()
        for t in targets:
            target, decision, m = t["target"], t["decision"], t["model"]
            row: dict[str, Any] = {"target": target.canonical, "kind": target.kind, "status": target.status,
                                   "in_scope": decision.in_scope, "reasons": decision.reasons,
                                   "addresses": [a.address for a in target.addresses]}
            if m is None:
                inventory.append(row | {"reported": False})
                continue
            runs = m["target"]["runs"]
            scans = [r for r in runs if r["command"] not in ("report", "assess")]
            last = m["findings"]["last_assessment"]
            row |= {"reported": True, "runs": len(runs),
                    "last_scan": scans[-1]["started_at"] if scans else None,
                    "last_assessment": last["at"] if last else None,
                    "stale_warning": m["summary"]["stale_warning"],
                    "open_findings": m["findings"]["open_count"],
                    "coverage_open": m["coverage"]["open"]}
            inventory.append(row)
            for g in m["findings"]["groups"]:
                for f in g["entries"]:
                    findings.append({"target": target.canonical, "id": f["id"], "title": f["title"],
                                     "severity": f["severity"], "confidence": f["confidence"],
                                     "classification": f["classification"], "where": f["where"],
                                     "priority": f["priority"]})
            cells: dict[str, list[str]] = {}
            for fam in m["coverage"]["families"]:
                cells[fam["family"]] = [i["effective"] for i in fam["items"]]
                families.add(fam["family"])
                for i in fam["items"]:
                    if i["effective"] in C.OPEN or i["verdict_stale"]:
                        open_items.append({"target": target.canonical, "module": i["module"], "unit": i["unit"],
                                           "outcome": i["effective"], "stale_verdict": i["verdict_stale"],
                                           "detail": i["verdict_note"] or i["reason"]
                                           or (", ".join(i["findings"]) if i["findings"] else None)})
            matrix_rows.append({"target": target.canonical, "cells": cells})
            reports.append({"target": target.canonical, "run_id": t["report"]["run_id"] if t["report"] else None,
                            "files": t["report"]["files"] if t["report"] else {}, "refreshed": t["refreshed"]})

        cols = sorted(families)
        matrix = {"families": cols, "rows": [{"target": r["target"],
                                              "cells": [C.worst(r["cells"].get(f, [])) or "-" for f in cols]}
                                             for r in matrix_rows]}
        findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), -f["priority"], f["target"], f["id"]))
        by_sev = Counter(f["severity"] for f in findings)
        reported = [r for r in inventory if r["reported"]]
        stale = [r["target"] for r in reported if r.get("stale_warning")]
        lines = [f"{len(inventory)} target(s): {len(reported)} in scope and reported, "
                 f"{len(inventory) - len(reported)} out of scope (listed only)."]
        if findings:
            lines.append(f"{len(findings)} open finding(s): " + ", ".join(
                f"{by_sev[s]} {s}" for s in SEVERITY_ORDER if by_sev[s]) + ".")
        else:
            lines.append("No open findings across the reported targets.")
        if open_items:
            lines.append(f"{len(open_items)} coverage item(s) need attention (failed, incomplete, needs follow-up "
                         "or a stale analyst verdict).")
        if stale:
            lines.append(f"Findings may be out of date for: {', '.join(stale)} (run `assess` and report again).")

        hidden = sum(t["model"]["findings"]["hypotheses_hidden"] for t in targets if t["model"])
        limitations = list(STANDARD_LIMITATIONS)
        limitations.append("This overview summarises the target reports linked in the last section; evidence, "
                           "per-check detail and investigation steps are in those reports.")
        if hidden:
            limitations.append(f"{hidden} unverified hypothesis/hypotheses hidden by configuration "
                               "(reporting.include_hypotheses: false).")
        out_of_scope = [r["target"] for r in inventory if not r["reported"]]
        if out_of_scope:
            limitations.append(f"Out of scope now, so not reported: {', '.join(out_of_scope)}. Earlier results for "
                               "them are kept but not summarised here.")

        e = eng.to_dict()
        e.pop("id", None)
        model: dict[str, Any] = {
            "engagement": e,
            "scope": {"includes": [r for r in rules if r["action"] == "include"],
                      "excludes": [r for r in rules if r["action"] == "exclude"],
                      "note": "Current scope at report time. Each target report records the scope its runs were "
                              "checked against."},
            "summary": {"lines": lines, "targets": len(inventory), "reported": len(reported),
                        "open_findings": len(findings), "by_severity": {s: by_sev[s] for s in SEVERITY_ORDER},
                        "coverage_open": len(open_items)},
            "targets": {"entries": inventory},
            "findings": {"entries": findings, "hypotheses_shown": self.settings.include_hypotheses,
                         "hypothesis": HYPOTHESIS},
            "coverage": {"matrix": matrix, "open": open_items,
                         "note": "Worst outcome per target and module family (failed, incomplete and needs_follow_up "
                                 "first). Details per check are in each target report's Coverage section."},
            "reports": {"entries": reports},
            "limitations": {"entries": limitations},
        }
        redactor = Redactor(extra_patterns=self.settings.extra_patterns,
                            extra_secret_keys=self.settings.extra_secret_keys,
                            literals=ReportBuilder(self.app, self.settings)._secret_literals(eng.slug))
        ordered: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "kind": "engagement"}
        ordered.update({k: redactor.value(model[k]) for k, _ in SECTIONS})
        ordered["meta"] = {
            "generated_at": iso(), "framework_version": __version__, "engagement": eng.slug,
            "operator": self.app.actor, "redactions": redactor.count,
            "sections": [{"key": k, "number": n, "title": t} for n, (k, t) in enumerate(SECTIONS, 1)],
            "paths_relative_to": "engagement directory",
            "engagement_directory": eng_dir.relative_to(self.data_dir).as_posix(),
        }
        return ordered


def report_files(app, report_row, eng_dir: Path) -> dict[str, str]:
    """Existing files of a target report run, as paths relative to the engagement directory."""
    if report_row is None:
        return {}
    out = {}
    base = app.config.data_dir / report_row["workspace_path"] / "reports"
    for fmt, ext in EXTENSIONS.items():
        path = base / f"report.{ext}"
        if path.is_file():
            out[fmt] = path.relative_to(eng_dir).as_posix()
    return out

