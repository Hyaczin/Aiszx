"""Coverage ledger: what was checked on a target, and with what outcome.

Outcomes are **derived on demand** (nothing is stored) from the latest attempt of every module unit
across the target's runs, the current findings and the module catalogue:

* ``needs_follow_up``  the unit completed and at least one open finding citing it still needs a human
                       (``requires_manual_validation`` or ``unverified_hypothesis``), even if others are definite.
* ``reported``         the unit completed and every open finding citing it (false positives excluded)
                       is definite (confirmed / potential).
* ``no_issue_found``   the unit completed and no current finding cites it.
* ``skipped``          the latest attempt was skipped (reason kept), and no completed result exists.
* ``failed``           the latest attempt failed, and no completed result exists.
* ``incomplete``       the latest attempt was interrupted or never finished, and no completed result exists.
* ``not_applicable``   a module family with no units for the target whose service categories match none
                       of the target's identified services.
* ``not_run``          a module family with no units for the target that could apply (or services are unknown).

A finding without evidence refs (Exploit-DB version hypotheses are built from the service list) is
attributed through its ``service_key`` to the unit that identified the service (``recon.service_id``,
or ``recon.udp`` for UDP). One that still matches no unit is listed as its own ``needs_follow_up``
item (family ``assessment``), so a finding that needs a human never drops out of ``coverage --open``.

When a completed result exists but a newer attempt did not complete, the outcome comes from the
completed result (it is what assessment used) and ``newer_attempt`` says what happened since.

**Analyst verdicts** (table ``coverage_verdicts``) are stored decisions: ``ruled_out``,
``needs_follow_up`` or ``not_applicable``, with a note. The most specific verdict applies (unit, then
module, then family). It overrides the outcome but the derived outcome stays visible, and a verdict
older than the unit's latest finished attempt is flagged ``stale``.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from aiszx.core.ids import new_id
from aiszx.core.timeutil import iso, parse_iso
from aiszx.db.connection import Database

REPORTED, FOLLOW_UP, NO_ISSUE = "reported", "needs_follow_up", "no_issue_found"
SKIPPED, FAILED, INCOMPLETE = "skipped", "failed", "incomplete"
NOT_APPLICABLE, NOT_RUN = "not_applicable", "not_run"
RULED_OUT = "ruled_out"
VERDICTS = (RULED_OUT, FOLLOW_UP, NOT_APPLICABLE)
# most attention first: used to pick one outcome per cell of the engagement matrix
ATTENTION = (FAILED, INCOMPLETE, FOLLOW_UP, REPORTED, NOT_RUN, SKIPPED, NO_ISSUE, RULED_OUT, NOT_APPLICABLE)
OPEN = (FAILED, INCOMPLETE, FOLLOW_UP)
TENTATIVE = ("requires_manual_validation", "unverified_hypothesis")


@dataclass
class CoverageItem:
    family: str
    module: str
    unit: str                         # '' for a family-level row (not_applicable / not_run)
    outcome: str                      # derived
    reason: str | None = None
    run_id: str | None = None
    finished_at: str | None = None
    duration_s: int | None = None
    findings: list[str] = field(default_factory=list)
    newer_attempt: dict[str, Any] | None = None
    latest_attempt_at: str | None = None   # end of the latest attempt of any state (for stale verdicts)
    verdict: str | None = None
    verdict_note: str | None = None
    verdict_at: str | None = None
    verdict_scope: str | None = None
    verdict_stale: bool = False

    @property
    def effective(self) -> str:
        return self.verdict or self.outcome

    def to_dict(self) -> dict[str, Any]:
        return asdict(self) | {"effective": self.effective}


def duration_seconds(started: str | None, ended: str | None) -> int | None:
    if not started or not ended:
        return None
    try:
        return max(0, int((parse_iso(ended) - parse_iso(started)).total_seconds()))
    except ValueError:
        return None


def fmt_duration(seconds: int | None) -> str:
    if seconds is None:
        return "-"
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def _effective_cls(row) -> str:
    return row["analyst_classification"] or row["classification"]


SERVICE_SOURCES = {"tcp": "recon.service_id", "udp": "recon.udp"}


def _citations(db: Database, target_id: str, done_units: Iterable[tuple[str, str]] = ()
               ) -> tuple[dict[tuple[str, str], list[tuple[str, str]]], list[Any]]:
    """(module, unit) → [(finding id, effective classification)] for open, non-false-positive findings,
    plus the findings that could not be attributed to any completed unit."""
    out: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    done = set(done_units)
    unattributed = []
    for f in db.query("SELECT id, title, service_key, classification, analyst_classification, evidence_json"
                      " FROM findings WHERE target_id = ? AND status = 'open' ORDER BY id", (target_id,)):
        cls = _effective_cls(f)
        if cls == "false_positive":
            continue
        try:
            refs = json.loads(f["evidence_json"] or "[]")
        except ValueError:
            refs = []
        keys = [(ref["module"], str(ref["unit"])) for ref in (refs if isinstance(refs, list) else [])
                if isinstance(ref, dict) and ref.get("module") and ref.get("unit") is not None]
        if not keys and f["service_key"]:
            source = SERVICE_SOURCES.get(f["service_key"].partition("/")[0])
            keys = [k for k in sorted(done) if k[0] == source]
        if not keys:
            unattributed.append({"id": f["id"], "title": f["title"], "classification": cls})
        for key in keys:
            if (f["id"], cls) not in out[key]:
                out[key].append((f["id"], cls))
    return out, unattributed


def verdicts(db: Database, target_id: str) -> dict[tuple[str, str], Any]:
    return {(r["scope"], r["unit_key"]): r for r in db.query(
        "SELECT * FROM coverage_verdicts WHERE target_id = ? ORDER BY scope, unit_key", (target_id,))}


def derive(db: Database, target_id: str, service_categories: Iterable[str] | None = None) -> list[CoverageItem]:
    """The coverage ledger of a target. ``service_categories`` = categories of its identified services
    (None when no service identification has completed: then nothing is called not applicable)."""
    rows = db.query(
        "SELECT u.*, e.run_id FROM module_executions u JOIN executions e ON e.id = u.execution_id"
        " WHERE e.target_id = ? ORDER BY e.started_at DESC, e.run_id DESC, u.ended_at DESC", (target_id,))
    latest_any: dict[tuple[str, str], Any] = {}
    latest_done: dict[tuple[str, str], Any] = {}
    for r in rows:
        key = (r["module_id"], r["unit_key"])
        latest_any.setdefault(key, r)
        if r["state"] == "COMPLETED":
            latest_done.setdefault(key, r)
    cites, unattributed = _citations(db, target_id, latest_done.keys())
    items: list[CoverageItem] = []
    for key in sorted(latest_any):
        module, unit = key
        family = module.split(".", 1)[0]
        last, done = latest_any[key], latest_done.get(key)
        if done is not None:
            found = cites.get(key, [])
            tentative = [fid for fid, cls in found if cls in TENTATIVE]
            outcome = FOLLOW_UP if tentative else REPORTED if found else NO_ISSUE
            item = CoverageItem(family, module, unit, outcome, run_id=done["run_id"], finished_at=done["ended_at"],
                                duration_s=duration_seconds(done["started_at"], done["ended_at"]),
                                findings=[fid for fid, _ in found])
            if last["id"] != done["id"]:
                item.newer_attempt = {"run_id": last["run_id"], "state": last["state"],
                                      "reason": last["error_message"] or last["skip_reason"]}
        else:
            state = last["state"]
            outcome = SKIPPED if state == "SKIPPED" else FAILED if state == "FAILED" else INCOMPLETE
            reason = last["error_message"] or last["skip_reason"] or state.lower()
            item = CoverageItem(family, module, unit, outcome, reason=reason, run_id=last["run_id"],
                                finished_at=last["ended_at"],
                                duration_s=duration_seconds(last["started_at"], last["ended_at"]))
        item.latest_attempt_at = last["ended_at"] or item.finished_at
        items.append(item)

    for f in unattributed:
        if f["classification"] in TENTATIVE:
            items.append(CoverageItem("assessment", "assessment", f["id"], FOLLOW_UP,
                                      reason=f"{f['title']} (finding not tied to a check)", findings=[f["id"]]))

    # families that never produced a unit for this target
    seen = {i.family for i in items}
    cats_by_family: dict[str, set[str]] = defaultdict(set)
    for m in db.query("SELECT id, categories_json FROM modules ORDER BY id"):
        try:
            cats_by_family[m["id"].split(".", 1)[0]].update(json.loads(m["categories_json"] or "[]"))
        except ValueError:
            cats_by_family[m["id"].split(".", 1)[0]]
    have = set(service_categories) if service_categories is not None else None
    for family in sorted(cats_by_family.keys() - seen):
        cats = cats_by_family[family]
        if have is not None and cats and not (cats & have):
            items.append(CoverageItem(family, family, "", NOT_APPLICABLE,
                                      reason=f"no identified service in categories {', '.join(sorted(cats))}"))
        else:
            items.append(CoverageItem(family, family, "", NOT_RUN,
                                      reason="no module of this family has run against the target"))

    apply_verdicts(items, verdicts(db, target_id))
    return items


def apply_verdicts(items: list[CoverageItem], stored: dict[tuple[str, str], Any]) -> None:
    for item in items:
        for scope, unit in ((item.module, item.unit), (item.module, ""), (item.family, "")):
            v = stored.get((scope, unit))
            if v is None:
                continue
            item.verdict, item.verdict_note, item.verdict_at = v["verdict"], v["note"], v["updated_at"]
            item.verdict_scope = scope + (f" [{unit}]" if unit else "")
            item.verdict_stale = bool(item.latest_attempt_at and item.latest_attempt_at > v["updated_at"])
            break


def summary(items: list[CoverageItem]) -> dict[str, int]:
    counts: dict[str, int] = {o: 0 for o in ATTENTION}
    for i in items:
        counts[i.effective] += 1
    return {k: v for k, v in counts.items() if v}


def worst(outcomes: Iterable[str]) -> str | None:
    present = set(outcomes)
    return next((o for o in ATTENTION if o in present), None)


def set_verdict(db: Database, target_id: str, scope: str, unit_key: str, verdict: str | None, note: str | None,
                actor: str) -> str:
    """Record (or with ``verdict=None`` remove) an analyst verdict. Returns 'set', 'updated' or 'cleared'."""
    now = iso()
    existing = db.query_one("SELECT id FROM coverage_verdicts WHERE target_id = ? AND scope = ? AND unit_key = ?",
                            (target_id, scope, unit_key))
    if verdict is None:
        if existing:
            db.execute("DELETE FROM coverage_verdicts WHERE id = ?", (existing["id"],))
        return "cleared"
    if existing:
        db.execute("UPDATE coverage_verdicts SET verdict = ?, note = COALESCE(?, note), actor = ?, updated_at = ?"
                   " WHERE id = ?", (verdict, note, actor, now, existing["id"]))
        return "updated"
    db.execute("INSERT INTO coverage_verdicts (id, target_id, scope, unit_key, verdict, note, actor, created_at,"
               " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (new_id(), target_id, scope, unit_key, verdict, note, actor, now, now))
    return "set"


def service_categories(app, target_id: str) -> set[str] | None:
    """Categories of the target's latest identified services under today's service map (None = unknown)."""
    from aiszx.classify.classifier import Classifier
    from aiszx.recon.store import ReconStore

    snap = ReconStore(app.db).latest_services(target_id)
    if snap.run_id is None:
        return None
    services = Classifier.load(user_config_dir=app.config.user_config_dir).apply(snap.services)
    return {c for s in services for c in s.categories}


def for_target(app, target) -> list[CoverageItem]:
    return derive(app.db, target.id, service_categories(app, target.id))
