"""``coverage list|mark``: what was checked on a target, with what outcome, and analyst verdicts."""

from __future__ import annotations

import argparse

from aiszx.app import AppContext
from aiszx.assessment import coverage as C
from aiszx.cli.commands import engagement_slug, help_handler
from aiszx.cli.output import emit_json, table
from aiszx.core.audit import record_event
from aiszx.core.errors import ValidationError


def register(sub: argparse._SubParsersAction, common: argparse.ArgumentParser) -> None:
    p = sub.add_parser("coverage", help="what was checked on a target and with what outcome; record verdicts",
                       description="One row per module unit (latest attempt across runs): reported, needs_follow_up, "
                                   "no_issue_found, skipped, failed or incomplete. Module families that never ran are "
                                   "listed as not_applicable (no matching service) or not_run. Analyst verdicts "
                                   "(ruled_out, needs_follow_up, not_applicable) override the outcome and are kept "
                                   "across runs; a verdict older than the unit's latest attempt is flagged stale.")
    p.set_defaults(handler=help_handler(p))
    csub = p.add_subparsers(dest="coverage_action", metavar="ACTION")

    ls = csub.add_parser("list", parents=[common], help="coverage ledger of a target")
    ls.add_argument("target")
    ls.add_argument("--open", action="store_true", help="only items needing attention (failed, incomplete, "
                                                         "needs_follow_up, stale verdicts)")
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(handler=cmd_list)

    mk = csub.add_parser("mark", parents=[common], help="record an analyst verdict on a check",
                         description="CHECK is a family (smb), a module (smb.netexec) or a module and unit "
                                     "(smb.netexec:tcp/445). The most specific verdict applies.")
    mk.add_argument("target")
    mk.add_argument("check", metavar="CHECK")
    mk.add_argument("--as", dest="verdict", required=True, choices=(*C.VERDICTS, "clear"))
    mk.add_argument("--note", help="why (e.g. what you checked by hand)")
    mk.set_defaults(handler=cmd_mark)


def _target(ctx: AppContext, args: argparse.Namespace):
    eng = ctx.engagements().get(engagement_slug(ctx, args))
    return eng, ctx.targets().get(eng, args.target)


def _needs_attention(i: C.CoverageItem) -> bool:
    return i.effective in C.OPEN or i.verdict_stale


def cmd_list(ctx: AppContext, args: argparse.Namespace) -> int:
    _, target = _target(ctx, args)
    items = C.for_target(ctx, target)
    if args.open:
        items = [i for i in items if _needs_attention(i)]
    if args.json:
        emit_json({"target": target.canonical, "summary": C.summary(items), "items": [i.to_dict() for i in items]})
        return 0
    if not items:
        print(f"Nothing {'needs attention' if args.open else 'recorded'} for {target.canonical}.")
        return 0
    rows = []
    for i in items:
        outcome = i.outcome if not i.verdict else f"{i.verdict} (analyst; derived {i.outcome})"
        if i.verdict_stale:
            outcome += " STALE"
        detail = i.verdict_note or (", ".join(i.findings) if i.findings else i.reason) or ""
        if i.newer_attempt:
            detail = f"newer attempt {i.newer_attempt['state'].lower()}; " + detail
        rows.append((i.module, i.unit or "-", outcome, i.run_id or "-", C.fmt_duration(i.duration_s), detail[:80]))
    print(f"Coverage of {target.canonical}: " + ", ".join(f"{n} {k}" for k, n in C.summary(items).items()))
    print(table(rows, ("CHECK", "UNIT", "OUTCOME", "RUN", "TIME", "DETAIL")))
    return 0


def cmd_mark(ctx: AppContext, args: argparse.Namespace) -> int:
    eng, target = _target(ctx, args)
    scope, _, unit = args.check.strip().partition(":")
    scope = scope.strip().lower()
    if not scope or (unit and "." not in scope):
        raise ValidationError("CHECK is FAMILY, MODULE or MODULE:UNIT (e.g. smb, smb.netexec, smb.netexec:tcp/445)")
    known = {i.module for i in C.for_target(ctx, target)} | {
        r["id"] for r in ctx.db.query("SELECT id FROM modules")} | {
        r["id"].split(".", 1)[0] for r in ctx.db.query("SELECT id FROM modules")}
    if scope not in known:
        raise ValidationError(f"unknown check '{scope}' (see `coverage list {target.canonical}` or `modules list`)")
    verdict = None if args.verdict == "clear" else args.verdict
    with ctx.db.transaction():
        result = C.set_verdict(ctx.db, target.id, scope, unit.strip(), verdict, args.note, ctx.actor)
        record_event(ctx.db, "coverage.mark", actor=ctx.actor, engagement_id=eng.id, target_id=target.id,
                     check=args.check, verdict=verdict, note=args.note)
    label = args.check + (f" on {target.canonical}")
    print(f"{label}: verdict {'removed' if verdict is None else verdict} ({result})")
    return 0
