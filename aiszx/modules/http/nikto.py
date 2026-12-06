"""http.nikto: Nikto web server checks (noisy). Items are unverified indicators for manual review."""

from __future__ import annotations

import json
import re
import socket

from aiszx.modules.base import (
    PERMANENT,
    Command,
    CommandResult,
    Module,
    ModuleMeta,
    ModuleResult,
    PlanContext,
    RetryPolicy,
    RunContext,
    Safety,
    Stage,
    ToolRequirement,
    WorkUnit,
)
from aiszx.modules.http import _web as web


def name_resolves(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, None))
    except (OSError, UnicodeError):
        return False


_FAIL_RE = re.compile(r"^\+ \[FAIL\]\s*(.+)$", re.MULTILINE)


def nikto_failure(stdout: str, vhost: str | None = None) -> str | None:
    """Nikto exits 0 when it cannot reach the target and only prints "+ [FAIL] ..."; without this check the
    unit looked completed with nothing found, and coverage counted it as clean."""
    m = _FAIL_RE.search(stdout)
    if not m:
        return None
    msg = f"nikto did not scan: {m.group(1).strip()[:300]}"
    if vhost:
        msg += (f" (seen with -vhost on Nikto 2.6 when {vhost} does not resolve on this machine; "
                f"test with an /etc/hosts entry, or scan the name by hand)")
    return msg


def load_nikto(text: str) -> list[dict]:
    """Nikto JSON varies by version (object or list of hosts); fall back to scraping "msg" fields."""
    items: list[dict] = []
    try:
        data = json.loads(text)
        hosts = data if isinstance(data, list) else [data]
        for h in hosts:
            for v in (h.get("vulnerabilities") or []) if isinstance(h, dict) else []:
                if isinstance(v, dict):
                    items.append({"id": v.get("id"), "method": v.get("method"), "url": v.get("url"), "msg": v.get("msg")})
        return items
    except ValueError:
        return [{"id": None, "method": None, "url": None, "msg": m}
                for m in re.findall(r'"msg"\s*:\s*"((?:[^"\\]|\\.)*)"', text)]


class Nikto(Module):
    meta = ModuleMeta(
        id="http.nikto",
        version="1",
        description="Nikto web server misconfiguration checks (noisy; results are unverified indicators)",
        stage=Stage.ENUMERATION,
        safety=Safety.ACTIVE_NOISY,
        timeout_seconds=1800,
        tools=(ToolRequirement("nikto"),),
        categories=("http", "https"),
        retry=RetryPolicy(max_attempts=1),
        max_parallel=1,
        config_defaults={"max_time": "15m", "tuning": "", "vhosts": [], "skip_categories": ["winrm"]},
    )

    def plan(self, ctx: PlanContext) -> list[WorkUnit]:
        return [WorkUnit(self.meta.id, ep.key, ep.inputs()) for ep in web.endpoints(ctx)]

    def unit_skip_reason(self, unit: WorkUnit, ctx: PlanContext) -> str | None:
        # Nikto 2.6 cannot reach a -vhost name that does not resolve on this machine, even with -h set to
        # the IP: it prints "[FAIL] Unable to connect" at once. Skip with the fix instead of failing every run.
        ep = web.Endpoint.from_inputs(dict(unit.inputs))
        if not ep.is_vhost or name_resolves(ep.host):
            return None
        return (f"nikto needs {ep.host} to resolve on this machine; add `{ep.address} {ep.host}` to /etc/hosts "
                f"and re-run")

    def build_commands(self, unit: WorkUnit, ctx: RunContext) -> list[Command]:
        ep = web.Endpoint.from_inputs(dict(unit.inputs))
        argv = ["-h", ep.address, "-p", str(ep.port), "-Format", "json", "-o", "nikto.json", "-ask", "no",
                "-nointeractive", "-maxtime", str(ctx.options["max_time"])]
        if ep.scheme == "https":
            argv.append("-ssl")
        if ep.is_vhost:
            argv += ["-vhost", ep.host]
        if ctx.options["tuning"]:
            argv += ["-Tuning", str(ctx.options["tuning"])]
        return [Command("nikto", argv, tool="nikto", targets=web.targets(ep), ok_exit_codes=(0, 1))]

    def classify_failure(self, command: Command, result: CommandResult):
        failure = super().classify_failure(command, result)
        if failure or result.cancelled:
            return failure
        vhost = command.argv[command.argv.index("-vhost") + 1] if "-vhost" in command.argv else None
        msg = nikto_failure(result.stdout(200_000), vhost)
        return (PERMANENT, msg) if msg else None

    def parse(self, unit: WorkUnit, results, ctx: RunContext) -> ModuleResult:
        ep = web.Endpoint.from_inputs(dict(unit.inputs))
        raw_dir = ctx.attempt_dir / "raw"
        report = raw_dir / "nikto.json"
        # Nikto 2.6.0 appends the format extension even when the filename already has it.
        if not report.exists():
            report = raw_dir / "nikto.json.json"
        if not report.exists():
            raise FileNotFoundError("Nikto did not write nikto.json or nikto.json.json")
        items = load_nikto(report.read_text(encoding="utf-8", errors="replace"))
        res = ModuleResult(artifacts={"items": items}, evidence_descriptions={report.name: "Nikto JSON report"})
        for item in items:
            res.observations.append({"key": "nikto.item", "value": item, "url": ep.url})
        res.limitations.append("Nikto items are unverified indicators; validate manually before reporting")
        shown = "; ".join((i["msg"] or "")[:80] for i in items[:3])
        res.summary = f"{len(items)} Nikto item(s)" + (f": {shown}" if shown else "")
        return res
