"""Was the check behind a stored finding actually repeated?

A finding that an assessment no longer produces is only "not reproduced" when its check ran again and
found nothing. When the rule failed, the Exploit-DB lookup did not run, a result could not be read, or the
latest scan did not look at that port, page or path, the absence says nothing: the finding stays open and
the reason is reported.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from aiszx.assessment.exploitdb import RULE_ID as EXPLOITDB_RULE
from aiszx.assessment.knowledge import Knowledge
from aiszx.db.connection import Database
from aiszx.parsers.nmap_xml import parse_nmap_xml_file

SERVICE_RULES = {"SVC-001", "WINRM-001", EXPLOITDB_RULE}      # read the latest service list
PORT_SCANS = {"tcp": ("recon.tcp_ports", "tcp.xml"), "udp": ("recon.udp", "udp.xml")}
PROBE_SOURCES = {"robots.txt", "sitemap.xml"}                 # paths http.probe reports; the rest: content discovery


def _covers(spec: str, port: int) -> bool:
    """``port`` in an nmap port list such as ``22,80,8000-8100``."""
    for part in spec.split(","):
        low, _, high = part.partition("-")
        if low.isdigit() and int(low) <= port <= int(high if high.isdigit() else low):
            return True
    return False


class Recheck:
    """Answers :meth:`missing` for the findings of one target; ``skipped`` maps rule id → why it did not run."""

    def __init__(self, db: Database, data_dir: Path, k: Knowledge, skipped: Mapping[str, str]) -> None:
        self.db = db
        self.data_dir = data_dir
        self.k = k
        self.skipped = skipped
        self.open_services = {s.key for s in k.services}
        self._web = {(u["module_id"], json.loads(u["inputs_json"] or "{}").get("url"))
                     for u in self._completed(k.web_execution)}
        self._tls = {e["url"] for e in k.endpoints if json.loads(e.get("tls_json") or "{}").get("verification")}
        self._scans = self._completed(k.services_execution)
        self._coverage: dict[str, str] = {}

    def _completed(self, execution_id: str | None) -> list[Any]:
        if execution_id is None:
            return []
        return self.db.query("SELECT u.*, e.workspace_path FROM module_executions u JOIN executions e"
                             " ON e.id = u.execution_id WHERE u.execution_id = ? AND u.state = 'COMPLETED'",
                             (execution_id,))

    def missing(self, finding: Mapping[str, Any]) -> str | None:
        """Why the finding's check was not repeated, or None when it was."""
        rule = finding["rule_id"]
        if rule in self.skipped:
            return self.skipped[rule]
        for ref in json.loads(finding["evidence_json"] or "[]"):
            if (ref.get("module"), ref.get("unit")) in self.k.unreadable_units:
                return f"the latest result of {ref['module']} ({ref['unit']}) could not be read"
        url = finding["location"]
        if rule == "HTTP-006":
            resource = json.loads(finding["details_json"] or "{}").get("resource") or {}
            module = "http.probe" if resource.get("source_tool") in PROBE_SOURCES else "http.content_discovery"
            return self._web_missing(module, resource.get("endpoint_url") or url)
        if rule == "TLS-001":
            reason = self._web_missing("http.probe", url)
            if reason is None and any(e["url"] == url for e in self.k.endpoints) and url not in self._tls:
                return f"the latest web run did not check the certificate of {url}"
            return reason
        if rule == EXPLOITDB_RULE and url:
            return self._web_missing("http.whatweb", url)
        if rule in SERVICE_RULES and finding["service_key"]:
            return self._service_missing(finding["service_key"])
        return None

    def _web_missing(self, module: str, url: str | None) -> str | None:
        if (module, url) in self._web:
            return None
        parts = urlsplit(url or "")
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        key = f"tcp/{port}"
        if port and key not in self.open_services and self._service_missing(key) is None:
            return None   # the port itself was scanned again and is closed
        return f"{module} did not complete for {url} in the latest web run"

    def _service_missing(self, key: str) -> str | None:
        if key in self.open_services:
            return None
        proto, _, number = key.partition("/")
        port = int(number)
        if proto == "tcp" and any(u["module_id"] == "recon.service_id"
                                  and port in json.loads(u["inputs_json"] or "{}").get("ports", [])
                                  for u in self._scans):
            return None   # probed directly and no longer open
        if self.db.query_one("SELECT 1 FROM discovered_ports WHERE execution_id = ? AND protocol = ? AND port = ?"
                             " AND state = 'open'", (self.k.services_execution, proto, port)):
            return f"{key} is open but was not identified in the latest service scan"
        if _covers(self._scanned(proto), port):
            return None
        return f"the latest service scan did not cover {key}"

    def _scanned(self, proto: str) -> str:
        """Port list of the completed ``proto`` scan in the latest service run, as nmap recorded it."""
        if proto not in self._coverage:
            module, name = PORT_SCANS.get(proto, (None, ""))
            specs = []
            for u in self._scans:
                if u["module_id"] == module and u["output_dir"]:
                    run = parse_nmap_xml_file(self.data_dir / u["workspace_path"] / u["output_dir"] / "raw" / name)
                    if run.complete:
                        specs += [i.get("services", "") for i in run.scaninfo if i.get("protocol") == proto]
            self._coverage[proto] = ",".join(specs)
        return self._coverage[proto]
