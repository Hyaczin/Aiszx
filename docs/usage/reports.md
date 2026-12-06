# Reports and run comparison

[← Usage guide](README.md)

```bash
python3 pentest.py -e lab report 10.10.10.5                 # Markdown + HTML + JSON
python3 pentest.py -e lab report 10.10.10.5 -f html         # one format (md, html, json; repeat or comma-separate)
xdg-open ~/.local/share/aiszx/engagements/lab/targets/10.10.10.5/consolidated/report.html
```

A report covers everything known about the target: the latest result of every module across all runs (the same consolidated view `assess` uses) and the current findings. It has the 15 sections of the specification plus Coverage:

1. engagement information
2. scope and exclusions
3. executive summary
4. target inventory
5. host discovery
6. open-port inventory
7. service identification
8. service-specific enumeration
9. web application inventory
10. evidence index
11. potential findings
12. confidence and severity
13. attack surface assessment
14. recommended manual investigation
15. coverage (what was checked and with what outcome; see [Coverage](#coverage))
16. limitations and incomplete checks

- **Verified vs hypotheses.** Findings are grouped as confirmed observations, potential vulnerabilities, findings requiring manual validation, and unverified hypotheses. In HTML, hypotheses have dashed borders. False positives and findings that are no longer reproduced are listed separately.
- **Evidence.** Every finding and module result links to its evidence files (relative links that work offline). The evidence index lists each file with its SHA-256. Protected evidence is listed without its location.
- **Redaction.** Passwords, tokens, API keys, `Authorization` and cookie values, URL credentials, private keys, LM:NT hashes, JWTs, cloud keys and configured secret options (e.g. SNMP communities) are replaced with `[REDACTED]` in all three formats. Cookie *names* and flags are kept. Raw evidence files are never modified. Add patterns in `reporting.yaml`.
- **Untrusted text is escaped.** Banners, titles and headers come from the target. HTML is autoescaped with a restrictive Content-Security-Policy, and URLs found on the target are shown as text, never as links. Markdown escapes everything that could add formatting, links or HTML.
- **Stored as a run.** Each report is a new run (`runs/<run>/reports/`, registered as evidence, never overwritten). The same report is also written to `<target>/consolidated/` as the always-current view. Reports never scan anything.
- **Stale data warning.** If module results are newer than the last assessment, the report says so: run `assess` first.

Settings live in [config/reporting.yaml](../../config/reporting.yaml): formats, table row limits, whether to show hypotheses, extra redaction patterns and keys. Override them in `~/.config/aiszx/reporting.yaml` or per engagement under `reporting:` in `overrides.yaml`.

## Coverage

`coverage` answers "what did we actually check on this target?", including the checks that found nothing.

```bash
python3 pentest.py -e lab coverage list 10.10.10.5            # every check and its outcome
python3 pentest.py -e lab coverage list 10.10.10.5 --open     # only what needs attention
python3 pentest.py -e lab coverage mark 10.10.10.5 smb.smbclient:tcp/445 --as ruled_out --note "listed shares by hand, nothing readable"
python3 pentest.py -e lab coverage mark 10.10.10.5 snmp --as not_applicable --note "UDP 161 filtered at the firewall"
python3 pentest.py -e lab coverage mark 10.10.10.5 snmp --as clear
```

There is one row per module unit, taken from its latest attempt across runs. Nothing extra is scanned or stored; outcomes are derived from what Aiszx already recorded:

| Outcome | Meaning |
|---|---|
| `needs_follow_up` | the check completed and at least one open finding citing it still needs a human (requires manual validation, unverified hypothesis), even if other findings on it are confirmed |
| `reported` | the check completed and every open finding citing it is confirmed or potential |
| `no_issue_found` | the check completed and no current finding cites it |
| `skipped` / `failed` / `incomplete` | the latest attempt did not complete and no earlier result exists (the reason is shown) |
| `not_applicable` | no module of this family ran, and no identified service matches it (for example, no SMB service) |
| `not_run` | no module of this family ran, but it could apply (or services are not identified yet) |

Exploit-DB version hypotheses are attached to the service-identification check. A finding that needs a human but can't be tied to any check is listed as its own `assessment` row, so `coverage list --open` always shows it.

If a check completed earlier but a newer attempt failed, the outcome comes from the completed result (the one assessment used), and the newer attempt is noted.

**Analyst verdicts** record what you decided: `ruled_out`, `needs_follow_up` or `not_applicable`, with a note. CHECK is a family (`smb`), a module (`smb.netexec`) or a module and unit (`smb.netexec:tcp/445`); the most specific verdict applies. A verdict replaces the outcome in reports, but the derived outcome stays visible next to it. If the check runs again after your verdict, the verdict is marked **STALE** so you can review it. Verdicts are kept across runs and written to the audit trail. Each row also shows how long the check took.

## Engagement report

```bash
python3 pentest.py -e lab report --all                # overview of every target in the engagement
python3 pentest.py -e lab report --all -f html
```

The engagement report is an overview with links, not one merged document. It has eight sections: engagement information, current scope, a summary, the target inventory (scope decision, last scan and assessment, freshness warnings), open findings across targets ordered by severity, coverage across targets (worst outcome per target and module family, plus every item needing attention), links to each target's report, and limitations.

Before writing it, Aiszx regenerates the report of every in-scope target whose latest report is missing or older than its data (new module results, a new assessment, changed analyst classifications or coverage verdicts), so the links are never stale. The command output lists which reports were regenerated and why. Targets that are out of scope now are listed with their scope decision but not reported. The overview is stored as an engagement-level run under `engagements/<e>/runs/<run>/reports/engagement.{md,html,json}` and registered as evidence. Redaction works as in target reports.

## Comparing runs

```bash
python3 pentest.py -e lab compare 10.10.10.5 --latest          # two most recent runs per kind of data
python3 pentest.py -e lab compare 10.10.10.5 --from 2026-11-25_134136 --to 2026-11-26_090000
```

Different commands produce different data (`recon` → ports and services, `enumerate` → web, `assess` → findings), so each category is compared between the two runs that hold it. Example:

```
Ports: 2026-11-25_134136 (run, standard) → 2026-11-26_090000 (run, standard)
  + tcp/8080 open
  - tcp/21 (was open)
Services: ...
  ~ tcp/22 version 8.9p1 Ubuntu 3ubuntu0.10 → 8.9p1 Ubuntu 3ubuntu0.13
Findings: 2026-11-25_233936 (assess, -) → 2026-11-26_091500 (assess, -)
  - F-c0fb2a9a19 Apache 2.4.52: ... (no longer reproduced; kept)
```

Categories:
- **Ports:** newly open, no longer open, state changes.
- **Services:** new, removed, changed product/version.
- **Web:** endpoints, technologies (added, removed, version changes), discovered resources.
- **Findings:** new, no longer reproduced, severity/confidence/classification changes.

A protocol is compared only if both runs scanned it, so a missing UDP scan never shows up as "closed" ports. Technologies and resources are compared only if both runs ran the module that produces them. Different profiles are flagged, because port coverage differs. Each comparison is saved to `<target>/history/compare_<time>.json`. Nothing is ever deleted.
