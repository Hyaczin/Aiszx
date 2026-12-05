# Reports and run comparison

[← Usage guide](README.md)

```bash
python3 pentest.py -e lab report 10.10.10.5                 # Markdown + HTML + JSON
python3 pentest.py -e lab report 10.10.10.5 -f html         # one format (md, html, json; repeat or comma-separate)
xdg-open ~/.local/share/aiszx/engagements/lab/targets/10.10.10.5/consolidated/report.html
```

A report covers everything known about the target: the latest result of every module across all runs (the same consolidated view `assess` uses) and the current findings. It has the 15 sections of the specification:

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
15. limitations and incomplete checks

- **Verified vs hypotheses.** Findings are grouped as confirmed observations, potential vulnerabilities, findings requiring manual validation, and unverified hypotheses. In HTML, hypotheses have dashed borders. False positives and findings that are no longer reproduced are listed separately.
- **Evidence.** Every finding and module result links to its evidence files (relative links that work offline). The evidence index lists each file with its SHA-256. Protected evidence is listed without its location.
- **Redaction.** Passwords, tokens, API keys, `Authorization` and cookie values, URL credentials, private keys, LM:NT hashes, JWTs, cloud keys and configured secret options (e.g. SNMP communities) are replaced with `[REDACTED]` in all three formats. Cookie *names* and flags are kept. Raw evidence files are never modified. Add patterns in `reporting.yaml`.
- **Untrusted text is escaped.** Banners, titles and headers come from the target. HTML is autoescaped with a restrictive Content-Security-Policy, and URLs found on the target are shown as text, never as links. Markdown escapes everything that could add formatting, links or HTML.
- **Stored as a run.** Each report is a new run (`runs/<run>/reports/`, registered as evidence, never overwritten). The same report is also written to `<target>/consolidated/` as the always-current view. Reports never scan anything.
- **Stale data warning.** If module results are newer than the last assessment, the report says so: run `assess` first.

Settings live in [config/reporting.yaml](../../config/reporting.yaml): formats, table row limits, whether to show hypotheses, extra redaction patterns and keys. Override them in `~/.config/aiszx/reporting.yaml` or per engagement under `reporting:` in `overrides.yaml`.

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
