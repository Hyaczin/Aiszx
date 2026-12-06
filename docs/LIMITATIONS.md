# Current limitations

- **The rules are a curated starting set,** not exhaustive. Add your own with `@rule("ID")` in `aiszx/assessment/rules.py`.
- **Severity** is the rule's default for the finding type; it doesn't model business context. Adjust with analyst notes and classifications.
- **Version-based hypotheses** come from Exploit-DB title matches and are often noisy (distribution backports). Skip them with `--no-exploitdb`, or hide them in reports with `reporting.include_hypotheses: false`.
- **Redaction is pattern-based.** It is deliberately broad but cannot recognise every secret format. Review reports before sharing them outside the engagement, and treat raw evidence as sensitive.
- **The engagement report is an overview.** `report --all` summarises every target and links to the target reports; it does not merge their full detail into one document.
- **Coverage is per module unit.** It shows what Aiszx ran and what it found, not what a manual tester checked, unless you record that with `coverage mark`.
- **No PDF output.** Print the HTML report to PDF from a browser; the stylesheet has print rules.
- **No authenticated enumeration.** SNMP needs community strings you configure. Using credentials you supply is planned as a separate milestone with its own safety design.
- **No user enumeration and no guessing** of any kind except host names under accepted domains (no Kerberos/RID user enumeration, no SNMP community or DNS subdomain brute force).
- **Virtual-host discovery** is bounded by its wordlist; ffuf's auto-calibration and the catch-all filter can hide a real site that answers exactly like the default page.
- **dnsrecon** needs version 1.0 or newer (for `--disable_check_recursion` / `--disable_check_bindversion`); older versions fail the unit with a clear message.
- **Screenshots** need EyeWitness's headless browser to work; `--vhost` names can't be screenshotted.
- **Restore is manual** (documented). `backup` covers the whole data directory, not single engagements.
- POSIX permission checks are skipped when running on Windows (development only).
