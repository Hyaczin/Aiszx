# Assessment and findings

[← Usage guide](README.md)

```bash
python3 pentest.py -e lab assess 10.10.10.5                        # observations → findings
python3 pentest.py -e lab findings list 10.10.10.5                 # open findings, highest priority first
python3 pentest.py -e lab findings show F-1a2b3c4d5e               # details, evidence files, next steps
python3 pentest.py -e lab findings mark F-1a2b3c4d5e --as false_positive --note "lab default config"
python3 pentest.py -e lab full 10.10.10.5                          # recon + enumeration + assessment
```

`assess` reads the **latest result of every module across all runs** of the target (`observations TARGET` shows the same consolidated view), applies the rule library in [aiszx/assessment/rules.py](../../aiszx/assessment/rules.py) and records the outcome as an assessment run.

| Field | Values |
|-------|--------|
| severity | `info` < `low` < `medium` < `high` < `critical`: the impact if the issue is real |
| confidence | `low` < `medium` < `high`: how strongly the evidence supports it. Higher when two tools agree. |
| classification | `confirmed_observation` (observed fact), `potential_vulnerability` (known-weak configuration), `unverified_hypothesis` (inferred, e.g. from a version), `requires_manual_validation`, `false_positive` (analyst decision) |

Rules cover:
- **SMB:** signing not required, SMBv1, null and guest sessions, anonymously readable shares, user enumeration.
- **DNS:** zone transfer, version disclosure.
- **LDAP:** anonymous read, domain controller.
- **Other services:** anonymous FTP, world-mountable NFS, readable SNMP, weak SSH algorithms, exposed r-services, reachable databases.
- **Web:** session cookies without HttpOnly, security headers, version disclosure, directory listing, login forms, interesting paths, Nikto items, untested virtual hosts, untrusted TLS certificates.
- **Correlation:** an AD domain together with SMB signing not required.

Offline `searchsploit` matches on product versions become **unverified hypotheses with low confidence**, never claims.

- **An open port alone is never a finding,** and no finding claims access is possible. Next steps describe what a person should validate within the authorised scope.
- **Stable IDs:** a finding keeps its ID across assessments. When its check runs again and no longer finds it, it becomes `not_reproduced` and is kept. Analyst decisions (`findings mark`) persist, and false positives drop out of the investigation list.
- **Not checked is not fixed:** a finding stays `open` when its check did not run: a rule failed, the Exploit-DB lookup was skipped or failed, a stored result was unreadable, or the latest scan did not cover that port, page or path. `assess`, `compare` and the report say which findings and why.
- **Output:** each assessment writes `findings/findings.json` and `assessment/investigation.json` into its run directory, registered as evidence.
