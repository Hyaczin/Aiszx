# Reconnaissance

[← Usage guide](README.md)

```bash
python3 pentest.py -e htb-box-reset recon 10.129.73.247                    # standard profile
python3 pentest.py -e htb-box-reset recon 10.129.73.247 --profile comprehensive
python3 pentest.py -e htb-box-reset services 10.129.73.247                 # ports, versions, categories, NSE
python3 pentest.py -e htb-lab discover 10.10.10.0/24 --register            # live hosts in an in-scope range
```

`recon` runs, in one run directory:

| Stage | Module | What it does |
|-------|--------|--------------|
| preflight | `core.connectivity` | Route lookup (which interface, e.g. `tun0`) and ping. |
| recon | `recon.host_discovery` | `nmap -sn` with the profile's probes. Informational only: port scans always use `-Pn`, because HTB and Windows hosts often drop ICMP. |
| recon | `recon.tcp_ports` | All TCP ports by default: a SYN scan with raw sockets, or a connect scan without. **Resumable:** an interrupted scan continues with `nmap --resume` in a new attempt directory. |
| recon | `recon.udp` | The top-N UDP ports, set by the profile. `open\|filtered` results are kept as *uncertain* and never counted as open. Needs raw sockets. |
| recon | `recon.service_id` | `-sV` on the open TCP ports just found, plus `-sC` and optionally `-O` per profile. |

Scan parameters come from the profile, never from code:

| Profile | TCP | Scripts | Version | OS detection | UDP | Timing |
|---------|-----|---------|---------|--------------|-----|--------|
| `conservative` | top 1000 | no | default | no | none | `-T3` |
| `standard` (default) | all | `-sC` | default | no | top 20 | `-T4 --min-rate 1000` |
| `comprehensive` | all | `-sC` | `--version-all` | `-O` | top 100 | `-T4 --min-rate 1000` |

Customise profiles in `~/.config/aiszx/profiles.yaml`, or per engagement in `overrides.yaml`. Discovery probes are limited to `-P…` flags. If nmap has its capabilities (`tools nmap-caps --apply`), Aiszx adds `--privileged` automatically. Without them it falls back to connect scans, skips UDP and OS detection, and records why.

All of Nmap's XML, normal and grepable output is kept as evidence in the attempt's `raw/` folder. The XML is parsed incrementally, so if a scan was cut off, the hosts it had already finished are kept and the scan is flagged as incomplete. Every service is classified (http, https, smb, ldap, kerberos, winrm, mssql and so on) using [config/service_map.yaml](../../config/service_map.yaml), which the enumeration modules will use from Milestone 5. If the last recon of a target was interrupted, partial or failed, `recon` points you to `resume` (use `--force` to start fresh).

```
$ python3 pentest.py -e htb-box-reset services 10.129.73.247
Services of 10.129.73.247 (run 2026-11-25_160000)
  OS guess : Linux 5.0 - 5.14 (95%)
PORT      STATE  SERVICE       VERSION                                   CATEGORY
--------  -----  ------------  ----------------------------------------  -----------
tcp/22    open   ssh           OpenSSH 8.9p1 Ubuntu (Ubuntu Linux; ...)  ssh
tcp/80    open   http          nginx 1.18.0 (Ubuntu)                     http
tcp/5985  open   http          Microsoft HTTPAPI httpd 2.0               http, winrm
udp/53    open   domain        ISC BIND 9.18.18                          dns

Uncertain (UDP open|filtered: no reply, could be open or filtered): 161/udp
```

`discover <cidr>` (an engagement-level run):
- The whole range must be inside scope. Scope exclusions are passed to nmap as `--exclude`, and the tool runner verifies the combination before nmap starts. Ranges larger than a /16 are refused.
- Live hosts are only listed. `--register` asks before adding each one as a target, and nothing else is scanned.
- `discover --list` shows previous discovery runs.
