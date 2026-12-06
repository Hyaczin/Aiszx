# Web enumeration, host-name hints and virtual hosts

[← Usage guide](README.md)

```bash
python3 pentest.py -e htb-box-reset enumerate 10.129.73.247                    # all enumeration modules
python3 pentest.py -e htb-box-reset enumerate 10.129.73.247 -m http.probe -m http.whatweb
python3 pentest.py -e htb-box-reset enumerate 10.129.73.247 --vhost box.htb    # also present a virtual host
python3 pentest.py -e htb-box-reset web 10.129.73.247                          # results
python3 pentest.py -e htb-box-reset full 10.129.73.247 --vhost box.htb         # recon + enumeration in one run
```

`enumerate` plans from the services found by the latest `recon`. `full` plans from the services found earlier in the same run. Every web service (category `http`/`https`, excluding WinRM) becomes an endpoint for each host name: the IP, the target's hostname if it was registered by name, each virtual host accepted with `hints accept`, and each `--vhost`.

| Module | Safety | What it does |
|--------|--------|--------------|
| `http.probe` | active_safe | Uses curl to collect the status, title, server and headers, Set-Cookie flags, redirects, robots.txt and sitemap.xml entries. Adds `openssl s_client` TLS details plus the certificate SANs from nmap's `ssl-cert` script. |
| `http.whatweb` | active_safe | Technology fingerprinting; the aggression level is an option. |
| `http.screenshots` | active_safe | EyeWitness screenshots, using only the URLs of identified web services, plus a report. |
| `http.content_discovery` | active_noisy | feroxbuster, or gobuster if that's what is installed. Bounded by wordlist, time limit, threads and recursion depth. Not-found (404) responses are not recorded. |
| `http.nikto` | active_noisy | Nikto checks. Its items are unverified indicators. On a virtual host name, Nikto 2.6 also needs the name to resolve on your machine (see below). |
| `http.vhost_discovery` | active_noisy | Name-based virtual-host discovery with ffuf (or gobuster `vhost`) under the base domains you accepted. Catch-all answers are filtered; results become hints. |

`conservative` skips the noisy modules; `standard` and `comprehensive` run them.

**Virtual hosts.** Aiszx always connects to the target's pinned in-scope IP. A virtual host name is only sent as the `Host` header and TLS server name (`curl --resolve`, `-H Host:`, `nikto -vhost`), so `/etc/hosts` is never edited. The exception is Nikto: version 2.6 can't connect with `-vhost` unless the name resolves locally, even though it is pointed at the IP. Aiszx checks this before running and skips Nikto for that name, with the `/etc/hosts` line to add, instead of reporting an empty scan. Host names that appear in redirects, certificates, NTLM/LDAP/SMB information, DNS answers or virtual-host discovery are listed as **hints**; they are not tested until you accept them (see below) or pass them with `--vhost`. EyeWitness can't set a `Host` header, so screenshots cover the IP and a hostname target, and `--vhost` names are skipped (recorded as a limitation).

The probe also records **observations** for the assessment stage (Milestone 7): missing security headers, cookies without HttpOnly, Secure or SameSite, server version disclosure, X-Powered-By, login forms, directory listings, redirects and host name hints. `web TARGET` shows endpoints, technologies, discovered paths, observations, hints and where the EyeWitness report is.

Module options (wordlists, time limits, threads, extensions, aggression) are documented in [config/modules.yaml](../../config/modules.yaml). Override them in `~/.config/aiszx/modules.yaml` or per engagement in `overrides.yaml`.

## Host-name hints and virtual hosts

```bash
python3 pentest.py -e htb-box-reset hints list 10.129.73.247                    # names seen, where, scope status
python3 pentest.py -e htb-box-reset hints accept 10.129.73.247 box.htb          # asks first; scope-checked
python3 pentest.py -e htb-box-reset enumerate 10.129.73.247                     # now includes box.htb
python3 pentest.py -e htb-box-reset hints remove 10.129.73.247 box.htb
```

`hints list` collects every DNS name the modules saw for the target, with where each was seen:
- TLS certificates (http.probe, nmap `ssl-cert`) and HTTP redirects;
- NTLM information (`rdp-ntlm-info`, `smtp-ntlm-info`, ...), LDAP RootDSE, SMB host and domain names;
- DNS answers (dig, dnsrecon, AD SRV records, permitted zone transfers);
- virtual-host discovery.

Nothing uses a hint until you accept it. `hints accept` checks scope (a name is evaluated as presented to the target's in-scope address; scope exclusions always win), asks for confirmation (`-y` to skip) and stores the name **for that target**. Every later `enumerate`, `full` or `run` includes accepted names automatically and re-checks their scope at the start of the run; names that fell out of scope are left out with a message. `/etc/hosts` is never edited.

A typical HTB flow: `full` shows a redirect to `http://box.htb/` → `hints accept TARGET box.htb` → `enumerate TARGET` probes `box.htb` and runs `http.vhost_discovery` under it → `hints list` shows e.g. `dev.box.htb` → accept it → `enumerate` again.
