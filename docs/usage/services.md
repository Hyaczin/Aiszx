# Service enumeration

[← Usage guide](README.md)

```bash
python3 pentest.py -e lab enumerate 10.10.10.5                 # every applicable module
python3 pentest.py -e lab enumerate 10.10.10.5 -m smb -m ldap  # by family (or exact module id)
python3 pentest.py -e lab observations 10.10.10.5              # what the modules observed
```

Modules are planned from the services that recon identified. A module without a matching service plans no work.

| Module | Service | What it does (no credentials, no brute force) |
|--------|---------|-----------------------------------------------|
| `smb.netexec` | SMB | OS, host and domain name, signing, SMBv1. One null-session and one guest attempt to list shares. |
| `smb.enum4linux_ng` | SMB | `enum4linux-ng -A`: sessions, dialects, domain/OS info, and the shares, users and policy a null session reveals. No RID cycling. |
| `smb.smbclient` | SMB | Anonymous share list. |
| `dns.dig` | DNS | Server version, reverse lookup, SOA/NS/MX/TXT and a zone-transfer check. It queries domains from the options, the target hostname, accepted and `--vhost` names and **domains found by LDAP/SMB in the same run**. |
| `dns.ad_srv` | DNS | AD SRV records (domain controllers, Kerberos, kpasswd, global catalog) for the same domains. |
| `dns.dnsrecon` | DNS | `dnsrecon -t std` (SOA, NS, A/AAAA, MX, TXT, SRV) against the target's server only. No brute force; checks that would contact other name servers are switched off. |
| `rpc.endpoints` | MSRPC (135/593) | Anonymous endpoint-mapper listing (impacket `rpcdump`). Flags interfaces associated with authentication coercion (print spooler, EFSRPC, DFSNM, FSRVP). |
| `elasticsearch.info` | Elasticsearch | `GET /` and `GET /_cat/indices` only: does it answer without credentials? |
| `ssh.audit` | SSH | Banner, algorithms and host keys; algorithms ssh-audit flags as weak. |
| `ftp.anonymous` | FTP | Banner and the standard anonymous-login check; root listing if allowed. |
| `ldap.rootdse` | LDAP | RootDSE: naming contexts, domain, DNS host name, functional levels, DC identification. |
| `ldap.anonymous` | LDAP | Anonymous read of the default naming context: a bounded query (size limit 100) planned from RootDSE. |
| `nfs.showmount` | NFS | Exports and allowed clients. Nothing is mounted. |
| `snmp.walk` | SNMP | System MIB, **only with community strings you configure** (never guessed; masked in stored records). |
| `nse.service_info` | MSSQL, MySQL, RDP, SMTP, NFS, SMB, FTP, VNC, Redis, MongoDB, Memcached, rsync, Docker API | Information-only NSE scripts per service. Script names that suggest brute force, DoS, exploitation, fuzzing or vulnerability checks are refused. |
| `rservices.exposure` | rexec/rlogin/rsh | Passive: records the exposure for manual review. No login attempts. |

`observations TARGET` lists everything recorded, for example null sessions, signing not required, readable shares, allowed zone transfers, anonymous LDAP read, world-mountable NFS exports, weak SSH algorithms and anonymous FTP. These are unverified observations; the assessment stage (Milestone 7) turns them into findings with severity and confidence. Module options are documented in [config/modules.yaml](../../config/modules.yaml).
