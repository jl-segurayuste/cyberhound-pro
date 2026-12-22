# CyberHound Pro

[![Release](https://img.shields.io/github/v/release/jl-segurayuste/cyberhound-pro)](https://github.com/jl-segurayuste/cyberhound-pro/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![CI](https://github.com/jl-segurayuste/cyberhound-pro/actions/workflows/docker.yml/badge.svg?branch=master)](https://github.com/jl-segurayuste/cyberhound-pro/actions/workflows/docker.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

[Español](README.md) · **English**

**Continuous security auditing and monitoring for small businesses and homelabs.**

It scans your network, servers, containers, websites and code, finds vulnerabilities, malware and unsafe
settings, fixes many of them with one click (and can undo it), and keeps watching in real time. It runs as
a single instance or with several isolated organisations.

The interface and the detailed documentation are in Spanish.

<img src="docs/img/capturas/dashboard.png" alt="Dashboard with sample data">

<sub>Local instance with fictitious sample data. All 19 screens are in the [Spanish README](README.md#capturas).</sub>

## What it does

| Module | Description |
|--------|-------------|
| **Hardening** | 31 system checks, most of them with an automatic fix and undo |
| **Network** | Discovery (nmap/arp-scan), operating system, CVEs and an SSH audit of each host |
| **Remote SSH** | Audits several hosts in parallel and fixes them safely |
| **Malware** | YARA, hashes (VirusTotal/MalwareBazaar), auditd, cron and webshells, with quarantine |
| **Docker and Kubernetes** | 7 Docker checks and 11 for Kubernetes, plus image and live container analysis |
| **Code** | bandit, shellcheck, eslint and secret detection |
| **Web** | TLS, security headers, exposed files (`.git`, `.env`, backups), API/CORS and Nuclei |
| **DNS** | SPF, DMARC, DKIM, DNSSEC, CAA, and subdomains through Certificate Transparency |
| **Threat intelligence** | Shodan, VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX and Have I Been Pwned |
| **Scoring** | A contextual score from 0 to 100 that takes exposure into account |
| **Compliance** | Spain's ENS, ISO 27001:2022, PCI DSS v4.0 and CIS Controls v8, with an alert if it drops |
| **Monitoring** | Critical processes and files in real time (eBPF with bpftrace, or auditd) |
| **Integrations** | SIEM (Wazuh, Elasticsearch, Splunk), Jira, ServiceNow, email, webhooks, AWX and agents |

## Fixing and undoing

Many findings can be fixed with one click, on the server itself or on the remote host where they were found.
The design goal is that a fix never locks you out:

- **Undo**: each fix records what it needs to be reverted, such as a copy of the file, the previous
  permissions or the service state. Package installations are marked as not reversible.
- **Remote fixes** are built by CyberHound from the finding and run over SSH without a shell. Nothing
  returned by the audited host is ever executed.
- **sshd** changes are checked with `sshd -t` and by reading the effective value afterwards. If something is
  wrong, the files go back to how they were.
- **Firewall**: before enabling ufw it opens SSH and the web port.
- **SSH credentials** are stored encrypted and the API never returns them. Operators can use them, but not
  see them.

## Getting started

Only scan networks and systems you own or are authorised to test.

```bash
git clone https://github.com/jl-segurayuste/cyberhound-pro.git
cd cyberhound-pro
cp .env.example .env          # optional: CH_PASSWORD, CH_HOST, API keys…
docker compose up -d
docker compose logs cyberhound | grep -i contraseña   # generated password, if you did not set one
```

Open **https://localhost:8443**. The certificate is self-signed, so the browser will warn you. The container
uses the host's network to discover the LAN, but by default it only listens on `127.0.0.1`.

| Option | How |
|---|---|
| **Production** | `docker compose -f docker-compose.production.yml up -d` adds PostgreSQL, nginx with TLS and daily backups. Set `CH_PASSWORD` and `POSTGRES_PASSWORD` first |
| **systemd service** | `sudo bash install.sh`, tested on Ubuntu 24.04 and Debian 12 |

**Requirements:** Linux x86_64 with 2 vCPU, 2 GB of RAM and 3 GB of disk at minimum. For Nuclei and full YARA
scans, 4 vCPU and 8 GB are recommended. Several scans and all hardening fixes need root.

## Security of the tool itself

- Roles (administrator, operator and viewer) enforced on the server, two-factor authentication, revocable
  sessions and API tokens, and an audit log.
- Each organisation has its own database and an allowed scope: it can only scan the networks and domains the
  platform administrator has given it.
- The CI runs the tests on Python 3.11 to 3.15 and against PostgreSQL 16, with linting, type checking and
  security analysis.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

In Spanish: [reference](docs/REFERENCIA.md) (architecture, checks, REST API and configuration),
[user manual](docs/MANUAL-DE-USO.md), [changelog](CHANGELOG.md) and [contributing](CONTRIBUTING.md).

## License

AGPL-3.0, with every feature included and no paid editions. See [LICENSE](LICENSE).
Copyright © 2026 José Luis Segura Yuste.
