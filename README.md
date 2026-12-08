![Kalitelligence - Make Over Your Linux Box Into Threat Intelligence Banner](image.png)

# Kalitelligence – Turn any Linux into a Threat-Intelligence Workstation

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-3.0-blue.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian%20%7C%20Ubuntu%20%7C%20Fedora%20%7C%20Arch%20%7C%20openSUSE-26719E.svg)](#supported-distros)
[![Contributors](https://img.shields.io/github/contributors/Masriyan/Kalitelligence.svg)](CONTRIBUTING.md)

Kalitelligence turns a fresh Linux install into a working **Threat Intelligence (TI)**, **OSINT**,
**External Attack Surface Management (EASM)**, **dark-web** and **DFIR** workstation: toolchain,
workspaces, helper commands, feeds, reporting and case management — from one installer.

> ⚠️ Authorized use only. Some bundled tools are dual-use; you are responsible for legal scope.

---

## Quick Navigation

- **[Changelog](CHANGELOG.md)** · **[Contributing](CONTRIBUTING.md)** · **[Security](SECURITY.md)** · **[Code of Conduct](CODE_OF_CONDUCT.md)**
- **[Architecture](ARCHITECTURE.md)** · **[Troubleshooting](TROUBLESHOOTING.md)** · **[v3 upgrade](UPGRADE_GUIDE.md)** · **[v3 features](FEATURES_V3.md)**
- **[Gap analysis & roadmap](GAP_ANALYSIS.md)** · **[v3 engineering plan](V3_PLAN.md)** · **[Agent notes](AGENTS.md)**

---

## What's new in v3.0

v3.0 is a **hardening + capability** release. Every claim below is implemented by the installers in this repo (`verify-local.sh` proves the non-root parts).

### Distro-agnostic install
- Detects **apt / dnf / pacman / zypper** and maps logical package names to each native package.
- Firewall baseline via **ufw, firewalld or iptables** — whichever exists.
- `--dry-run` resolves and prints the plan without touching the host.

### Safety & operability
- **`ti-doctor`** — verify / `--fix` / `--uninstall` / `--purge` the whole install.
- **`ti-config`** — redacting viewer, `--set` for non-secrets, `--set-secret` (hidden prompt) for API keys.
- **Strict argument parsing** — unknown flags now fail instead of being silently ignored; `--with-offsec` is never implied.
- **Idempotent re-runs** — no duplicate `.bashrc`, `torrc` or cron entries.
- **Real rollback** — `ti-update --rollback` restores a real snapshot of helpers.
- **Pinned versions** — ProjectDiscovery tools and Python packages are pinned/floored.
- Shared helper library at `/opt/ti-suite/lib/lib.sh` (loggers, validators, dry-run plumbing).

### New / upgraded commands
| Command | v3 additions |
|---------|--------------|
| `quick-recon` | `--dry-run`, `--resume`, `--diff`, domain validation, bounded screenshot parallelism, graceful tool degradation |
| `iocgrab` | real occurrence **counts** + **confidence** column, `--defang`, `--min-confidence`, `--json` |
| `ti-feeds` | schema **migrations**, `--since`, `--only`, `--export json/csv`, `--json` |
| `ti-report` | HTML/Markdown **and real PDF** (pandoc/wkhtmltopdf/weasyprint/chromium), escaped output, empty states |
| `ti-dashboard` | `--once` and `--json` for scripts |
| `new-case` | validated case types, `findings.md` register, dry-run |
| `webshot` | `--skip-existing`, `--parallel`, URL validation, correct single-file output |
| `ti-notify` | JSON built with jq/python (no broken payloads), installed even without webhooks |
| `ti-update` | snapshot + `--rollback` + `--list` |

### v3 modules (second script)
| Command | Notes |
|---------|-------|
| `ti-api` | FastAPI server, **Bearer auth**, binds **127.0.0.1** by default, adds the previously-undocumented `/api/v1/ioc/enrich` |
| `ti-tui` | Rich terminal dashboard |
| `ti-enrich` | VirusTotal + Shodan, retries/backoff, 24h cache, fixed Shodan scoping bug, key redaction |
| `ti-export` | cases / iocs / recon / feeds + **valid STIX 2.1 bundle** (indicators + relationships) |
| `ti-playbook` | `--builtin` engine runs recon/ioc-monitor/daily-report **without Ansible**; Ansible still supported |

---

## Supported distros

Kalitelligence targets any Debian-family or rpm/Arch system with systemd and a mainstream package manager.
Tested mappings exist for: Kali, Debian, Ubuntu, Fedora, RHEL-likes, Arch, openSUSE.

Notes:
- Package availability differs per distro; the installer **skips** packages a distro doesn't ship (e.g. Autopsy on Arch) instead of aborting.
- `ti-api` uses systemd; without systemd you can still run it manually (see [FEATURES_V3](FEATURES_V3.md)).
- Tor, proxychains and chromium are optional; their absence degrades features, not the install.

---

## 📦 Installation

### Prerequisites
- Linux with sudo/root; ~5 GB free (passive) / 15 GB+ (full).
- Internet access. Bash 5+, Python 3.9+.

### Quick start
```bash
git clone https://github.com/Masriyan/Kalitelligence.git
cd Kalitelligence
chmod +x kalitelligence.sh
sudo ./kalitelligence.sh --preset passive
```

Preview first (no changes):
```bash
sudo ./kalitelligence.sh --preset full --dry-run
```

### Full ladder
```bash
# 1) core install
sudo ./kalitelligence.sh --preset full --parallel 8 \
  --slack-webhook "https://hooks.slack.com/services/..." \
  --discord-webhook "https://discord.com/api/webhooks/..."

# 2) v3 modules (non-interactive)
sudo ./kalitelligence-v3-features.sh --all
# or choose: --only api,export   |   --list to see status

# 3) verify
ti-doctor --verify
source ~/.bashrc   # load aliases
```

### Installer options
```
--preset passive|darkweb|easm|dfir|full|custom   tool set (default: passive)
--with-offsec        explicit opt-in for offensive tools (never implied)
--no-ufw             skip firewall baseline (ufw/firewalld/iptables)
--proxy none|tor     default proxy for recon
--parallel N         parallel jobs (1..64)
--no-auto-update     skip system upgrade + update config
--with-docker        install Docker + useful OSINT images
--enable-automation  cron: daily feed fetch, weekly updates
--with-ai            AI/ML packages (torch, transformers, spacy)
--slack-webhook URL  /  --discord-webhook URL
--dry-run            print the plan, change nothing
--debug  |  --version  |  -h/--help
```

v3 module installer:
```
--all | --only api,tui,enrich,export,playbooks | --force | --list | -h
```

---

## 🗂️ Workspace layout

```
~/OSINT/        feeds db (ti-feeds.db), IOC CSVs, enrichment cache
~/Recon/<domain>/<timestamp>/   subs.txt, httpx.txt, host_alive, nuclei_findings.txt, report.md, diff.md
~/Cases/CASE-<date>-<slug>/     case-info.json, README.md, findings.md, evidence/, iocs/, reports/ ...
~/Reports/      generated HTML/MD/PDF reports
~/Exports/      cases/iocs/feeds/STIX exports
~/DarkWeb/ ~/ThreatIntel/ ~/Vulnerabilities/ ~/Breaches/ ~/Malware/ ~/Captures/ ~/Logs/ ...
~/.ti-suite/config.json          runtime config (mode 600)
~/.ti-venv/                      Python venv for TI tooling
```

---

## 🧰 Command reference

### Recon
```bash
quick-recon -d example.com                      # passive pipeline
quick-recon -d example.com --deep --screenshot   # + critical/high nuclei + shots
quick-recon -d example.com --proxy tor --parallel 8
quick-recon -d example.com --resume ~/Recon/example.com/20240101-120000
quick-recon -d example.com --diff ~/Recon/example.com/20231201-090000
```
Output: `~/Recon/<domain>/<timestamp>/` + `report.md`.

### IOC
```bash
iocgrab suspicious.txt                      # -> ~/OSINT/iocs-<ts>.csv (type,value,count,confidence)
cat logs/*.log | iocgrab --json
iocgrab report.txt --defang --min-confidence 70
```

### Threat intel feeds
```bash
ti-feeds --fetch
ti-feeds --search ransomware
ti-feeds --since 2026-01-01 --list
ti-feeds --export json -o ~/Exports/feeds.json
```
DB: `~/OSINT/ti-feeds.db` (schema migrated automatically).

### Case management
```bash
new-case "acme-osint" --type osint --client "ACME" --ticket TI-2026-001
# types: osint | incident | malware | breach  → adds type-specific templates + findings.md
```

### Reports
```bash
ti-report ~/Recon/example.com/20240101-120000 --format html --title "ACME assessment"
ti-report ~/Recon/example.com/20240101-120000 -f md
ti-report ~/Recon/example.com/20240101-120000 -f pdf -o ~/Reports/acme.pdf
```

### Monitoring & ops
```bash
ti-dashboard            # live, Ctrl+C to exit
ti-dashboard --once     # one snapshot
ti-dashboard --json     # machine-readable
ti-health --json
ti-doctor --verify | --fix | --uninstall | --purge
ti-config --show ; ti-config --set-secret vt_api_key
sudo ti-update ; sudo ti-update --rollback ; sudo ti-update --list
ti-notify "recon done: 42 alive hosts"
```

### v3 modules
```bash
sudo systemctl start ti-api        # http://127.0.0.1:8080/docs
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/stats
ti-tui
ti-enrich evil.com -t domain -j
ti-export cases -o ~/Exports/cases.json
ti-export stix -o ~/Exports/threat-intel.stix.json
ti-playbook recon --builtin --vars domain=example.com
ti-playbook ioc-monitor --builtin --vars 'iocs=evil.com,1.2.3.4'
```

---

## 🔒 Security posture (what the installer actually does)

- UFW/firewalld/iptables baseline: deny inbound, allow outbound + ssh (skippable with `--no-ufw`).
- `~/.ti-suite/config.json` written `0600`; secrets set via hidden prompt (`ti-config --set-secret`).
- `ti-api`: **localhost bind**, Bearer token auth, CORS limited to localhost, no wildcard methods, security headers.
- Offensive tools only with explicit `--with-offsec`.
- All install logs in `/var/log/ti-suite/`.

Remaining limitations are tracked honestly in [GAP_ANALYSIS.md](GAP_ANALYSIS.md) and [SECURITY.md](SECURITY.md).

---

## ✅ Verify without root

`verify-local.sh` is the repo's own test harness — safe on any distro, no root, no network:

```bash
./verify-local.sh
```
It runs `bash -n`, `shellcheck -S error` (if present), extracts and compiles every embedded Python tool,
and executes the bash helpers' `--dry-run` paths against stubbed binaries.

---

## 🧪 Presets

| Preset | Focus | Includes |
|--------|-------|----------|
| `passive` (default) | Safe OSINT | OSINT + ProjectDiscovery |
| `darkweb` | Anonymity | OSINT + Tor/privacy stack |
| `easm` | Attack surface | ProjectDiscovery + scanners + intel |
| `dfir` | Forensics | OSINT + DFIR + analysis |
| `full` | Everything safe | All presets (offsec still opt-in) |
| `custom` | Minimal | Base only |

> 🔒 Offensive tooling requires `--with-offsec` regardless of preset.

---

## 🐞 Troubleshooting

Start with `ti-doctor --verify`, then see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

---

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run `./verify-local.sh` before opening a PR.

---

## ⚖️ Legal

For legal, ethical security work only: authorized testing, defensive operations, DFIR and threat intel.
You are responsible for authorization, law, privacy and chain of custody.

## 📜 License

[MIT](LICENSE).

---

**Version:** 3.0 · **Maintained by:** [@Masriyan](https://github.com/Masriyan)
