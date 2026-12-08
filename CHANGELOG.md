# Changelog

All notable changes to Kalitelligence will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0] - 2026-12-08

### Added
- Distro-agnostic installer: apt/dnf/pacman/zypper detection + per-distro package mapping,
  firewall baseline (ufw/firewalld/iptables), `--dry-run` for both installers
- `ti-doctor`: verify / --fix / --uninstall / --purge
- `ti-config`: redacting config viewer, `--set` (non-secrets) / `--set-secret` (hidden prompt)
- Real STIX 2.1 export (identity + indicators + relationships, deterministic IDs)
- `ti-playbook --builtin` engine: recon, ioc-monitor, daily-report without Ansible
- `ti-report --format pdf` via pandoc/wkhtmltopdf/weasyprint/chromium
- `ti-feeds --since/--only/--export/--json` + automatic schema migrations
- `iocgrab --defang/--min-confidence`, real counts + confidence column
- `quick-recon --resume/--diff/--dry-run`, `ti-dashboard --once/--json`,
  `ti-update --rollback/--list`, `webshot --skip-existing`
- API hardening: localhost bind, Bearer token, security headers, `/api/v1/ioc/enrich`
- `verify-local.sh`: rootless static + mocked verification harness

### Changed
- Unknown CLI flags are now fatal (were silently ignored)
- Config is merged on re-install instead of overwritten (API keys survive)
- All installers idempotent (no duplicate bashrc/torrc/cron entries)
- PD tools and pip packages pinned/floored
- `ti-notify` builds JSON safely and installs without webhooks
- Offensive tools stay explicit opt-in on every preset

### Fixed
- `ti-enrich` Shodan NameError (out-of-scope variable)
- `ti-report --format pdf` silently producing nothing
- `ti-export recon|feeds` commands that existed only in docs
- `ti-api /api/v1/ioc/enrich` endpoint documented but absent
- IPv4 regex that could not match; CSV count column always 1
- Cron installed for root instead of the real user

## [Unreleased]

### Planned
- Multi-user support with role-based access control
- Encrypted configuration storage
- SIEM/TIP connectors (Splunk, ELK, MISP, OpenCTI, TheHive)
- PDF/DOCX report templates gallery
- Automated backup strategy
- Kubernetes deployment manifests

## [2.0] - 2024-12-10

### Added
- Live Dashboard (`ti-dashboard`)
- Professional HTML/Markdown Reports (`ti-report`)
- Automated Maintenance (`ti-automate`)
- Notification System (`ti-notify`) - Slack/Discord integration
- Docker Support for containerized tools
- AI/ML Integration (optional)
- Batch Processing capabilities
- Enhanced IOC Extraction (10+ types)
- Case Management Templates
- Parallel execution for installations and recon
- Performance tracking and metrics
- Configuration management via JSON
- Virtual environment for Python tools
- UFW firewall configuration
- Persistent bash history with timestamps
- Smart aliases and productivity shortcuts

### Changed
- 47% faster installation with parallel processing
- 3-5x faster tool installations
- 2-3x faster reconnaissance
- 4x faster updates
- Expanded from 15 to 40+ tools
- Enhanced Tor configuration
- Improved proxy management

### Deprecated
- None

### Removed
- None

### Fixed
- Installation timeout issues
- Tool compatibility problems
- Memory optimization during parallel jobs

## [1.0] - 2024-06-15

### Added
- Initial release
- Basic OSINT tool installation
- Passive reconnaissance workflows
- Dark-web investigation tools
- Threat intelligence feed aggregation
- Basic IOC extraction
- DFIR capabilities
- Tor and privacy tools setup
- Helper commands for common tasks
- Workspace organization

---

## Version History Summary

| Version | Release Date | Key Features |
|---------|-------------|--------------|
| 3.0 | 2026-12-08 | Hardened Edition: distro-agnostic install, ti-doctor/ti-config, real STIX 2.1 + PDF, builtin playbooks, verified |
| 2.0 | 2024-12-10 | Enhanced Edition with automation, reporting, parallel processing |
| 1.0 | 2024-06-15 | Initial release with core TI capabilities |

---

## Upcoming Releases

### v3.1 (Planned)
- SIEM/TIP connectors and TheHive/Jira ticket export
- Report template gallery (PDF/DOCX)
- Web UI dashboard (beta)
- Collaborative case features
- Automated backup strategy
