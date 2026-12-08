# Gap Analysis — v3.0 status register

> Supersedes the Dec-2024 analysis. That document's doc-gap section is now historical
> (the files it asked for exist); its code/architecture gaps were the input to v3.0.
> This file tracks **what is still open** after v3.0, with severity and owner-facing next steps.

Legend: ✅ closed in v3.0 · 🔶 partially addressed · ❌ open

## 1. Installer & platform

| # | Gap (2024) | v3.0 status | Notes |
|---|------------|-------------|-------|
| G-APT | apt-only, Kali-only | ✅ distro-agnostic (apt/dnf/pacman/zypper) | untested matrix: Arch `autopsy` absent → skip-by-design |
| G-PIN | unpinned `@latest` / pip | ✅ PD versions pinned, pip floors | refresh cadence: bump `PD_VERSIONS` quarterly |
| G-FIRE | UFW-only firewall | ✅ ufw/firewalld/iptables fallback | persistence only for ufw/firewalld |
| G-IDEM | duplicate bashrc/torrc/cron appends | ✅ guarded appends | torrc block still appends; dedupe on next touch |
| G-UNDO | no uninstall | ✅ `ti-doctor --uninstall/--purge` | `--fix` is advisory only (re-run installer) |
| G-DRY | no dry-run / no tests | ✅ `--dry-run` everywhere + `verify-local.sh` | VM install test still manual |
| G-ROLL | fake rollback | ✅ real helper snapshots | snapshots don't cover `/opt/*` git tools or pip |

## 2. Security model

| # | Gap (2024) | v3.0 status | Notes |
|---|------------|-------------|-------|
| S-INJ | unvalidated domain input | ✅ validators in recon/webshot/API | assetfinder/amass args still pass-through — low risk, track |
| S-SECRET | plaintext keys, echo'd | 🔶 `0600` + hidden prompt + redaction | still plaintext-at-rest; secret-manager integration open |
| S-API | no auth / 0.0.0.0 | ✅ Bearer + localhost + headers | single static token; rotation = reinstall or `ti-config --set-secret api_token` + restart |
| S-AUDIT | no audit trail | 🔶 install/update logs, case timestamps | no per-action user audit; needs multi-user first |
| S-SIGN | no signatures/checksums | ❌ open | Go tarball has empty pin slot; git SHAs unpinned — document, then enforce |
| S-MULTI | single-user | ❌ open | requires architecture change (server + RBAC) |

## 3. Data & interop

| # | Gap (2024) | v3.0 status | Notes |
|---|------------|-------------|-------|
| D-STIX | STIX stub (identity only) | ✅ real bundle | TAXII server What's not: no TAXII server, no MISP/OpenCTI push |
| D-FEEDS | no migrations/export | ✅ migrations + `--export` | SQLite FTS (`LIKE` today) is the next step |
| D-BACKUP | no backups | 🔶 helper snapshots only | case-data backup strategy still user-owned |
| D-CORR | no correlation/threat scoring | 🔶 heuristic 0–100 risk score | ML scoring + entity graph remain research items |

## 4. Automation & UX

| # | Gap (2024) | v3.0 status | Notes |
|---|------------|-------------|-------|
| A-PLAY | Ansible-only playbooks | ✅ `--builtin` engine | `custom` still needs Ansible |
| A-RPT | no PDF | ✅ pandoc/wkhtmltopdf path | DOCX/XLSX templates gallery open |
| A-DASH | loop-only dashboard | ✅ `--once/--json` | web UI still future |
| A-TUI | — | ✅ `ti-tui` | keyboard-driven actions (new case, rerun) not yet wired |

## 5. Docs truth (closed this release)

- `TROUBLESHOOTING.md` rewritten: removed references to `feeds.db`, `--workers`,
  `--light/--cached`, `ti-dashboard --refresh`, `~/OSINT/venv`.
- `SECURITY.md` rewritten to the real v3 model (no more "sanitization ✅" claim).
- `ARCHITECTURE.md` still describes a planned `lib/` tree — now partially true
  (`/opt/ti-suite/lib/lib.sh` ships); full modularization remains future work.
- `FEATURES_V3.md` / `UPGRADE_GUIDE.md` rewritten to installed behavior
  (auth, enrich endpoint, builtin engine, correct paths).
- `CHANGELOG.md` v3.0 entry reflects shipped code; future items moved to Unreleased/Planned.

## 6. Recommended next quarter

1. **Sign + pin**: GPG-sign releases, pin Go tarball SHA + git SHAs (S-SIGN).
2. **Backup story**: `ti-backup` (cases+feeds+config → timestamped archive + restore).
3. **MISP/OpenCTI push**: reuse the STIX builder; start with file-drop + API push.
4. **FTS + retention**: SQLite FTS5 index, `--retention-days` prune for feeds.
5. **Systemd-less API**: first-class `ti-api` foreground/daemon wrapper for containers.
6. **VM install matrix**: Kali + Ubuntu + Fedora smoke installs in CI (manual today).

---

**Maintained with**: `V3_PLAN.md` (build plan) · `verify-local.sh` (proof) · `CHANGELOG.md` (history)
**Last updated**: 2026-12-08
