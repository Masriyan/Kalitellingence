# v3.0 Improvement Record

Supersedes the Dec-2024 improvement summary. This file records what v3.0 (2026-12-08)
actually changed, what it deliberately did **not** do, and what remains.

## What v3.0 shipped (verified by `verify-local.sh`)

### Installer hardening
- Distro detection (apt/dnf/pacman/zypper) + per-distro package mapping; skip-by-design
  for packages a distro doesn't ship.
- Strict CLI: unknown flags/presets/proxies fail; `--proxy`/`--parallel` validated.
- Config merge (API keys survive reinstalls), `0600` perms.
- Idempotent appends (bashrc, torrc, cron, aliases) and per-user cron ownership fix.
- Go via distro package first, tarball fallback with checksum slot; PD tools pinned;
  pip floors; venv receives git-tool requirements.
- `KALI_DRY_RUN=1` + `--dry-run` across installers and every generated helper.

### New operability surface
- `ti-doctor --verify/--fix/--uninstall/--purge`, `ti-config --show/--set/--set-secret`.
- `ti-update --rollback/--list` with real helper snapshots.
- Shared `/opt/ti-suite/lib/lib.sh` sourced by all bash helpers.

### Helper fixes (each covered by the verify matrix)
| Helper | Fix |
|--------|-----|
| quick-recon | domain validation, `--resume/--diff/--dry-run`, bounded screenshots, graceful degradation |
| iocgrab | real counts + confidence, `--defang/--min-confidence/--json`, IPv4 regex fix |
| ti-feeds | migrations, `--since/--only/--export/--json` |
| ti-report | real PDF, escaped HTML, empty states, explicit unsupported-format error |
| ti-dashboard | `--once/--json` |
| new-case | type validation, findings register, dry-run |
| webshot | `--skip-existing/--parallel`, URL validation, fixed single-file output |
| ti-notify | safe JSON, installed unconditionally, rc=2 with no webhooks |
| ti-api | Bearer auth, localhost bind, enrich endpoint, venv systemd unit |
| ti-enrich | Shodan scope fix, retries/backoff, cache, redaction |
| ti-export | real STIX 2.1 (+ `recon`/`feeds` commands that docs previously invented) |
| ti-playbook | `--builtin` engine, validated vars |

## What v3.0 did NOT do (by design)

- No repo modularization (`lib/` tree): helpers stay generated heredocs + one shared lib.
  Rationale: single-file installers remain copy-paste portable; the lib covers reuse.
- No multi-user/RBAC, no encrypted config, no code signing (tracked in GAP_ANALYSIS.md).
- No web UI, no ML scoring, no TAXII server, no SIEM/TIP push connectors.
- No CI: `verify-local.sh` is the gate, runnable anywhere without root.

## Docs reconciled

README (v3.0, distro-neutral) · CHANGELOG (dated v3.0 entry) · TROUBLESHOOTING
(verified paths/flags only) · SECURITY (real model + honest limitations) ·
FEATURES_V3 (auth, enrich, builtin, STIX truth) · UPGRADE_GUIDE (correct paths,
silent installs, rollback plan) · GAP_ANALYSIS (status register) · ARCHITECTURE
(shipped vs planned tags) · CONTRIBUTING (verify gate) · AGENTS.md (agent deltas).

## How to confirm

```bash
./verify-local.sh   # ALL CHECKS PASSED (8)
```

---

*Record kept honest: if a doc claims it, an installer builds it, and the harness proves it.*
