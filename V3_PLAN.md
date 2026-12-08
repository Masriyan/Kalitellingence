# Kalitelligence v3.0 — Engineering Plan (Install-First)

> Working plan for the v3.0 hardening release. Delivery rule: **every advertised command must be
> installable by a script**. No doc may describe a feature the installer doesn't create.

## Deliverables

| # | Deliverable | Type |
|---|-------------|------|
| 1 | `kalitelligence.sh` v3.0 — hardened core, single source of truth | installer |
| 2 | `kalitelligence-v3-features.sh` v3.0 — fixed, non-interactive, idempotent v3 modules | installer |
| 3 | `verify-local.sh` — static + mocked dry-run verification (no root, no host mutation) | dev tool |
| 4 | All `.md` reconciled with shipped code | docs |

## Verification loop

```bash
bash -n kalitelligence.sh
shellcheck kalitelligence.sh kalitelligence-v3-features.sh
./verify-local.sh          # doctor parse tests + mocked installer smoke test
```

Dry-run mechanism: `KALI_DRY_RUN=1` on any generated helper short-circuits execution after argument
parsing, printing `[dry-run] ...` lines instead of touching targets.

## v3.0 module map

### Core installer (`kalitelligence.sh`)
| Module | Generated | Purpose |
|--------|-----------|---------|
| `ti-doctor` | bash | Pre-flight/uninstall doctor: verify, --fix, --uninstall, --purge |
| shared lib | bash source | `lib.sh` with sanitizers + `ti_log`, sourced by all bash helpers |
| `quick-recon` | bash | recon + `--dry-run`, `--resume`, `--diff` |
| `ti-health` | bash | health + JSON output + service/db checks |
| `ti-update` | bash | updates + real rollback (`--rollback`) |
| `iocgrab` | python | IOC extractor, fixed CSV `count`, `--min-confidence`, `--defang` |
| `ti-feeds` | python | feeds, migrations, `--export`, `--since`, FTS-ish search |
| `ti-report` | bash | report + real PDF (pandoc/wkhtmltopdf), charts, empty states |
| `ti-dashboard` | bash | dashboard + `--once`/`--json` for scripting |
| `new-case` | bash | case templates + findings register |
| `webshot` | bash | screenshots + resume/skip-existing |
| `ti-notify` | bash | notifications + payload-safe JSON via jq |

### v3 features (`kalitelligence-v3-features.sh`)
| Module | Generated | Purpose |
|--------|-----------|---------|
| `ti-api` | python/systemd | FastAPI + Bearer auth + security headers; binds 127.0.0.1 by default |
| `ti-tui` | python | TUI dashboard |
| `ti-enrich` | python | enrichment + fixed Shodan scope bug + retries + cache |
| `ti-export` | bash/python | exports + **real STIX 2.1** (`--stix`) |
| `ti-playbook` | bash | playbooks + **builtin** deterministic workflow runner |

## Gap audit (verified against code, 2026-12-08)

### Critical (security / correctness)
| # | Finding | Evidence in code | Fix |
|---|---------|------------------|-----|
| G1 | Unknown CLI flags only warn; `--with-offsec`-like typos silently ignored | arg loop `*) warn`, main script 118-135 | `die` on unknown arg |
| G2 | Offensive tools can reach install via typo'd flag handling paths | `--with-*` family | strict parsing, explicit opt-in only |
| G3 | v3 script exits 1 under `set -euo pipefail` when v2 config lacks API-key fields | `jq`/`set -e` in helpers | merge config, `// empty` + `|| true` |
| G4 | v3 API binds `0.0.0.0`, no auth, CORS `*` | `uvicorn.run(host="0.0.0.0")` | bind `127.0.0.1`, Bearer token, CORS localhost |
| G5 | `ti-enrich` Shodan branch references `ioc_type` out of scope → NameError | `enrich_shodan` uses global only | pass type explicitly |
| G6 | `ti-enrich` sends API keys; no retry/backoff or redaction | `requests.get` once | retries + redacted logs |
| G7 | Helpers interpolate user input into commands (e.g. notify `-d "{\"text\":\"$MESSAGE\"}"`) | ti-notify heredoc | JSON-encode via `jq`/python |
| G8 | `set -u` main script + `${SUDO_USER}`-derived paths used unquoted | `$USER_HOME/...` fine, but `$2` reads | guard `$#`, quote all |
| G9 | Two installers both append to `~/.bashrc`, `/etc/tor/torrc`, cron → duplicates on re-run | cat >> in both | `grep -q` guards |
| G10 | `ti-update` "rollback" is impossible: backups only exist as a folder | copy block | `ti-update --rollback` restores snapshot |
| G11 | `quick-recon` writes `subs_*` cats into subs.txt but on re-run merges stale runs | `cat subs_*` | resume-aware per-run dir |
| G12 | No way to verify or clean up an install | n/a | `ti-doctor` |
| G13 | `webshot` single-url ignores second positional (`$2` after shift loop) | `OUT="${2:-...}"` | track URL arg |
| G14 | `iocgrab` CSV `count` column always 1 (dedup destroys counts) | `writer.writerow([...,1])` | real occurrence counts |
| G15 | `ti-report --format pdf` silently produces nothing (no branch) | `if html/elif md` | real PDF + explicit unsupported error |

### High (capability gaps vs. claims)
| # | Finding | Impact | Fix |
|---|---------|--------|-----|
| G16 | `ti-export stix` emits only an identity object, not valid STIX 2.1 | misleading | full bundle: identity + indicator + relationship |
| G17 | `ti-export` documented commands `recon`/`feeds` unimplemented | docs lie | implement + test |
| G18 | `ti-api` `/api/v1/ioc/enrich` documented but absent | docs lie | implement endpoint |
| G19 | Playbooks require Ansible but docs call it a "workflow engine" | heavy dep | `--builtin` engine, no Ansible needed |
| G20 | `ti-feeds` no schema migrations → schema changes break installs | data loss risk | `PRAGMA user_version` migrations |
| G21 | `ti-feeds` no export → no bridge to MISP/OpenCTI | silo | `--export json/csv` |
| G22 | No purge/uninstall path; users must hand-clean `/usr/local/bin`, `/opt`, cron | ops gap | `ti-doctor --uninstall/--purge` |
| G23 | No-install dry run → untestable, error-prone | quality | `KALI_DRY_RUN`, `--dry-run` flags |
| G24 | `webshot`/`quick-recon` screenshot loops are sequential and unthrottled | slow, ban risk | bounded parallelism (`xargs -P`) |
| G25 | `ti-dashboard` loops forever; unusable in scripts | automation | `--once`, `--json` |

### Medium (docs truth, tech debt)
| # | Finding | Fix |
|---|---------|-----|
| G26 | `TROUBLESHOOTING.md` references non-existent `feeds.db`, `--workers`, `--light`, `--cached`, `ti-dashboard --refresh`, `~/OSINT/venv` | rewrite to real paths/flags |
| G27 | `README` says 40+ tools & 12 feeds; feeds list has 12, ok, but "v3 new commands" are second script — clarify | clarify install order |
| G28 | `GAP_ANALYSIS.md` stale (claims docs missing when present), mixes auth/refactor asks | rewrite as v3 gap register with status |
| G29 | `IMPROVEMENTS_SUMMARY.md` overstates completion | rewrite honest status |
| G30 | `ARCHITECTURE.md` planned tree shown as if current | mark planner/current |
| G31 | `SECURITY.md` claims "input sanitization ✅" — not true | rewrite security model to reality (v3) |
| G32 | `UPGRADE_GUIDE.md` `/workspace` paths | fix to repo paths |
| G33 | `CHANGELOG` "Unreleased" lists unimplemented items | move to v3.0 section with truth |

## Guardrails

- No running the installer as root on this host; only `bash -n`, `shellcheck`, and `verify-local.sh`
  (mocked PATH shims) are allowed locally.
- Helpers stay standalone scripts in `/usr/local/bin`; shared code goes into `$TI_LIB_DIR/lib.sh`
  (`/opt/ti-suite/lib`), installed by both installers.
- Presets never include offensive tools; `--with-offsec` is explicit.
- All generated scripts must honor `KALI_DRY_RUN=1`.
