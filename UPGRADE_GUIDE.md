# Upgrade Guide: v2.x → v3.0

## What changes

v3.0 is **backward compatible** for data, stricter for CLI:

- Unknown flags/presets now **fail** (v2 only warned) — fix typos in your scripts.
- Config is **merged**, so API keys/webhooks survive re-installs.
- Helpers gain rollback, dry-run, JSON modes; nothing old is removed.
- Existing data (`~/Cases`, `~/Recon`, `~/OSINT/ti-feeds.db`, `~/OSINT/iocs-*.csv`) is reused in place.
- Old feed DBs migrate automatically (schema → v2).

## Recommended path

```bash
cd /path/to/Kalitelligence
git pull

# 1) re-run the core installer (merges config, idempotent)
sudo ./kalitelligence.sh --preset <your-preset>

# 2) install v3 modules non-interactively
sudo ./kalitelligence-v3-features.sh --all

# 3) verify
ti-doctor --verify
source ~/.bashrc
```

## Silent / scripted installs

```bash
sudo ./kalitelligence.sh --preset full --parallel 8 --dry-run   # preview
sudo ./kalitelligence.sh --preset full --enable-automation
sudo ./kalitelligence-v3-features.sh --all
sudo ./kalitelligence-v3-features.sh --only api,enrich --force  # reinstall subset
```

## Post-upgrade

```bash
ti-config --show                       # confirm config merged + redacted
ti-config --set-secret vt_api_key      # add enrichment keys
ti-config --set-secret shodan_api_key
sudo systemctl start ti-api           # if systemd is present
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/health
ti-dashboard --once
./verify-local.sh                      # repo-side, rootless sanity check
```

## New config keys (all optional, backward compatible)

```json
{
  "version": "3.0.0",
  "api_port": 8080,
  "api_bind": "127.0.0.1",
  "api_token": "<generated>",
  "vt_api_key": "",
  "shodan_api_key": ""
}
```

## Rollback plan

- Helpers: `sudo ti-update --rollback` (or `--list` to pick a snapshot).
- Full revert: `ti-doctor --uninstall` (helpers+config) or `--purge` (also data).
- v2 helpers keep working against v3 data — downgrading the scripts is enough;
  the feed DB migration only adds indexes, readable by old code.

## Checklist

- [ ] core re-installed, `ti-doctor --verify` clean
- [ ] v3 modules installed (`--list` shows all five)
- [ ] API token present, `/health` reachable with Bearer auth
- [ ] enrichment keys set, `ti-enrich <ioc> -t <type> -j` returns data
- [ ] `ti-export stix` produces a bundle that validates (see FEATURES_V3)
- [ ] cron/automation still as expected (`ti-automate` exists either way)
- [ ] old scripts/aliases updated for strict flags
