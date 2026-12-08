# Kalitelligence v3 — Feature Documentation

Installed by `kalitelligence-v3-features.sh` **after** the core `kalitelligence.sh`.
Non-interactive: `sudo ./kalitelligence-v3-features.sh --all`
(or `--only api,enrich`, `--force`, `--list` for status).

**Verify**: `./verify-local.sh` (compiles every embedded tool, runs dry-run matrix).
Re-run safe: modules are skipped when already installed (`.v3-<module>` markers).

---

## 1. REST API (`ti-api`)

FastAPI server with OpenAPI docs, Bearer auth, localhost-only by default.

```bash
sudo ./kalitelligence-v3-features.sh --only api
sudo systemctl start ti-api      # systemd; see below if you have none
```

Docs: `http://127.0.0.1:8080/docs` (bind/port from `~/.ti-suite/config.json`:
`api_bind`, `api_port` — default `127.0.0.1:8080`).

### Auth
A Bearer token is generated at install into `~/.ti-suite/config.json` (`api_token`).
All `/api/v1/*` endpoints require it:

```bash
TOKEN=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.ti-suite/config.json')))['api_token'])")
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/stats
```

### Endpoints
| Method | Endpoint | Notes |
|--------|----------|-------|
| GET | `/health` | unauthenticated liveness |
| GET | `/api/v1/stats` | cases / recon jobs / feed items |
| POST | `/api/v1/ioc/extract` | `{"text": "...", "ioc_types": [...]}` |
| POST | `/api/v1/ioc/enrich` | delegates to `ti-enrich`; caches apply |
| POST | `/api/v1/recon/start` | background `quick-recon`; returns job id + output dir |
| GET/POST | `/api/v1/cases` | list / create (validated slugs + types) |
| GET | `/api/v1/feeds` | `?feed=&limit=` (max 200) |
| GET | `/api/v1/feeds/search` | `?query=` (min 3 chars) |

### Running without systemd
```bash
TI_API_TOKEN="$TOKEN" ~/.ti-venv/bin/python /opt/ti-api/main.py
# venv falls back to system python3 if ~/.ti-venv is absent
```

### Exposing beyond localhost
Change `api_bind` via `ti-config --set api_bind 0.0.0.0` **only behind** a reverse
proxy with TLS + auth — the service itself is single-token auth.

---

## 2. Terminal UI (`ti-tui`)

Rich-based live dashboard.

```bash
sudo ./kalitelligence-v3-features.sh --only tui
ti-tui
```

Shows active cases, recent recon, system stats, latest feeds. `Ctrl+C` exits.

---

## 3. IOC enrichment (`ti-enrich`)

VirusTotal + Shodan enrichment with retries, 24 h on-disk cache, risk scoring.

```bash
sudo ./kalitelligence-v3-features.sh --only enrich
ti-config --set-secret vt_api_key
ti-config --set-secret shodan_api_key
ti-enrich 8.8.8.8 -t ipv4
ti-enrich evil.com -t domain -j            # JSON (what the API consumes)
ti-enrich <hash> -t sha256 --no-cache     # bypass the cache
KALI_DRY_RUN=1 ti-enrich x -t domain       # shows redacted key status, no calls
```

| Score | Level | Meaning |
|-------|-------|---------|
| 75–100 | critical | investigate now |
| 50–74 | high | priority review |
| 25–49 | medium | monitor |
| 0–24 | low | informational |

Types: `ipv4 ipv6 domain url md5 sha1 sha256 email`. Shodan applies to `ipv4` only.

---

## 4. Exports (`ti-export`)

```bash
sudo ./kalitelligence-v3-features.sh --only export
ti-export cases -o ~/Exports/cases.json
ti-export cases --case CASE-20261208-acme -o ~/Exports/acme.json
ti-export iocs -f csv -o ~/Exports/iocs.csv
ti-export recon -o ~/Exports/recon.json
ti-export feeds -o ~/Exports/feeds.json
ti-export stix -o ~/Exports/threat-intel.stix.json
```

- `iocs` merges all `~/OSINT/iocs-*.csv`, summing counts and maxing confidence.
- `stix` emits a **valid STIX 2.1 bundle**: identity + indicators
  (`ipv4-addr`, `domain-name`, `url`, `email-addr`, file hashes) +
  `indicates` relationships, deterministic UUIDv5 IDs.
- `--dry-run` via `KALI_DRY_RUN=1` prints what would be written.

---

## 5. Playbooks (`ti-playbook`)

Ansible playbooks in `/opt/ti-playbooks/` **plus** a native `--builtin` engine,
so automation works even without Ansible installed.

```bash
sudo ./kalitelligence-v3-features.sh --only playbooks
ti-playbook recon --builtin --vars domain=example.com
ti-playbook ioc-monitor --builtin --vars 'iocs=evil.com,1.2.3.4'
ti-playbook daily-report --builtin
ti-playbook recon --ansible --vars domain=example.com   # force Ansible path
ti-playbook custom -f /opt/ti-playbooks/custom.yml     # Ansible only
```

Scheduled example (`crontab -e`):
```bash
0 * * * * /usr/local/bin/ti-playbook ioc-monitor --builtin --vars 'iocs=known-bad.com'
0 8 * * * /usr/local/bin/ti-playbook daily-report --builtin
0 3 * * 0 /usr/local/bin/ti-update
```

---

## Service & file map

| Item | Location |
|------|----------|
| API app | `/opt/ti-api/main.py` |
| API unit | `/etc/systemd/system/ti-api.service` |
| Playbooks | `/opt/ti-playbooks/*.yml` |
| Module markers | `/opt/ti-suite/.v3-<api\|tui\|enrich\|export\|playbooks>` |
| Feature logs | `/var/log/ti-suite/feature-install-*.log` |
| Shared lib | `/opt/ti-suite/lib/lib.sh` |

---

## Troubleshooting (v3)

| Symptom | Fix |
|---------|-----|
| API 401 | pass the Bearer token (see Auth) |
| API 503 "token not configured" | re-run installer (generates `api_token`) |
| `ti-enrich` empty | set keys via `ti-config --set-secret` |
| Playbook missing Ansible | default is `--builtin`; install Ansible only for `custom` |
| Reinstall a module | `sudo ./kalitelligence-v3-features.sh --only <m> --force` |

Full guide: [TROUBLESHOOTING.md](TROUBLESHOOTING.md) · Upgrade: [UPGRADE_GUIDE.md](UPGRADE_GUIDE.md)

---

*Happy hunting. 🎯*
