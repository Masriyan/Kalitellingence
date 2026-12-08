# Troubleshooting Guide (v3.0)

Applies to `kalitelligence.sh` + `kalitelligence-v3-features.sh` v3.0.
All paths/flags below are verified against the scripts.

Start every session with:

```bash
ti-doctor --verify
tail -50 /var/log/ti-suite/install-*.log
```

---

## Install

### `EUID / "run as root"` error
```bash
sudo ./kalitelligence.sh --preset passive
sudo ./kalitelligence-v3-features.sh --all
```

### Permission denied on the script
```bash
chmod +x kalitelligence.sh kalitelligence-v3-features.sh verify-local.sh
```

### Hangs on package install
Usually slow mirror or too much parallelism:
```bash
sudo ./kalitelligence.sh --preset passive --parallel 2
# apt-family only: update lists manually
sudo apt update && sudo ./kalitelligence.sh --preset passive
```

### Package skipped on my distro
v3 maps packages per manager (apt/dnf/pacman/zypper) and **skips** what your distro
does not ship (e.g. `autopsy` on Arch, `torbrowser-launcher` on Fedora).
This is expected — check the log to confirm:
```bash
grep -i "no native package" /var/log/ti-suite/install-*.log
```
Install the missing piece from your distro or Flatpak if you need it.

### No supported package manager
The installer logs a warning and continues with Go/pip/git tools only.
Install `git curl python3` via your distro first for the full set.

### Unknown option / unknown preset
v3 fails fast (older versions only warned). Check spelling:
```bash
./kalitelligence.sh --help
./kalitelligence-v3-features.sh --help
```

---

## Helpers

### Command not found after install
```bash
bash -l -c 'command -v ti-health'   # new login shell? -> source ~/.bashrc
source ~/.bashrc
ti-doctor --verify                   # shows exactly what is missing
```

### `quick-recon` says "invalid domain"
The target must look like a real domain (`example.com`), not a URL or wildcard:
```bash
quick-recon -d example.com --deep     # not https://example.com/*
```

### Recon tools missing individually
`quick-recon` degrades: subfinder is required, everything else is optional.
Check what degraded:
```bash
ti-health
```

### `iocgrab` finds nothing
```bash
file suspect.txt                       # encoding? convert: iconv -f ISO-8859-1 -t UTF-8 a b
iocgrab suspect.txt --defang           # restores hxxp / [.] / (dot) forms
iocgrab suspect.txt --min-confidence 70
```

### Webshots empty
```bash
command -v chromium || command -v google-chrome   # need one of these
webshot https://example.com test.png
KALI_DRY_RUN=1 webshot -l urls.txt      # dry-run first for big lists
```

### `ti-report -f pdf` errors
PDF needs `pandoc` plus one renderer:
```bash
sudo apt install pandoc wkhtmltopdf    # Debian-family
# Fedora: sudo dnf install pandoc wkhtmltopdf
# Arch:   sudo pacman -S pandoc wkhtmltopdf
```

### Dashboard claims wrong numbers
```bash
ti-dashboard --once        # one snapshot, no loop
ti-dashboard --json        # script-friendly
sqlite3 ~/OSINT/ti-feeds.db "PRAGMA integrity_check;"
```

### Notifications never arrive
```bash
ti-config --show                       # redacted: confirms which webhooks exist
ti-notify "test" --dry-run             # shows payload without sending
curl -X POST -H 'Content-Type: application/json' \
  --data '{"text":"test"}' "$SLACK_WEBHOOK"
```
If `ti-config --show` shows nothing, set the hooks:
```bash
ti-config --set-secret slack_webhook
ti-config --set-secret discord_webhook
```

---

## Feeds / API / v3 modules

### `ti-feeds` fails
```bash
source ~/.ti-venv/bin/activate && pip install -q feedparser   # missing parser
ti-feeds --fetch
sqlite3 ~/OSINT/ti-feeds.db "SELECT COUNT(*) FROM feeds;"
```

### Old DB migrated?
v3 migrates automatically (`PRAGMA user_version` → 2). If a pre-v3 DB errors:
```bash
cp ~/OSINT/ti-feeds.db ~/OSINT/ti-feeds.db.bak
rm ~/OSINT/ti-feeds.db && ti-feeds --fetch
```

### API won't start
```bash
journalctl -u ti-api -n 50
sudo systemctl restart ti-api
curl -H "Authorization: Bearer $(python3 -c "import json;print(json.load(open('$HOME/.ti-suite/config.json'))['api_token'])")" \
  http://127.0.0.1:8080/health
```
No systemd (container/WSL)? Run manually — see [FEATURES_V3](FEATURES_V3.md#running-without-systemd).

### API returns 401
Every `/api/v1/*` endpoint needs the token:
```bash
ti-config --show | grep -o '"api_token":.*'   # redacted on purpose
# get it: python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/.ti-suite/config.json')))['api_token'])"
```

### `ti-enrich` returns nothing
No keys configured is the normal cause:
```bash
ti-config --set-secret vt_api_key
ti-config --set-secret shodan_api_key
ti-enrich 8.8.8.8 -t ipv4 -j
```

### Playbook fails
```bash
ti-playbook recon --builtin --vars domain=example.com            # no Ansible needed
ansible-playbook /opt/ti-playbooks/recon.yml --syntax-check     # Ansible path
```

---

## Updates / rollback

```bash
sudo ti-update --list        # available snapshots
sudo ti-update --rollback    # restore latest helper snapshot
ti-doctor --verify           # confirm state after rollback
```

If a system upgrade broke tools, roll back helpers first, then re-run the
main installer for the affected preset.

---

## Services & firewall

```bash
sudo systemctl restart tor && systemctl status tor
sudo ti-doctor --verify
# custom firewall already in place? skip ours:
sudo ./kalitelligence.sh --preset passive --no-ufw
```

---

## Reporting an issue

Include:
```bash
cat /etc/os-release | head -2
ti-doctor --verify
tail -100 /var/log/ti-suite/install-*.log
grep -i "error\|fail" /var/log/ti-suite/*.log | tail -20
```

- Issues: https://github.com/Masriyan/Kalitelligence/issues
- Security bugs: see [SECURITY.md](SECURITY.md) — do not open public issues.
