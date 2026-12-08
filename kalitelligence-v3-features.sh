#!/usr/bin/env bash
# Kalitelligence v3.0 — feature modules for an existing v2/v3 core install.
# Run AFTER kalitelligence.sh. Idempotent: re-running skips installed modules
# unless --force is given. Non-interactive via --all / --only.

set -euo pipefail

KALI_V3_VERSION="3.0.0"
FORCE=0
ONLY=""
INSTALL_ALL=0
LIST_ONLY=0

usage_v3() {
  cat <<USAGE
Kalitelligence v$KALI_V3_VERSION feature installer (run after kalitelligence.sh)

Usage: sudo $0 [OPTIONS]

  --all                  Install all v3 modules (non-interactive)
  --only a,b,c           Install named modules: api,tui,enrich,export,playbooks
  --force                Reinstall even if already installed
  --list                 List module status and exit
  -h, --help             Show this help

Without options an interactive menu is shown.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all) INSTALL_ALL=1; shift;;
    --only) [[ -n "${2:-}" ]] || { echo "--only needs a value" >&2; exit 1; }; ONLY="$2"; shift 2;;
    --force) FORCE=1; shift;;
    --list) LIST_ONLY=1; shift;;
    -h|--help) usage_v3; exit 0;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 1;;
  esac
done

echo "========================================="
echo "  Kalitelligence v$KALI_V3_VERSION Feature Installer"
echo "========================================="
echo

# Detect user home
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  REAL_USER="${SUDO_USER}"
else
  REAL_USER="$(logname 2>/dev/null || echo root)"
fi
USER_HOME="$(eval echo ~"${REAL_USER}")"
TI_LIB_DIR="/opt/ti-suite/lib"

LOG_DIR="/var/log/ti-suite"
mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/feature-install-$(date +%Y%m%d-%H%M%S).log"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG_FILE"; }
ok() { echo -e "\033[0;32m[✓]\033[0m $*" | tee -a "$LOG_FILE"; }
warn() { echo -e "\033[0;33m[!]\033[0m $*" | tee -a "$LOG_FILE" >&2; }
die() { echo -e "\033[0;31m[✗]\033[0m $*" | tee -a "$LOG_FILE" >&2; exit 1; }

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "run as root (sudo $0)"
[[ -d "$TI_LIB_DIR" ]] || warn "core lib not found ($TI_LIB_DIR) — run kalitelligence.sh first for full integration"

VENV_PY="$USER_HOME/.ti-venv/bin/python"
venv_run() {
  if [[ -x "$VENV_PY" ]]; then su - "$REAL_USER" -c "$VENV_PY -m pip install -q $*" 2>&1 | tee -a "$LOG_FILE";
  else python3 -m pip install -q --break-system-packages "$@" 2>&1 | tee -a "$LOG_FILE" || \
       warn "pip install failed (no venv, no --break-system-packages support?)"; fi
}

# Marker helpers: /opt/ti-suite/.v3-<module> records installed version.
mod_done() { [[ $FORCE -eq 0 && -f "/opt/ti-suite/.v3-$1" ]]; }
mod_mark() { mkdir -p /opt/ti-suite; echo "$KALI_V3_VERSION $(date -Iseconds)" > "/opt/ti-suite/.v3-$1"; }

# API Bearer token: generated once, stored 600 in the user config.
api_token_ensure() {
  local cfg="$USER_HOME/.ti-suite/config.json"
  local tok=""
  if command -v jq >/dev/null 2>&1 && [[ -f "$cfg" ]]; then
    tok="$(jq -r '.api_token // empty' "$cfg")"
  fi
  if [[ -z "$tok" || "$tok" == "null" ]]; then
    tok="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    if command -v jq >/dev/null 2>&1 && [[ -f "$cfg" ]]; then
      jq --arg t "$tok" '.api_token=$t' "$cfg" > "$cfg.new" && mv "$cfg.new" "$cfg"
    fi
    chmod 600 "$cfg" 2>/dev/null || true
    chown "$REAL_USER:$REAL_USER" "$cfg" 2>/dev/null || true
  fi
  printf '%s' "$tok"
}

module_status() {
  for m in api tui enrich export playbooks; do
    if [[ -f "/opt/ti-suite/.v3-$m" ]]; then echo "$m: installed ($(cat "/opt/ti-suite/.v3-$m"))";
    else echo "$m: missing"; fi
  done
}

if [[ $LIST_ONLY -eq 1 ]]; then module_status; exit 0; fi

# ========== FEATURE 1: REST API Server (v3: auth, localhost, enrich endpoint) ==========
install_rest_api() {
    mod_done api && { log "api already installed (use --force to reinstall)"; return 0; }
    log "Installing REST API server..."

    venv_run "fastapi>=0.110 uvicorn>=0.29 python-multipart>=0.0.9 pydantic>=2.5"

    mkdir -p /opt/ti-api
    TOKEN="$(api_token_ensure)"
    API_BIND="$(jq -r '.api_bind // "127.0.0.1"' "$USER_HOME/.ti-suite/config.json" 2>/dev/null || echo 127.0.0.1)"
    API_PORT="$(jq -r '.api_port // 8080' "$USER_HOME/.ti-suite/config.json" 2>/dev/null || echo 8080)"

    cat > /opt/ti-api/main.py <<'APICODE'
#!/usr/bin/env python3
"""Kalitelligence REST API (v3): Bearer auth, localhost bind, enrich endpoint."""
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
import uvicorn

APP_VERSION = "3.0.0"
USER_HOME = Path(os.path.expanduser("~"))
CASES_DIR = USER_HOME / "Cases"
RECON_DIR = USER_HOME / "Recon"
OSINT_DIR = USER_HOME / "OSINT"
DB_PATH = OSINT_DIR / "ti-feeds.db"

CFG = json.load(open(USER_HOME / ".ti-suite" / "config.json")) if (USER_HOME / ".ti-suite" / "config.json").exists() else {}
API_TOKEN = os.environ.get("TI_API_TOKEN") or CFG.get("api_token", "")
API_BIND = os.environ.get("TI_API_BIND") or str(CFG.get("api_bind", "127.0.0.1"))
API_PORT = int(os.environ.get("TI_API_PORT") or CFG.get("api_port", 8080))
ALLOWED = [o.strip() for o in str(CFG.get("api_cors", "http://localhost:8080,http://127.0.0.1:8080")).split(",") if o.strip()]

_QRX = {
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b",
    "domain": r"\b(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}\b",
    "url": r"https?://[^\s\"'<>)]+",
    "email": r"\b[a-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "cve": r"\bCVE-\d{4}-\d{4,7}\b",
}

app = FastAPI(title="Kalitelligence API", description="Threat Intelligence Suite REST API",
              version=APP_VERSION, docs_url="/docs", redoc_url="/redoc")
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED, allow_credentials=True,
                   allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])

bearer = HTTPBearer(auto_error=False)

def require_auth(creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="API token not configured (run installer)")
    if creds is None or creds.scheme.lower() != "bearer" or creds.credentials != API_TOKEN:
        raise HTTPException(status_code=401, detail="invalid or missing Bearer token",
                            headers={"WWW-Authenticate": "Bearer"})
    return True

@app.middleware("http")
async def _headers(request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

class IOCRequest(BaseModel):
    text: str
    ioc_types: Optional[List[str]] = None

class ReconRequest(BaseModel):
    domain: str
    deep: bool = False
    screenshot: bool = False
    parallel: int = 4

class CaseCreate(BaseModel):
    name: str
    case_type: str = "osint"
    client: Optional[str] = None
    ticket: Optional[str] = None

class EnrichRequest(BaseModel):
    ioc: str
    ioc_type: str

@app.get("/health")
async def health_check():
    return {"status": "healthy", "version": APP_VERSION, "timestamp": datetime.now().isoformat()}

@app.post("/api/v1/ioc/extract", dependencies=[Depends(require_auth)])
async def extract_iocs(req: IOCRequest):
    wanted = req.ioc_types or list(_QRX)
    found: Dict[str, list] = {}
    for t in wanted:
        if t not in _QRX:
            raise HTTPException(status_code=400, detail=f"unknown IOC type: {t}")
        found[t] = sorted(set(re.findall(_QRX[t], req.text, re.IGNORECASE)))
    return {"total": sum(len(v) for v in found.values()), "iocs": found}

@app.post("/api/v1/ioc/enrich", dependencies=[Depends(require_auth)])
async def enrich_ioc(req: EnrichRequest):
    """Enrich a single IOC via the ti-enrich helper (honours its cache/keys)."""
    import shutil
    exe = shutil.which("ti-enrich")
    if not exe:
        raise HTTPException(status_code=501, detail="ti-enrich not installed")
    try:
        out = subprocess.run([exe, req.ioc, "-t", req.ioc_type, "-j"],
                             capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="enrichment timed out")
    if out.returncode != 0:
        raise HTTPException(status_code=502, detail=f"enrichment failed: {out.stderr.strip()[:300]}")
    return json.loads(out.stdout or "{}")

@app.post("/api/v1/recon/start", dependencies=[Depends(require_auth)])
async def start_recon(req: ReconRequest, bg: BackgroundTasks):
    if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$", req.domain) or "." not in req.domain:
        raise HTTPException(status_code=400, detail="invalid domain")
    job = datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = RECON_DIR / req.domain / job
    outdir.mkdir(parents=True, exist_ok=True)

    def _run():
        try:
            cmd = ["/usr/local/bin/quick-recon", "-d", req.domain, "--parallel", str(max(1, min(req.parallel, 32)))]
            if req.deep:
                cmd.append("--deep")
            if req.screenshot:
                cmd.append("--screenshot")
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
            (outdir / "api_result.json").write_text(json.dumps(
                {"job_id": job, "status": "completed", "stdout": r.stdout[-4000:],
                 "stderr": r.stderr[-2000:], "returncode": r.returncode}, indent=2))
        except Exception as e:  # noqa: BLE001
            (outdir / "api_result.json").write_text(json.dumps({"job_id": job, "status": "failed", "error": str(e)}, indent=2))

    bg.add_task(_run)
    return {"job_id": job, "status": "started", "output_dir": str(outdir)}

@app.get("/api/v1/cases", dependencies=[Depends(require_auth)])
async def list_cases(status: Optional[str] = None):
    cases = []
    if CASES_DIR.exists():
        for d in CASES_DIR.glob("CASE-*"):
            info = d / "case-info.json"
            if info.exists():
                c = json.loads(info.read_text())
                if status is None or c.get("status") == status:
                    cases.append(c)
    return {"cases": cases}

@app.post("/api/v1/cases", dependencies=[Depends(require_auth)])
async def create_case(c: CaseCreate):
    slug = re.sub(r"[^a-z0-9._-]+", "-", c.name.lower())[:60].strip("-")
    if not slug:
        raise HTTPException(status_code=400, detail="case name produces empty slug")
    if c.case_type not in ("osint", "incident", "malware", "breach"):
        raise HTTPException(status_code=400, detail="bad case_type")
    cid = f"CASE-{datetime.now():%Y%m%d}-{slug}"
    d = CASES_DIR / cid
    if d.exists():
        raise HTTPException(status_code=409, detail="case already exists")
    d.mkdir(parents=True)
    info = {"case_id": cid, "case_name": c.name, "type": c.case_type, "client": c.client,
            "ticket": c.ticket, "opened": datetime.now().isoformat(), "status": "open"}
    (d / "case-info.json").write_text(json.dumps(info, indent=2))
    return info

@app.get("/api/v1/feeds", dependencies=[Depends(require_auth)])
async def get_feeds(limit: int = 20, feed: Optional[str] = None):
    if not DB_PATH.exists():
        raise HTTPException(status_code=404, detail="no feeds database (run ti-feeds --fetch)")
    limit = max(1, min(limit, 200))
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    q = "SELECT feed,title,link,published,summary,fetched_at FROM feeds"
    args: tuple = ()
    if feed:
        q += " WHERE feed = ?"
        args = (feed,)
    q += " ORDER BY fetched_at DESC LIMIT ?"
    rows = [dict(r) for r in cur.execute(q, (*args, limit))]
    con.close()
    return {"feeds": rows, "count": len(rows)}

@app.get("/api/v1/feeds/search", dependencies=[Depends(require_auth)])
async def search_feeds(query: str = Query(..., min_length=3, max_length=200)):
    if not DB_PATH.exists():
        raise HTTPException(status_code=404, detail="no feeds database")
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(
        "SELECT feed,title,link,published,summary FROM feeds WHERE title LIKE ? OR summary LIKE ?"
        " ORDER BY fetched_at DESC LIMIT 50", (f"%{query}%", f"%{query}%"))]
    con.close()
    return {"results": rows, "count": len(rows)}

@app.get("/api/v1/stats", dependencies=[Depends(require_auth)])
async def get_statistics():
    stats = {"cases": 0, "recon_jobs": 0, "feed_items": 0}
    if CASES_DIR.exists():
        stats["cases"] = len(list(CASES_DIR.glob("CASE-*")))
    if RECON_DIR.exists():
        stats["recon_jobs"] = sum(1 for dom in RECON_DIR.iterdir() if dom.is_dir() for _ in dom.iterdir())
    if DB_PATH.exists():
        con = sqlite3.connect(str(DB_PATH))
        stats["feed_items"] = con.execute("SELECT COUNT(*) FROM feeds").fetchone()[0]
        con.close()
    return stats

if __name__ == "__main__":
    uvicorn.run(app, host=API_BIND, port=API_PORT)
APICODE

    # systemd unit (venv python preferred, root locked to the service user flow)
    VENV_PY_UNIT="$USER_HOME/.ti-venv/bin/python"
    PYBIN="$VENV_PY_UNIT"
    [[ -x "$VENV_PY_UNIT" ]] || PYBIN="$(command -v python3)"
    cat > /etc/systemd/system/ti-api.service <<SYSTEMD
[Unit]
Description=Kalitelligence REST API Server
After=network.target

[Service]
Type=simple
User=$REAL_USER
WorkingDirectory=/opt/ti-api
Environment="PATH=/usr/local/bin:/usr/bin:/bin"
ExecStart=$PYBIN /opt/ti-api/main.py
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
SYSTEMD

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
        systemctl enable --now ti-api || warn "ti-api failed to start (journalctl -u ti-api)"
        ok "REST API installed: http://$API_BIND:$API_PORT (docs: /docs, Bearer token in ~/.ti-suite/config.json)"
    else
        warn "no systemd — start manually: TI_API_TOKEN=\$(ti-config --show | grep api_token) $PYBIN /opt/ti-api/main.py"
        ok "REST API files installed in /opt/ti-api"
    fi
    mod_mark api
}

# ========== FEATURE 2: TUI Dashboard ==========
install_tui_dashboard() {
    log "Installing Terminal UI dashboard..."
    
    if [[ -d "$USER_HOME/.ti-venv" ]]; then
        source "$USER_HOME/.ti-venv/bin/activate"
        pip install -q rich textual 2>&1 | tee -a "$LOG_FILE"
    fi
    
    cat > /usr/local/bin/ti-tui <<'TUICODE'
#!/usr/bin/env python3
"""
Kalitelligence Terminal UI Dashboard
Interactive terminal-based interface for TI suite
"""
import os
import subprocess
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich import box
import time

console = Console()

USER_HOME = Path(os.path.expanduser("~"))
CASES_DIR = USER_HOME / "Cases"
RECON_DIR = USER_HOME / "Recon"
OSINT_DIR = USER_HOME / "OSINT"

def get_system_stats():
    """Get system statistics"""
    import shutil
    
    total, used, free = shutil.disk_usage(str(USER_HOME))
    
    try:
        result = subprocess.run(['uptime', '-p'], capture_output=True, text=True)
        uptime = result.stdout.strip()
    except:
        uptime = "unknown"
    
    return {
        "disk_used": used // (1024**3),
        "disk_free": free // (1024**3),
        "disk_percent": round(used / total * 100, 1),
        "uptime": uptime
    }

def get_active_cases():
    """Get active cases"""
    cases = []
    if CASES_DIR.exists():
        for case_dir in CASES_DIR.glob("CASE-*"):
            info_file = case_dir / "case-info.json"
            if info_file.exists():
                import json
                with open(info_file) as f:
                    info = json.load(f)
                    if info.get("status") == "open":
                        cases.append(info)
    return cases[:5]

def get_recent_recon():
    """Get recent recon jobs"""
    recon_jobs = []
    if RECON_DIR.exists():
        for domain_dir in sorted(RECON_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:5]:
            if domain_dir.is_dir():
                latest = max(domain_dir.iterdir(), key=lambda x: x.stat().st_mtime, default=None)
                if latest:
                    recon_jobs.append({
                        "domain": domain_dir.name,
                        "run": latest.name,
                        "time": datetime.fromtimestamp(latest.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                    })
    return recon_jobs

def create_layout():
    """Create dashboard layout"""
    layout = Layout()
    layout.split(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3)
    )
    layout["body"].split_row(
        Layout(name="left"),
        Layout(name="right")
    )
    layout["left"].split(
        Layout(name="cases"),
        Layout(name="recon")
    )
    return layout

def make_header():
    """Make header panel"""
    grid = Table.grid(expand=True)
    grid.add_column(justify="left")
    grid.add_column(justify="right")
    
    grid.add_row(
        Text("🎯 Kalitelligence Dashboard", style="bold cyan"),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    
    return Panel(grid, style="bold white on blue")

def make_footer():
    """Make footer panel"""
    return Panel(
        "Commands: q=Quit | r=Refresh | c=New Case | s=Stats",
        style="white on blue"
    )

def make_cases_panel():
    """Make cases panel"""
    cases = get_active_cases()
    
    table = Table(box=box.SIMPLE, expand=True)
    table.add_column("Case ID", style="cyan")
    table.add_column("Type", style="magenta")
    table.add_column("Opened", style="green")
    
    for case in cases:
        table.add_row(
            case.get("case_id", "Unknown")[:20],
            case.get("type", "unknown"),
            case.get("opened", "")[:10] if case.get("opened") else ""
        )
    
    if not cases:
        table.add_row("No active cases", "", "")
    
    return Panel(table, title="📁 Active Cases", border_style="cyan")

def make_recon_panel():
    """Make recon panel"""
    jobs = get_recent_recon()
    
    table = Table(box=box.SIMPLE, expand=True)
    table.add_column("Domain", style="yellow")
    table.add_column("Run", style="blue")
    table.add_column("Time", style="green")
    
    for job in jobs:
        table.add_row(
            job["domain"][:15],
            job["run"][-12:] if len(job["run"]) > 12 else job["run"],
            job["time"]
        )
    
    if not jobs:
        table.add_row("No recent jobs", "", "")
    
    return Panel(table, title="🔍 Recent Recon", border_style="yellow")

def make_stats_panel():
    """Make stats panel"""
    stats = get_system_stats()
    
    grid = Table.grid(expand=True)
    grid.add_column(style="bold cyan")
    grid.add_column(style="white")
    
    grid.add_row("Disk Used:", f"{stats['disk_used']} GB ({stats['disk_percent']}%)")
    grid.add_row("Disk Free:", f"{stats['disk_free']} GB")
    grid.add_row("Uptime:", stats['uptime'])
    
    # Count totals
    case_count = len(list(CASES_DIR.glob("CASE-*"))) if CASES_DIR.exists() else 0
    recon_count = sum(1 for d in RECON_DIR.iterdir() if d.is_dir()) if RECON_DIR.exists() else 0
    
    grid.add_row("", "")
    grid.add_row("Total Cases:", str(case_count))
    grid.add_row("Total Recon Jobs:", str(recon_count))
    
    return Panel(grid, title="📊 System Stats", border_style="green")

def main_loop():
    """Main dashboard loop"""
    layout = create_layout()
    
    layout["header"].update(make_header())
    layout["footer"].update(make_footer())
    layout["left"]["cases"].update(make_cases_panel())
    layout["left"]["recon"].update(make_recon_panel())
    layout["right"].update(make_stats_panel())
    
    with Live(layout, refresh_per_second=1, screen=True) as live:
        while True:
            time.sleep(1)
            layout["header"].update(make_header())
            layout["left"]["cases"].update(make_cases_panel())
            layout["left"]["recon"].update(make_recon_panel())
            layout["right"].update(make_stats_panel())

if __name__ == "__main__":
    try:
        main_loop()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Dashboard closed[/bold yellow]")
TUICODE

    chmod +x /usr/local/bin/ti-tui
    ok "TUI dashboard installed (run: ti-tui)"
}

# ========== FEATURE 3: IOC Enrichment (v3: Shodan fix, retries, cache) ==========
install_ioc_enrichment() {
    mod_done enrich && { log "enrich already installed (use --force)"; return 0; }
    log "Installing IOC enrichment tool..."
    venv_run "requests>=2.31"

    cat > /usr/local/bin/ti-enrich <<'ENRICHCODE'
#!/usr/bin/env python3
"""IOC enrichment: VirusTotal + Shodan, risk scoring, retries, on-disk cache (v3)."""
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("requests not installed (install via ~/.ti-venv)", file=sys.stderr)
    sys.exit(3)

CONFIG_FILE = Path.home() / ".ti-suite" / "config.json"
CACHE_DIR = Path.home() / "OSINT" / ".enrich-cache"
CACHE_TTL = 24 * 3600
DRY_RUN = os.environ.get("KALI_DRY_RUN", "0") == "1"
TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email")


def load_config():
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text())
        except json.JSONDecodeError:
            return {}
    return {}


def redact(key):
    if not key:
        return "<none>"
    return key[:4] + "…" + key[-2:] if len(key) > 8 else "****"


def cache_get(ioc, ioc_type):
    p = CACHE_DIR / hashlib.sha256(f"{ioc_type}:{ioc}".encode()).hexdigest()
    if p.exists() and (time.time() - p.stat().st_mtime) < CACHE_TTL:
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError:
            return None
    return None


def cache_put(ioc, ioc_type, data):
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        p = CACHE_DIR / hashlib.sha256(f"{ioc_type}:{ioc}".encode()).hexdigest()
        p.write_text(json.dumps(data))
    except OSError:
        pass


def http_get(url, headers=None, params=None, tries=3):
    last = None
    for attempt in range(tries):
        try:
            r = requests.get(url, headers=headers, params=params, timeout=15)
            if r.status_code == 429:
                time.sleep(2 ** attempt)
                continue
            return r
        except requests.RequestException as e:  # network blips
            last = e
            time.sleep(2 ** attempt)
    if last:
        raise last
    return None


def enrich_vt(ioc, ioc_type, api_key, log):
    if not api_key:
        log("VT: no api key configured (ti-config --set-secret vt_api_key)")
        return None
    if ioc_type in ("md5", "sha1", "sha256"):
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif ioc_type in ("ipv4", "ipv6"):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    else:
        return None
    try:
        r = http_get(url, headers={"x-apikey": api_key})
    except requests.RequestException as e:
        log(f"VT: request failed: {e}")
        return None
    if r is None:
        return None
    if r.status_code != 200:
        log(f"VT: http {r.status_code}")
        return None
    attrs = r.json().get("data", {}).get("attributes", {})
    return {"detected": attrs.get("last_analysis_stats", {}), "reputation": attrs.get("reputation", 0)}


def enrich_shodan(ioc, ioc_type, api_key, log):
    if not api_key:
        log("Shodan: no api key configured (ti-config --set-secret shodan_api_key)")
        return None
    if ioc_type != "ipv4":
        return None
    try:
        r = http_get(f"https://api.shodan.io/shodan/host/{ioc}", params={"key": api_key})
    except requests.RequestException as e:
        log(f"Shodan: request failed: {e}")
        return None
    if r is None or r.status_code != 200:
        log(f"Shodan: http {getattr(r, 'status_code', 'n/a')}")
        return None
    d = r.json()
    return {"org": d.get("org"), "country": d.get("country_name"),
            "open_ports": len(d.get("ports", [])), "vulns": len(d.get("vulns", []))}


def calculate_risk(vt, shodan):
    score = 0
    if vt:
        det = vt.get("detected", {})
        malicious, suspicious = det.get("malicious", 0), det.get("suspicious", 0)
        if malicious > 5: score += 50
        elif malicious > 0: score += 25
        if suspicious > 5: score += 25
        rep = vt.get("reputation", 0)
        if rep < -50: score += 30
        elif rep < 0: score += 15
    if shodan:
        v = shodan.get("vulns", 0)
        if v > 5: score += 30
        elif v > 0: score += 15
        score += min(shodan.get("open_ports", 0), 20)
    return min(score, 100)


def main():
    ap = argparse.ArgumentParser(description="Enrich IOCs with threat intel")
    ap.add_argument("ioc")
    ap.add_argument("-t", "--type", required=True, choices=TYPES)
    ap.add_argument("-j", "--json", action="store_true")
    ap.add_argument("--vt-key")
    ap.add_argument("--shodan-key")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.dry_run:
        os.environ["KALI_DRY_RUN"] = "1"

    log = lambda m: print(f"[ti-enrich] {m}", file=sys.stderr)  # noqa: E731
    cfg = load_config()
    vt_key = args.vt_key or cfg.get("vt_api_key")
    shodan_key = args.shodan_key or cfg.get("shodan_api_key")

    if DRY_RUN:
        print(json.dumps({"ioc": args.ioc, "type": args.type,
                          "vt_key": redact(vt_key), "shodan_key": redact(shodan_key)}, indent=2))
        return

    cached = None if args.no_cache else cache_get(args.ioc, args.type)
    if cached:
        result = cached
        result["cached"] = True
    else:
        vt = enrich_vt(args.ioc, args.type, vt_key, log)
        sh = enrich_shodan(args.ioc, args.type, shodan_key, log)
        score = calculate_risk(vt, sh)
        result = {"ioc": args.ioc, "type": args.type, "timestamp": datetime.now().isoformat(),
                  "virustotal": vt, "shodan": sh, "risk_score": score,
                  "risk_level": "critical" if score >= 75 else "high" if score >= 50 else
                                 "medium" if score >= 25 else "low",
                  "cached": False}
        if vt or sh:
            cache_put(args.ioc, args.type, result)

    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"IOC: {result['ioc']} ({result['type']})")
    print(f"Risk: {result['risk_score']}/100 ({result['risk_level'].upper()})" + (" [cached]" if result.get("cached") else ""))
    if result.get("virustotal"):
        print(f"VT: {result['virustotal']}")
    if result.get("shodan"):
        print(f"Shodan: {result['shodan']}")
    if not result.get("virustotal") and not result.get("shodan"):
        print("No enrichment data (configure keys with: ti-config --set-secret vt_api_key)")


if __name__ == "__main__":
    main()
ENRICHCODE

    chmod +x /usr/local/bin/ti-enrich
    ok "IOC enrichment installed (ti-enrich <ioc> -t <type> [-j])"
    mod_mark enrich
}

# ========== FEATURE 4: Export Tools (v3: valid STIX 2.1, recon/feeds) ==========
install_export_tools() {
    mod_done export && { log "export already installed (use --force)"; return 0; }
    log "Installing export tools..."

    cat > /usr/local/bin/ti-export <<'EXPORTCODE'
#!/usr/bin/env python3
"""Export Kalitelligence data: cases, iocs, recon, feeds, stix 2.1 (v3)."""
import argparse
import csv
import glob
import json
import os
import sys
import time
import uuid
from pathlib import Path

HOME = Path.home()
EXPORTS = HOME / "Exports"
DRY_RUN = os.environ.get("KALI_DRY_RUN", "0") == "1"

STIX_SDO = {
    "ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name",
    "url": "url", "email": "email-addr", "md5": "file", "sha1": "file", "sha256": "file",
}
HASH_OF = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}


def default_out(cmd, fmt):
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return EXPORTS / f"{cmd}-{stamp}.{fmt}"


def write(path, data, fmt):
    path.parent.mkdir(parents=True, exist_ok=True)
    if DRY_RUN:
        print(f"[dry-run] would write {len(data) if isinstance(data, list) else 1} record(s) -> {path}")
        return
    if fmt == "csv":
        if not data:
            path.write_text("")
        else:
            keys = sorted({k for row in data for k in row})
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=keys)
                w.writeheader(); w.writerows(data)
    else:
        path.write_text(json.dumps(data, indent=2))
    print(f"[+] Exported -> {path}")


def load_cases(case_id=None):
    out = []
    pattern = str(HOME / "Cases" / (case_id if case_id else "CASE-*"))
    for d in sorted(glob.glob(pattern)):
        info = Path(d) / "case-info.json"
        if info.exists():
            try:
                out.append(json.loads(info.read_text()))
            except json.JSONDecodeError:
                print(f"[!] bad json: {info}", file=sys.stderr)
    if not out:
        print("[i] no cases found (create one: new-case \"name\")", file=sys.stderr)
    return out


def load_iocs():
    files = sorted(glob.glob(str(HOME / "OSINT" / "iocs-*.csv")))
    rows = {}
    for f in files:
        try:
            with open(f, newline="") as fh:
                for r in csv.DictReader(fh):
                    key = (r.get("type", ""), r.get("value", ""))
                    if not all(key):
                        continue
                    prev = rows.get(key, {"type": key[0], "value": key[1], "count": 0, "confidence": 0})
                    prev["count"] += int(r.get("count") or 1)
                    prev["confidence"] = max(prev["confidence"], int(float(r.get("confidence") or 0)))
                    rows[key] = prev
        except (OSError, csv.Error) as e:
            print(f"[!] skip {f}: {e}", file=sys.stderr)
    if not rows:
        print("[i] no IOC files (run: iocgrab <file>)", file=sys.stderr)
    return sorted(rows.values(), key=lambda r: (-r["confidence"], r["type"], r["value"]))


def load_recon():
    out = []
    for run in sorted(glob.glob(str(HOME / "Recon" / "*" / "*"))):
        d = Path(run)
        if not d.is_dir():
            continue
        def _n(name):
            p = d / name
            return sum(1 for _ in p.open()) if p.exists() else 0
        out.append({"domain": d.parent.name, "run": d.name,
                    "subdomains": _n("subs.txt"), "alive": _n("hosts_alive.txt"),
                    "findings": _n("nuclei_findings.txt"), "report": str(d / "report.md") if (d / "report.md").exists() else None})
    return out


def load_feeds():
    db = HOME / "OSINT" / "ti-feeds.db"
    if not db.exists():
        print("[i] no feed db (run: ti-feeds --fetch)", file=sys.stderr)
        return []
    import sqlite3
    con = sqlite3.connect(str(db)); con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(
        "SELECT feed,title,link,published,summary,tags,fetched_at FROM feeds ORDER BY fetched_at DESC LIMIT 5000")]
    con.close()
    return rows


def build_stix(iocs):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    identity = {"type": "identity", "spec_version": "2.1",
                "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'kalitelligence')}",
                "created": now, "modified": now, "name": "Kalitelligence TI Suite",
                "identity_class": "system"}
    objects = [identity]
    seen = set()
    for r in iocs:
        t, v = r["type"], r["value"]
        pattern = None
        if t in ("ipv4", "domain", "url"):
            path = {"ipv4": "ipv4-addr", "domain": "domain-name", "url": "url"}[t]
            pattern = v
            ind = {"type": "indicator", "spec_version": "2.1",
                   "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'{t}:{v}')}",
                   "created": now, "modified": now,
                   "name": f"{t}: {v}",
                   "pattern": f"[{path}:value = '{v}']",
                   "pattern_type": "stix",
                   "valid_from": now,
                   "confidence": int(r.get("confidence") or 0),
                   "labels": ["malicious-activity"] if (r.get("confidence") or 0) >= 70 else ["observable"]}
            if ind["id"] in seen:
                continue
            seen.add(ind["id"])
            objects.append(ind)
            objects.append({"type": "relationship", "spec_version": "2.1",
                            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, 'rel:' + ind['id'])}",
                            "created": now, "modified": now,
                            "relationship_type": "indicates",
                            "source_ref": ind["id"], "target_ref": identity["id"]})
        elif t in HASH_OF:
            ind = {"type": "indicator", "spec_version": "2.1",
                   "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'{t}:{v}')}",
                   "created": now, "modified": now, "name": f"{t}: {v}",
                   "pattern": f"[file:hashes.'{HASH_OF[t]}' = '{v}']",
                   "pattern_type": "stix", "valid_from": now,
                   "confidence": int(r.get("confidence") or 0)}
            if ind["id"] not in seen:
                seen.add(ind["id"]); objects.append(ind)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def main():
    ap = argparse.ArgumentParser(description="Export TI suite data")
    ap.add_argument("command", choices=["cases", "iocs", "recon", "feeds", "stix"])
    ap.add_argument("-o", "--output")
    ap.add_argument("-f", "--format", default="json", choices=["json", "csv"])
    ap.add_argument("-c", "--case")
    args = ap.parse_args()

    if args.command == "stix":
        iocs = load_iocs()
        out = Path(args.output) if args.output else default_out("stix", "json")
        bundle = None
        if not DRY_RUN:
            bundle = build_stix(iocs)
        write(out, bundle if bundle else [], "json")
        if not DRY_RUN:
            print(f"[+] {len(bundle['objects'])} STIX objects")
        return

    data = {"cases": lambda: load_cases(args.case),
            "iocs": load_iocs,
            "recon": load_recon,
            "feeds": load_feeds}[args.command]()
    fmt = "csv" if args.format == "csv" and args.command in ("iocs", "feeds", "recon") else "json"
    out = Path(args.output) if args.output else default_out(args.command, fmt)
    write(out, data, fmt)


if __name__ == "__main__":
    main()
EXPORTCODE

    chmod +x /usr/local/bin/ti-export
    ok "Export tools installed (ti-export cases|iocs|recon|feeds|stix)"
    mod_mark export
}

# ========== FEATURE 5: Playbook Automation ==========
install_playbooks() {
    mod_done playbooks && { log "playbooks already installed (use --force)"; return 0; }
    log "Installing automation playbooks..."

    # Native builtin engine needs no extra dependency; Ansible is optional.
    if ! command -v ansible-playbook >/dev/null 2>&1; then
        warn "ansible-playbook not found — ti-playbook uses its --builtin engine (no Ansible needed)"
    fi

    mkdir -p /opt/ti-playbooks
    cat > /opt/ti-playbooks/recon.yml <<'PLAYBOOK'
---
- name: Automated Reconnaissance Playbook
  hosts: localhost
  connection: local
  gather_facts: false
  
  vars:
    target_domain: "{{ domain | default('example.com') }}"
    recon_date: "{{ ansible_date_time.iso8601 }}"
    output_dir: "~/Recon/{{ target_domain }}/{{ ansible_date_time.date }}"
  
  tasks:
    - name: Create output directory
      file:
        path: "{{ output_dir }}"
        state: directory
        mode: '0755'
    
    - name: Run subdomain enumeration
      shell: |
        subfinder -silent -all -d {{ target_domain }} -o {{ output_dir }}/subs.txt
      args:
        executable: /bin/bash
      ignore_errors: yes
    
    - name: Run port scanning
      shell: |
        naabu -silent -list {{ output_dir }}/subs.txt -top-ports 1000 -o {{ output_dir }}/ports.txt
      args:
        executable: /bin/bash
      ignore_errors: yes
    
    - name: Run HTTP probing
      shell: |
        httpx -l {{ output_dir }}/subs.txt -status-code -title -ip -tech-detect -silent -no-color -o {{ output_dir }}/httpx.txt
      args:
        executable: /bin/bash
      ignore_errors: yes
    
    - name: Generate summary
      lineinfile:
        path: "{{ output_dir }}/summary.md"
        line: "# Reconnaissance Summary\n\n**Target:** {{ target_domain }}\n**Date:** {{ recon_date }}\n\nCompleted automated reconnaissance."
        create: yes
    
    - name: Display completion message
      debug:
        msg: "Reconnaissance complete for {{ target_domain }}. Results in {{ output_dir }}"
PLAYBOOK

    # Create IOC monitoring playbook
    cat > /opt/ti-playbooks/ioc-monitor.yml <<'PLAYBOOK'
---
- name: IOC Monitoring Playbook
  hosts: localhost
  connection: local
  gather_facts: false
  
  vars:
    ioc_list: "{{ iocs | default([]) }}"
    output_file: "~/OSINT/ioc-monitoring-{{ ansible_date_time.date }}.json"
  
  tasks:
    - name: Process each IOC
      shell: |
        ti-enrich {{ item }} -t {{ item_type | default('domain') }} -j
      loop: "{{ ioc_list }}"
      register: enrichment_results
      ignore_errors: yes
    
    - name: Save results
      copy:
        content: "{{ enrichment_results.results | map(attribute='stdout') | list | to_json(indent=2) }}"
        dest: "{{ output_file }}"
      when: enrichment_results.results | length > 0
PLAYBOOK

    # Create daily report playbook
    cat > /opt/ti-playbooks/daily-report.yml <<'PLAYBOOK'
---
- name: Daily TI Report Generation
  hosts: localhost
  connection: local
  gather_facts: false
  
  vars:
    report_date: "{{ ansible_date_time.date }}"
    output_dir: "~/Reports/daily"
  
  tasks:
    - name: Create reports directory
      file:
        path: "{{ output_dir }}"
        state: directory
    
    - name: Generate daily report
      shell: |
        ti-report ~/Recon -o {{ output_dir }}/daily-{{ report_date }}.html -f html --title "Daily Report {{ report_date }}"
      args:
        executable: /bin/bash
      ignore_errors: yes
    
    - name: Notify completion
      debug:
        msg: "Daily report generated: {{ output_dir }}/daily-{{ report_date }}.html"
PLAYBOOK

    # Create runner script
    cat > /usr/local/bin/ti-playbook <<'RUNNER'
#!/usr/bin/env bash
# Kalitelligence playbook runner: --builtin (default if no Ansible) or ansible.
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage() {
  cat <<USAGE
ti-playbook - Run automation playbooks

Usage: $0 <playbook> [OPTIONS]

Playbooks:
  recon          Reconnaissance pipeline for one domain
  ioc-monitor    Enrich a list of IOCs
  daily-report   Generate a daily HTML report from recon runs
  custom         Run a custom Ansible playbook file

Options:
  -v, --vars VAR=VAL    Set playbook variables (repeatable)
  -f, --file PATH       Custom playbook file (custom only)
  --builtin             Force the native engine (no Ansible required)
  --ansible             Force Ansible execution
  --dry-run             Print the plan
  -h, --help            Show this help

Examples:
  $0 recon --vars domain=example.com --builtin
  $0 ioc-monitor --vars 'iocs=evil.com,bad.org'
  $0 daily-report
  $0 custom -f /path/to/playbook.yml
USAGE
  exit 1
}

[[ $# -ge 1 ]] || usage
NAME="$1"; shift
EXTRA_VARS=""; CUSTOM_FILE=""; ENGINE="auto"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--vars) [[ -n "${2:-}" ]] || ti_die "--vars needs a value"; EXTRA_VARS="$EXTRA_VARS -e $2"; shift 2;;
    -f|--file) [[ -n "${2:-}" ]] || ti_die "--file needs a value"; CUSTOM_FILE="$2"; shift 2;;
    --builtin) ENGINE=builtin; shift;;
    --ansible) ENGINE=ansible; shift;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    -h|--help) usage;;
    *) ti_die "unknown option: $1";;
  esac
done

getvar(){ local k="$1"; printf '%s' "$EXTRA_VARS" | tr ' ' '\n' | sed -n "s/^$k=//p" | tail -1; }

if [[ "$ENGINE" == "auto" ]]; then
  if command -v ansible-playbook >/dev/null 2>&1; then ENGINE=ansible; else ENGINE=builtin; fi
fi

case "$NAME" in
  recon)
    if [[ "$ENGINE" == "ansible" ]]; then
      ansible-playbook /opt/ti-playbooks/recon.yml $EXTRA_VARS
    else
      target="$(getvar domain)"; [[ -n "$target" ]] || ti_die "builtin recon needs -v domain=<target>"
      ti_valid_domain "$target" || ti_die "invalid domain: $target"
      ti_log "builtin recon: $target"
      ti_run /usr/local/bin/quick-recon -d "$target" --deep
    fi;;
  ioc-monitor)
    if [[ "$ENGINE" == "ansible" ]]; then
      ansible-playbook /opt/ti-playbooks/ioc-monitor.yml $EXTRA_VARS
    else
      raw="$(getvar iocs)"; [[ -n "$raw" ]] || ti_die "builtin ioc-monitor needs -v iocs=a.com,b.org"
      outdir="$HOME/OSINT"; ti_run mkdir -p "$outdir"
      rc=0
      IFS=',' read -ra LIST <<< "$raw"
      for ioc in "${LIST[@]}"; do
        [[ -z "$ioc" ]] && continue
        case "$ioc" in
          *[a-zA-Z]*) type="domain";; *) type="ipv4";;
        esac
        ti_run /usr/local/bin/ti-enrich "$ioc" -t "$type" -j > "$outdir/enrich-$(printf '%s' "$ioc" | tr '/:.' '___').json" || rc=1
      done
      ti_ok "ioc-monitor finished (rc=$rc)"; exit $rc
    fi;;
  daily-report)
    if [[ "$ENGINE" == "ansible" ]]; then
      ansible-playbook /opt/ti-playbooks/daily-report.yml $EXTRA_VARS
    else
      latest="$(find "$HOME/Recon" -mindepth 2 -maxdepth 2 -type d 2>/dev/null | sort | tail -1)"
      [[ -n "$latest" ]] || ti_die "no recon runs found in ~/Recon"
      mkdir_next="$HOME/Reports/daily"; ti_run mkdir -p "$mkdir_next"
      ti_run /usr/local/bin/ti-report "$latest" -o "$mkdir_next/daily-$(date +%F).html" -f html --title "Daily report $(date +%F)"
      ti_ok "daily report -> $mkdir_next/daily-$(date +%F).html"
    fi;;
  custom)
    [[ -n "$CUSTOM_FILE" ]] || ti_die "custom requires -f <playbook.yml>"
    [[ -f "$CUSTOM_FILE" ]] || ti_die "file not found: $CUSTOM_FILE"
    command -v ansible-playbook >/dev/null 2>&1 || ti_die "custom playbooks need ansible-playbook"
    ansible-playbook "$CUSTOM_FILE" $EXTRA_VARS;;
  *)
    ti_die "unknown playbook: $NAME";;
esac
RUNNER

    chmod +x /usr/local/bin/ti-playbook
    ok "Playbook runner installed (ti-playbook recon|ioc-monitor|daily-report|custom)"
    mod_mark playbooks
}

# ========== MODULE DISPATCH ==========
WANT="api,tui,enrich,export,playbooks"
if [[ $INSTALL_ALL -eq 0 && -z "$ONLY" ]]; then
  echo "Select features to install (current status):"
  module_status | sed 's/^/  /'
  echo
  echo "  1) REST API Server (api)"
  echo "  2) TUI Dashboard (tui)"
  echo "  3) IOC Enrichment (enrich)"
  echo "  4) Export Tools (export)"
  echo "  5) Playbook Automation (playbooks)"
  echo "  6) All Features"
  echo "  7) Exit"
  echo
  read -r -p "Enter choice (1-7): " choice
  case $choice in
    1) WANT="api";;
    2) WANT="tui";;
    3) WANT="enrich";;
    4) WANT="export";;
    5) WANT="playbooks";;
    6) WANT="api,tui,enrich,export,playbooks";;
    7) exit 0;;
    *) echo "Invalid choice" >&2; exit 1;;
  esac
elif [[ -n "$ONLY" ]]; then
  WANT="$ONLY"
  for m in ${ONLY//,/ }; do
    case "$m" in api|tui|enrich|export|playbooks) ;; *) die "unknown module: $m (see --help)";; esac
  done
fi

want() { [[ ",$WANT," == *",$1,"* ]]; }
want api       && { mod_done api       || install_rest_api; }
want tui       && { mod_done tui       || install_tui_dashboard; }
want enrich    && { mod_done enrich    || install_ioc_enrichment; }
want export    && { mod_done export    || install_export_tools; }
want playbooks && { mod_done playbooks || install_playbooks; }

echo
echo "========================================="
echo "  Feature Installation Complete!"
echo "========================================="
echo
echo "New commands available:"
[[ -f /usr/local/bin/ti-api ]] && echo "  • ti-api (or systemctl start ti-api) - REST API server"
[[ -f /usr/local/bin/ti-tui ]] && echo "  • ti-tui - Terminal UI dashboard"
[[ -f /usr/local/bin/ti-enrich ]] && echo "  • ti-enrich - IOC enrichment"
[[ -f /usr/local/bin/ti-export ]] && echo "  • ti-export - Data export"
[[ -f /usr/local/bin/ti-playbook ]] && echo "  • ti-playbook - Automation playbooks"
echo
echo "Documentation: /opt/ti-suite/README.md"
echo "Log file: $LOG_FILE"
echo "========================================="
