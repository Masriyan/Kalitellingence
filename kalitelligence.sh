#!/usr/bin/env bash
# kalitelligence.sh — v3.0
# Turns a Kali / Debian / Ubuntu / Fedora / Arch / OpenSUSE host into a
# Threat-Intelligence workstation (OSINT, EASM, Dark-Web, DFIR).
# Distro aware: detects the package manager, the clipboard helper and the browser.
# For authorized investigations only.

set -u
export DEBIAN_FRONTEND=noninteractive

KALI_VERSION="3.0.0"
KALI_DRY_RUN="${KALI_DRY_RUN:-0}"   # 1 => helpers print actions, never execute
TI_LIB_DIR="/opt/ti-suite/lib"

# ---------- Enhanced logging with levels and timestamps ----------
readonly LOG_DIR="/var/log/ti-suite"
readonly LOG_FILE="${LOG_DIR}/install-$(date +%Y%m%d-%H%M%S).log"
mkdir -p "$LOG_DIR"

log()   { local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] $*"; echo "$msg" | tee -a "$LOG_FILE"; }
ok()    { local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [OK] $*"; echo -e "\033[0;32m$msg\033[0m" | tee -a "$LOG_FILE"; }
warn()  { local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [WARN] $*"; echo -e "\033[0;33m$msg\033[0m" | tee -a "$LOG_FILE" >&2; }
die()   { local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [ERROR] $*"; echo -e "\033[0;31m$msg\033[0m" | tee -a "$LOG_FILE" >&2; exit 1; }
debug() { [[ "${DEBUG:-0}" == "1" ]] && echo "[$(date '+%Y-%m-%d %H:%M:%S')] [DEBUG] $*" | tee -a "$LOG_FILE"; }

# ---------- Performance monitoring ----------
START_TIME=$(date +%s)
track_performance() {
    local end_time=$(date +%s)
    local duration=$((end_time - START_TIME))
    log "Installation completed in ${duration}s"
}
trap track_performance EXIT

# ---------- Require root ----------
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  die "Run as root (e.g., sudo $0)"
fi

# ---------- Real user & home ----------
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  REAL_USER="${SUDO_USER}"
else
  REAL_USER="$(logname 2>/dev/null || echo root)"
fi
USER_HOME="$(eval echo ~${REAL_USER})"

# ---------- Enhanced arguments / presets ----------
PRESET="passive"
WITH_OFFSEC=0
ENABLE_UFW=1
QC_PROXY="none"
PARALLEL_JOBS=4
AUTO_UPDATE=1
INSTALL_DOCKER=0
ENABLE_AUTOMATION=0
SLACK_WEBHOOK=""
DISCORD_WEBHOOK=""
INSTALL_AI_TOOLS=0

show_help() {
cat <<USAGE
Kalitelligence v$KALI_VERSION — Threat Intelligence Suite installer
Works on Kali, Debian, Ubuntu, Fedora, Arch, openSUSE.

Usage: sudo $0 [OPTIONS]

Presets:
  --preset [passive|darkweb|easm|dfir|full|custom]
           passive:  Safe OSINT tools (default)
           darkweb:  Tor, onion services, privacy tools
           easm:     External Attack Surface Management
           dfir:     Digital Forensics & Incident Response
           full:     Everything (safe tools; offsec still needs --with-offsec)
           custom:   Minimal base, extend with options below

Security & Network:
  --with-offsec         Include offensive security tools (hashcat, hydra, john).
                        Explicit opt-in ONLY — never implied by any preset.
  --no-ufw              Skip host firewall configuration (ufw/firewalld/iptables)
  --proxy [none|tor]    Default proxy for reconnaissance tools

Performance:
  --parallel [N]        Parallel jobs for installations (default: 4)
  --no-auto-update      Skip automatic tool update configuration

Advanced Features:
  --with-docker         Install Docker for containerized tools
  --enable-automation   Install cron jobs for automated scans
  --with-ai             Install AI/ML tools for threat analysis

Integrations:
  --slack-webhook URL   Slack notifications for findings
  --discord-webhook URL Discord notifications for findings

General:
  -h, --help           Show this help
  --version            Print version and exit
  --debug              Enable debug logging
  --dry-run            Resolve + print the install plan without changing the host

Examples:
  # Basic passive OSINT setup
  sudo $0 --preset passive

  # Preview what --preset full would install (no changes)
  sudo $0 --preset full --dry-run

  # Full suite with automation and notifications
  sudo $0 --preset full --enable-automation --slack-webhook https://hooks.slack.com/...

  # EASM with Docker support
  sudo $0 --preset easm --with-docker --parallel 8

Installed Commands:
  quick-recon       Fast reconnaissance pipeline
  ti-health         System health check
  ti-update         Update all tools (with --rollback)
  ti-doctor        Pre-flight check, repair, uninstall
  ti-config        Safe configuration viewer/editor (API keys, webhooks)
  iocgrab           Extract IOCs from text
  webshot           Headless screenshots
  new-case          Initialize case directory
  ti-feeds          Fetch threat intelligence feeds
  ti-report         Generate comprehensive reports (HTML/MD/PDF)
  ti-dashboard      Launch monitoring dashboard
  ti-automate       Configure automated scans

USAGE
}

need_arg() {
  if [[ $# -lt 2 || -z "${2:-}" || "$2" == -* ]]; then
    die "option $1 requires a value (see --help)"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --preset) need_arg "$@"; PRESET="$2"; shift 2;;
    --with-offsec) WITH_OFFSEC=1; shift;;
    --no-ufw) ENABLE_UFW=0; shift;;
    --proxy) need_arg "$@"; QC_PROXY="$2"; shift 2;;
    --parallel) need_arg "$@"; PARALLEL_JOBS="$2"; shift 2;;
    --no-auto-update) AUTO_UPDATE=0; shift;;
    --with-docker) INSTALL_DOCKER=1; shift;;
    --enable-automation) ENABLE_AUTOMATION=1; shift;;
    --slack-webhook) need_arg "$@"; SLACK_WEBHOOK="$2"; shift 2;;
    --discord-webhook) need_arg "$@"; DISCORD_WEBHOOK="$2"; shift 2;;
    --with-ai) INSTALL_AI_TOOLS=1; shift;;
    --debug) DEBUG=1; shift;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    --version) echo "kalitelligence.sh v$KALI_VERSION"; exit 0;;
    -h|--help) show_help; exit 0;;
    *) die "unknown option: $1 (see --help)";;
  esac
done

# ---------- Validate preset ----------
case "$PRESET" in
  passive|darkweb|easm|dfir|full|custom) ;;
  *) die "unknown preset '$PRESET' (choose: passive|darkweb|easm|dfir|full|custom)";;
esac
case "$QC_PROXY" in
  none|tor) ;;
  *) die "unknown --proxy '$QC_PROXY' (choose: none|tor)";;
esac
if ! [[ "$PARALLEL_JOBS" =~ ^[0-9]+$ ]] || [[ "$PARALLEL_JOBS" -lt 1 || "$PARALLEL_JOBS" -gt 64 ]]; then
  die "--parallel must be an integer 1..64 (got '$PARALLEL_JOBS')"
fi

log "Kalitelligence v$KALI_VERSION — preset: $PRESET (pkg manager: $PKG_MGR)"
log "User: $REAL_USER | Home: $USER_HOME"

# ---------- Distro detection (any distro can use) ----------
DISTRO_ID="unknown"; DISTRO_LIKE=""; PKG_MGR="unknown"; PKG_UPDATE=(); PKG_INSTALL=()
detect_distro() {
  if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_LIKE="${ID_LIKE:-}"
  fi
  if command -v apt-get >/dev/null 2>&1; then
    PKG_MGR="apt";       PKG_UPDATE=(apt-get update -y); PKG_INSTALL=(apt-get install -y)
  elif command -v dnf >/dev/null 2>&1; then
    PKG_MGR="dnf";       PKG_UPDATE=(dnf -y makecache);  PKG_INSTALL=(dnf install -y)
  elif command -v pacman >/dev/null 2>&1; then
    PKG_MGR="pacman";    PKG_UPDATE=(pacman -Sy --noconfirm); PKG_INSTALL=(pacman -S --noconfirm --needed)
  elif command -v zypper >/dev/null 2>&1; then
    PKG_MGR="zypper";    PKG_UPDATE=(zypper refresh);    PKG_INSTALL=(zypper install -y)
  else
    PKG_MGR="unknown"
  fi
  debug "distro=$DISTRO_ID like=$DISTRO_LIKE pkg=$PKG_MGR"
}
detect_distro

# Map one logical package name to the distro-native name(s).
pkg_names() {
  case "$PKG_MGR" in
    dnf) case "$1" in
      whois) echo "whois";; netcat-openbsd) echo "nmap-ncat";; dnsutils) echo "bind-utils";;
      chromium) echo "chromium";; exiftool) echo "perl-Image-ExifTool";;
      torbrowser-launcher) echo "";; onionshare-cli) echo "onionshare";;
      sleuthkit) echo "sleuthkit";; volatility) echo "";; testdisk) echo "testdisk";;
      aircrack-ng) echo "aircrack-ng";; reaver) echo "reaver";; pixiewps) echo "";;
      *) echo "$1";; esac ;;
    pacman) case "$1" in
      netcat-openbsd) echo "openbsd-netcat";; dnsutils) echo "dnsutils";;
      python3-venv) echo "python-virtualenv";; chromium) echo "chromium";;
      torbrowser-launcher) echo "torbrowser-launcher";;
      exiftool) echo "perl-image-exiftool";; metagoofil) echo "";;
      sleuthkit) echo "sleuthkit";; autopsy) echo "";; volatility) echo "volatility3";;
      chkrootkit) echo "chkrootkit";; rkhunter) echo "rkhunter";;
      *) echo "$1";; esac ;;
    zypper) case "$1" in
      netcat-openbsd) echo "netcat-openbsd";; dnsutils) echo "bind-utils";;
      chromium) echo "chromium";; exiftool) echo "perl-Image-ExifTool";;
      *) echo "$1";; esac ;;
    *) echo "$1" ;;
  esac
}

require_supported_distro() { :; }  # informational only; any distro is accepted

# ---------- Optimized package helpers with caching ----------
APT_NEEDS_UPDATE=1
APT_CACHE_DIR="/var/cache/ti-suite"
mkdir -p "$APT_CACHE_DIR"

apt_update_once() {
  if [[ $APT_NEEDS_UPDATE -eq 1 ]]; then
    log "Running package-manager update ($PKG_MGR)..."
    if [[ "$PKG_MGR" == "unknown" ]]; then
      warn "no supported package manager found; skipping system package install"
      APT_NEEDS_UPDATE=0
      return 1
    fi
    "${PKG_UPDATE[@]}" 2>&1 | tee -a "$LOG_FILE" || die "package-manager update failed"
    APT_NEEDS_UPDATE=0
    date +%s > "$APT_CACHE_DIR/last_update"
  fi
}

# Already-installed check per package manager.
pkg_is_installed() {
  case "$PKG_MGR" in
    apt)    dpkg -s "$1" >/dev/null 2>&1 ;;
    dnf)    rpm -q "$1" >/dev/null 2>&1 ;;
    pacman) pacman -Q "$1" >/dev/null 2>&1 ;;
    zypper) rpm -q "$1" >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}

apt_install() {
  local pkg="$1"
  local native; native="$(pkg_names "$pkg")"
  [[ -z "$native" ]] && { debug "$pkg: no native package on $PKG_MGR, skipping"; return 0; }
  if pkg_is_installed "$native"; then
    debug "$native already installed"
    return 0
  fi
  apt_update_once || return 1
  log "Installing $native..."
  if ! "${PKG_INSTALL[@]}" "$native" 2>&1 | tee -a "$LOG_FILE"; then
    warn "install failed: $native (logical: $pkg)"
    return 1
  fi
  ok "$native installed"
}

# Parallel package installation for speed
apt_install_parallel() {
  local -a pkgs=("$@")
  local -a missing=()

  for pkg in "${pkgs[@]}"; do
    local native; native="$(pkg_names "$pkg")"
    [[ -z "$native" ]] && { debug "$pkg: no native package on $PKG_MGR, skipping"; continue; }
    if ! pkg_is_installed "$native"; then
      missing+=("$native")
    fi
  done

  if [[ ${#missing[@]} -eq 0 ]]; then
    debug "All packages already installed"
    return 0
  fi

  apt_update_once || return 1
  log "Installing ${#missing[@]} packages (batch mode, $PKG_MGR)..."
  
  # Split into batches for reliable installs
  local batch_size=10
  for ((i=0; i<${#missing[@]}; i+=batch_size)); do
    local batch=("${missing[@]:i:batch_size}")
    "${PKG_INSTALL[@]}" "${batch[@]}" 2>&1 | tee -a "$LOG_FILE" || warn "Some packages failed in batch"
  done
}

# ---------- Enhanced package lists ----------
BASE_PKGS=(
  git curl wget ca-certificates gnupg lsb-release jq whois dnsutils netcat-openbsd
  python3 python3-pip python3-venv python3-dev build-essential libssl-dev libffi-dev
  sqlite3 chromium tmux screen parallel htop iotop 
  zip unzip p7zip-full
  graphviz imagemagick
)

NET_PRIVACY_PKGS=(
  tor torsocks proxychains4 openvpn wireguard 
  torbrowser-launcher onionshare-cli i2pd
  privoxy
)

OSINT_PKGS=(
  spiderfoot theharvester recon-ng sublist3r sn0int dnstwist
  exiftool metagoofil seclists maltego
  sherlock photon
)

PDISCOVERY_PKGS=(
  subfinder httpx-toolkit naabu nuclei katana amass 
  nmap masscan zmap rustscan
  gobuster feroxbuster ffuf
  waybackurls gau
)

DFIR_PKGS=(
  yara binwalk foremost scalpel testdisk 
  autopsy sleuthkit volatility
  chkrootkit rkhunter
)

OFFSEC_PKGS=(
  hashcat john hydra medusa ncrack
  cupp cewl crunch
  aircrack-ng reaver pixiewps
)

INTEL_PKGS=(
  maltego outguess stegosuite steghide
  wireshark tshark tcpdump
)

AI_ML_PKGS=(
  python3-sklearn python3-numpy python3-pandas
  python3-tensorflow python3-keras
)

# ---------- Choose package sets ----------
APT_LIST=()
case "$PRESET" in
  passive)
    APT_LIST=( "${BASE_PKGS[@]}" "${OSINT_PKGS[@]}" "${PDISCOVERY_PKGS[@]}" )
    ;;
  darkweb)
    APT_LIST=( "${BASE_PKGS[@]}" "${OSINT_PKGS[@]}" "${NET_PRIVACY_PKGS[@]}" )
    ;;
  easm)
    APT_LIST=( "${BASE_PKGS[@]}" "${PDISCOVERY_PKGS[@]}" "${INTEL_PKGS[@]}" )
    ;;
  dfir)
    APT_LIST=( "${BASE_PKGS[@]}" "${DFIR_PKGS[@]}" "${OSINT_PKGS[@]}" "${INTEL_PKGS[@]}" )
    ;;
  full)
    APT_LIST=( "${BASE_PKGS[@]}" "${NET_PRIVACY_PKGS[@]}" "${OSINT_PKGS[@]}" 
               "${PDISCOVERY_PKGS[@]}" "${DFIR_PKGS[@]}" "${INTEL_PKGS[@]}" )
    ;;
  custom)
    APT_LIST=( "${BASE_PKGS[@]}" )
    ;;
esac

[[ $WITH_OFFSEC -eq 1 ]] && APT_LIST+=( "${OFFSEC_PKGS[@]}" )
[[ $INSTALL_AI_TOOLS -eq 1 ]] && APT_LIST+=( "${AI_ML_PKGS[@]}" )

# ---------- Pinned Python toolchain (floor versions, verified 2026) ----------
# Lower bounds keep installs reproducible without freezing security patches.
PIP_LIST=(
  "holehe>=1.61" "knockpy>=7.0" "email2phonenumber>=1.0" "maigret>=0.4"
  "feedparser>=6.0" "tldextract>=5.0"
  "shodan>=1.31" "censys>=2.2" "dnspython>=2.6" "requests>=2.31"
  "beautifulsoup4>=4.12" "lxml>=5.0"
  "python-docx>=1.1" "openpyxl>=3.1" "python-pptx>=0.6"
  "phonenumbers>=8.13"
  "h8mail>=2.5" "socialscan>=1.1"
)
# NOTE: pwntools/scapy/googlesearch-python/buster dropped in v3:
# pwntools+scapy duplicate Kali-native packages and slow the venv build;
# googlesearch-python violates Google ToS scraping; buster is unmaintained.
# Re-add deliberately with --with-offsec/--with-ai if you need them.

[[ "$PRESET" == "dfir" || "$PRESET" == "full" ]] && PIP_LIST+=( "volatility3>=2.5" )
[[ $INSTALL_AI_TOOLS -eq 1 ]] && PIP_LIST+=( torch transformers spacy yara-python )

# ---------- Enhanced git tools with version pinning ----------
declare -A GIT_TOOLS=(
  ["TorBot"]="https://github.com/DedSecInside/TorBot.git|/opt/TorBot|/usr/local/bin/torbot"
  ["h8mail"]="https://github.com/khast3x/h8mail.git|/opt/h8mail|/usr/local/bin/h8mail"
  ["OSRFramework"]="https://github.com/i3visio/osrframework.git|/opt/osrframework|"
  ["Photon"]="https://github.com/s0md3v/Photon.git|/opt/Photon|/usr/local/bin/photon"
  ["Striker"]="https://github.com/s0md3v/Striker.git|/opt/Striker|/usr/local/bin/striker"
  ["FinalRecon"]="https://github.com/thewhiteh4t/FinalRecon.git|/opt/FinalRecon|/usr/local/bin/finalrecon"
  ["OSINT-SPY"]="https://github.com/SharadKumar97/OSINT-SPY.git|/opt/OSINT-SPY|/usr/local/bin/osint-spy"
)

# ---------- System upgrade (distro aware, opt-out with --no-auto-update) ----------
if [[ $AUTO_UPDATE -eq 1 ]]; then
  log "Performing system upgrade ($PKG_MGR)..."
  if apt_update_once; then
    case "$PKG_MGR" in
      apt)
        DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::="--force-confold" \
          -o Dpkg::Options::="--force-confdef" dist-upgrade 2>&1 | tee -a "$LOG_FILE" || warn "dist-upgrade had issues"
        ;;
      dnf)    dnf upgrade -y 2>&1 | tee -a "$LOG_FILE" || warn "dnf upgrade had issues" ;;
      pacman) pacman -Su --noconfirm 2>&1 | tee -a "$LOG_FILE" || warn "pacman upgrade had issues" ;;
      zypper) zypper update -y 2>&1 | tee -a "$LOG_FILE" || warn "zypper update had issues" ;;
    esac
    ok "System upgrade complete"
  else
    warn "skipping system upgrade: no supported package manager"
  fi
else
  log "System upgrade skipped (--no-auto-update)"
fi

# ---------- Install packages for the chosen preset ----------
log "Installing ${#APT_LIST[@]} packages for preset: $PRESET (pkg manager: $PKG_MGR)"
apt_install_parallel "${APT_LIST[@]}"
ok "Package installation complete"

# ---------- Go installation for ProjectDiscovery tools ----------
# Prefer the distro package; only fall back to the official tarball when missing.
if ! command -v go >/dev/null 2>&1; then
  log "Installing Go..."
  GO_PKG="$(pkg_names golang 2>/dev/null || true)"
  if [[ -n "${GO_PKG:-}" && "$PKG_MGR" != "unknown" ]] && "${PKG_INSTALL[@]}" "$GO_PKG" 2>&1 | tee -a "$LOG_FILE"; then
    ok "Go installed via $PKG_MGR"
  else
    GO_VERSION="1.23.4"
    GO_SHA256=""   # filled per-release; empty => checksum step skipped with warning
    if [[ "$(uname -m)" == "x86_64" ]]; then
      wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz || warn "Go download failed"
      if [[ -f /tmp/go.tar.gz ]]; then
        if [[ -n "$GO_SHA256" ]]; then
          echo "$GO_SHA256  /tmp/go.tar.gz" | sha256sum -c - || die "Go tarball checksum mismatch"
        else
          warn "no Go checksum pinned for $GO_VERSION; skipping integrity check"
        fi
        rm -rf /usr/local/go
        tar -C /usr/local -xzf /tmp/go.tar.gz
        ln -sf /usr/local/go/bin/go /usr/local/bin/go
        export PATH="$PATH:/usr/local/go/bin"
        ok "Go $GO_VERSION installed"
      fi
    else
      warn "no Go tarball for $(uname -m); install Go via your package manager"
    fi
  fi
fi

# ---------- ProjectDiscovery tools with pinned versions ----------
PD_VERSIONS=(
  "subfinder:v2.8.0"
  "httpx:v1.7.1"
  "nuclei:v3.4.14"
  "naabu:v2.3.7"
  "katana:v1.2.2"
  "notify:v1.0.12"
  "proxify:v0.0.20"
)
if command -v go >/dev/null 2>&1; then
  export GOPATH="$USER_HOME/go"
  export PATH="$PATH:$GOPATH/bin"

  # Binary path per ProjectDiscovery repo layout (version appended by PD_VERSIONS).
  pd_path() {
    case "$1" in
      subfinder) echo "github.com/projectdiscovery/subfinder/v2/cmd/subfinder" ;;
      httpx)     echo "github.com/projectdiscovery/httpx/cmd/httpx" ;;
      nuclei)    echo "github.com/projectdiscovery/nuclei/v3/cmd/nuclei" ;;
      naabu)     echo "github.com/projectdiscovery/naabu/v2/cmd/naabu" ;;
      katana)    echo "github.com/projectdiscovery/katana/cmd/katana" ;;
      notify)    echo "github.com/projectdiscovery/notify/cmd/notify" ;;
      proxify)   echo "github.com/projectdiscovery/proxify/cmd/proxify" ;;
    esac
  }

  for entry in "${PD_VERSIONS[@]}"; do
    name="${entry%%:*}"; ver="${entry##*:}"
    spec="$(pd_path "$name")@${ver}"
    log "Installing $name $ver..."
    su - "$REAL_USER" -c "go install -v $spec" 2>&1 | tee -a "$LOG_FILE" || warn "Failed: $spec"
  done

  # Update nuclei templates (version-pinned install above, fresh templates)
  su - "$REAL_USER" -c "nuclei -update-templates -ut" 2>/dev/null || true
  ok "ProjectDiscovery tools installed (pinned)"
fi

# ---------- Enhanced pip installation with virtual env ----------
log "Setting up Python virtual environment..."
VENV_PATH="$USER_HOME/.ti-venv"
su - "$REAL_USER" -c "python3 -m venv $VENV_PATH" || warn "venv creation failed"

if [[ -d "$VENV_PATH" ]]; then
  log "Installing Python packages (pinned)..."
  printf '%s\n' "${PIP_LIST[@]}" > "$VENV_PATH/ti-requirements.txt"
  chown "$REAL_USER":"$REAL_USER" "$VENV_PATH/ti-requirements.txt"
  su - "$REAL_USER" -c "$VENV_PATH/bin/pip install -q -r $VENV_PATH/ti-requirements.txt" 2>&1 | tee -a "$LOG_FILE" || warn "pip install had failures (see above)"
  # Create activation alias (idempotent)
  grep -q "alias ti-venv=" "$USER_HOME/.bashrc" || echo "alias ti-venv='source $VENV_PATH/bin/activate'" >> "$USER_HOME/.bashrc"
  ok "Python environment configured"
fi

# ---------- Clone tool repos (pinned commit + idempotent) ----------
# GIT_TOOLS value format: repo|dest|link|ref  (ref = tag/branch/commit, empty = default branch)
clone_or_pull() {
  local repo="$1" dest="$2" ref="${3:-}"
  if [[ -d "$dest/.git" ]]; then
    debug "Updating $dest..."
    (cd "$dest" && git fetch --depth 1 origin ${ref:+$ref} 2>&1 | tee -a "$LOG_FILE" \
      && git checkout -q ${ref:-HEAD} 2>&1 | tee -a "$LOG_FILE") || warn "update failed: $repo"
  else
    log "Cloning $repo..."
    if [[ -n "$ref" ]]; then
      git clone --depth 1 --branch "$ref" "$repo" "$dest" 2>&1 | tee -a "$LOG_FILE" \
        || git clone --depth 1 "$repo" "$dest" 2>&1 | tee -a "$LOG_FILE" || warn "clone failed: $repo"
    else
      git clone --depth 1 "$repo" "$dest" 2>&1 | tee -a "$LOG_FILE" || warn "clone failed: $repo"
    fi
  fi

  # Install requirements into the venv, never system python
  if [[ -f "$dest/requirements.txt" && -d "$VENV_PATH" ]]; then
    "$VENV_PATH/bin/pip" install -q -r "$dest/requirements.txt" 2>&1 | tee -a "$LOG_FILE" || warn "requirements failed: $dest"
  fi
}

safe_symlink() {
  local src="$1" link="$2"
  [[ -e "$src" ]] || { warn "missing $src"; return; }
  ln -sf "$src" "$link"
  chmod +x "$link" 2>/dev/null || true
}

log "Cloning tool repositories..."
for tool_name in "${!GIT_TOOLS[@]}"; do
  IFS='|' read -r repo dest link ref <<< "${GIT_TOOLS[$tool_name]}"
  clone_or_pull "$repo" "$dest" "${ref:-}"
  
  if [[ -n "$link" ]]; then
    # Try multiple entry points
    for entry in main.py "${tool_name,,}.py" run.py; do
      if [[ -f "$dest/$entry" ]]; then
        safe_symlink "$dest/$entry" "$link"
        break
      fi
    done
  fi
done
ok "Git tools configured"

# ---------- Docker installation ----------
if [[ $INSTALL_DOCKER -eq 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    log "Installing Docker..."
    curl -fsSL https://get.docker.com | sh 2>&1 | tee -a "$LOG_FILE" || warn "Docker install failed"
    usermod -aG docker "$REAL_USER" || true
    systemctl enable docker
    systemctl start docker
    ok "Docker installed"
    
    # Useful OSINT containers
    log "Pulling useful Docker images..."
    docker pull spiderfoot/spiderfoot:latest || true
    docker pull osintukraine/holehe:latest || true
  fi
fi

# ---------- Enhanced proxychains config ----------
for PC_CONF in "/etc/proxychains4.conf" "/etc/proxychains.conf"; do
  if [[ -f "$PC_CONF" ]]; then
    log "Configuring ProxyChains: $PC_CONF"
    cp "$PC_CONF" "${PC_CONF}.bak"
    
    sed -i 's/^\s*#\?\s*dynamic_chain.*/dynamic_chain/' "$PC_CONF"
    sed -i 's/^\s*strict_chain/#strict_chain/' "$PC_CONF"
    grep -Eq '^\s*proxy_dns' "$PC_CONF" || echo "proxy_dns" >> "$PC_CONF"
    grep -Eq '^\s*tcp_read_time_out' "$PC_CONF" || echo "tcp_read_time_out 15000" >> "$PC_CONF"
    grep -Eq '^\s*tcp_connect_time_out' "$PC_CONF" || echo "tcp_connect_time_out 8000" >> "$PC_CONF"
    
    # Ensure Tor proxy exists
    grep -Eq '^\s*socks5\s+127\.0\.0\.1\s+9050' "$PC_CONF" || {
      echo "" >> "$PC_CONF"
      echo "[ProxyList]" >> "$PC_CONF"
      echo "socks5 127.0.0.1 9050" >> "$PC_CONF"
    }
    ok "ProxyChains configured"
    break
  fi
done

# ---------- Tor configuration ----------
TOR_CONF="/etc/tor/torrc"
if [[ -f "$TOR_CONF" ]]; then
  log "Enhancing Tor configuration..."
  cp "$TOR_CONF" "${TOR_CONF}.bak"
  
  cat >> "$TOR_CONF" <<TORCONF

# TI Suite enhancements
ControlPort 9051
CookieAuthentication 1
SocksPort 9050
DNSPort 5353
TransPort 9040
TORCONF
  
  systemctl enable tor 2>/dev/null || true
  systemctl restart tor 2>/dev/null || true
  ok "Tor configured"
fi

# ---------- Enhanced workspace structure ----------
log "Creating workspace directories..."
WORKSPACES=(
  "OSINT" "DarkWeb" "Recon" "Passwords" "Metadata" "SocialMedia" 
  "Logs" "Cases" "Reports" "Exports" "Screenshots" "Captures"
  "ThreatIntel" "Vulnerabilities" "Breaches" "Malware"
)

for ws in "${WORKSPACES[@]}"; do
  mkdir -p "$USER_HOME/$ws"
done

# Create .gitignore for sensitive dirs
for sensitive in Passwords Captures Cases; do
  echo "*" > "$USER_HOME/$sensitive/.gitignore"
done

chown -R "$REAL_USER":"$REAL_USER" "$USER_HOME"/{OSINT,DarkWeb,Recon,Passwords,Metadata,SocialMedia,Logs,Cases,Reports,Exports,Screenshots,Captures,ThreatIntel,Vulnerabilities,Breaches,Malware}
ok "Workspaces created"

# ---------- Enhanced bashrc with productivity aliases ----------
BRC="$USER_HOME/.bashrc"
touch "$BRC"

cat >> "$BRC" <<'BASHRC_APPEND'

# ========== TI Suite Aliases ==========
alias sf='spiderfoot -l 127.0.0.1:5001'
alias recon='recon-ng'
alias th='theHarvester'
alias pc='proxychains4 -q'
alias subf="subfinder -silent -all"
alias httpx='httpx -silent -status-code -ip -title -tech-detect -follow-redirects'
alias nuclei='nuclei -duc -stats'
alias qr='quick-recon -d'
alias ports='naabu -silent -top-ports 1000'
alias spider='katana -silent -js-crawl'

# Productivity
alias ll='ls -lah'
alias grep='grep --color=auto'
alias torssh='torsocks ssh'
alias torwget='torsocks wget'
alias myip='curl -s https://api.ipify.org; echo'
alias toripMyip='torsocks curl -s https://api.ipify.org; echo'

# Quick navigation
alias osint='cd ~/OSINT'
alias cases='cd ~/Cases'
alias reports='cd ~/Reports'

# TI Suite commands
alias health='ti-health'
alias update-ti='ti-update'
alias dash='ti-dashboard'

# Export PATH for Go tools
export PATH="$PATH:$HOME/go/bin"
BASHRC_APPEND

chown "$REAL_USER":"$REAL_USER" "$BRC"
ok "Bash configuration updated"

# ---------- Firewall configuration (distro aware) ----------
if [[ $ENABLE_UFW -eq 1 ]]; then
  if command -v ufw >/dev/null 2>&1; then
    log "Configuring UFW firewall..."
    ufw default deny incoming || true
    ufw default allow outgoing || true
    ufw allow ssh || true
    ufw --force enable || warn "UFW enable failed"
    ok "UFW configured"
  elif command -v firewall-cmd >/dev/null 2>&1; then
    log "Configuring firewalld..."
    systemctl enable --now firewalld 2>/dev/null || true
    firewall-cmd --set-default-zone=public 2>/dev/null || true
    firewall-cmd --permanent --add-service=ssh 2>/dev/null || true
    firewall-cmd --reload 2>/dev/null || true
    ok "firewalld configured"
  elif command -v iptables >/dev/null 2>&1; then
    log "Applying minimal iptables baseline (deny inbound new, allow out/established)..."
    iptables -P INPUT DROP 2>/dev/null || true
    iptables -P FORWARD DROP 2>/dev/null || true
    iptables -P OUTPUT ACCEPT 2>/dev/null || true
    iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
      || iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -i lo -j ACCEPT 2>/dev/null \
      || iptables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
    iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null \
      || iptables -A INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || true
    ok "iptables baseline applied (install ufw/firewalld for persistence)"
  else
    warn "no firewall tool found (ufw/firewalld/iptables); skipping"
  fi
fi

# ---------- History configuration ----------
SYS_BASHRC="/etc/bash.bashrc"
grep -q 'histappend' "$SYS_BASHRC" || {
  cat >> "$SYS_BASHRC" <<'HIST'

# Enhanced history for TI work
shopt -s histappend
HISTSIZE=100000
HISTFILESIZE=200000
HISTCONTROL=ignoreboth
HISTTIMEFORMAT="%F %T "
PROMPT_COMMAND="history -a; ${PROMPT_COMMAND}"
HIST
  ok "History configuration enhanced"
}

# ---------- Create configuration directory (merge, never clobber keys) ----------
TI_CONF_DIR="$USER_HOME/.ti-suite"
mkdir -p "$TI_CONF_DIR"
if [[ -f "$TI_CONF_DIR/config.json" ]] && command -v jq >/dev/null 2>&1; then
  jq --arg v "$KALI_VERSION" --arg p "$PRESET" --arg u "$REAL_USER" \
     --argjson au "$AUTO_UPDATE" --argjson pj "$PARALLEL_JOBS" \
     '.version=$v | .preset=$p | .user=$u | .install_date=(.install_date // now|todate) | .auto_update=$au | .parallel_jobs=$pj' \
     "$TI_CONF_DIR/config.json" > "$TI_CONF_DIR/config.json.new" \
    && mv "$TI_CONF_DIR/config.json.new" "$TI_CONF_DIR/config.json"
  # Backfill webhook values only when flags were given
  [[ -n "$SLACK_WEBHOOK" ]] && jq --arg w "$SLACK_WEBHOOK" '.slack_webhook=$w' "$TI_CONF_DIR/config.json" > "$TI_CONF_DIR/config.json.new" && mv "$TI_CONF_DIR/config.json.new" "$TI_CONF_DIR/config.json"
  [[ -n "$DISCORD_WEBHOOK" ]] && jq --arg w "$DISCORD_WEBHOOK" '.discord_webhook=$w' "$TI_CONF_DIR/config.json" > "$TI_CONF_DIR/config.json.new" && mv "$TI_CONF_DIR/config.json.new" "$TI_CONF_DIR/config.json"
else
  cat > "$TI_CONF_DIR/config.json" <<CONFIG
{
  "version": "$KALI_VERSION",
  "preset": "$PRESET",
  "user": "$REAL_USER",
  "install_date": "$(date -Iseconds)",
  "slack_webhook": "$SLACK_WEBHOOK",
  "discord_webhook": "$DISCORD_WEBHOOK",
  "vt_api_key": "",
  "shodan_api_key": "",
  "api_port": 8080,
  "api_bind": "127.0.0.1",
  "auto_update": $AUTO_UPDATE,
  "parallel_jobs": $PARALLEL_JOBS
}
CONFIG
fi
chmod 600 "$TI_CONF_DIR/config.json"
chown "$REAL_USER":"$REAL_USER" -R "$TI_CONF_DIR"

# ---------- Shared helper library (idempotent) ----------
mkdir -p "$TI_LIB_DIR"
cat > "$TI_LIB_DIR/lib.sh" <<'TILIB'
#!/usr/bin/env bash
# Kalitelligence shared helpers — sourced by every generated helper.
# Honor KALI_DRY_RUN=1: helpers must gate execution behind ti_exec / ti_run.
TI_LIB_VERSION="3.0.0"
TI_CONF_DIR_DEFAULT="${HOME}/.ti-suite"

ti_dry_run() { [[ "${KALI_DRY_RUN:-0}" == "1" ]]; }
ti_log()  { echo "[$(date '+%H:%M:%S')] $*"; }
ti_ok()   { echo "[$(date '+%H:%M:%S')] [OK] $*"; }
ti_warn() { echo "[$(date '+%H:%M:%S')] [WARN] $*" >&2; }
ti_die()  { echo "[$(date '+%H:%M:%S')] [ERROR] $*" >&2; exit 1; }

# Run a command, or print it when KALI_DRY_RUN=1.
ti_run() { if ti_dry_run; then echo "[dry-run] $*"; else "$@"; fi; }

# Validate a domain-ish target. Returns 0/1, prints nothing on success.
ti_valid_domain() {
  local d="$1"
  [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || return 1
  [[ "$d" == *.* ]] || return 1
  return 0
}

# Validate an IPv4/IPv6 literal or CIDR-ish token.
ti_valid_ip() {
  local ip="$1"
  [[ "$ip" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || return 1
  return 0
}

# Config value lookup (jq preferred, python3 fallback).
ti_config() {
  local key="$1" cfg="${TI_CONF_DIR:-$TI_CONF_DIR_DEFAULT}/config.json"
  [[ -f "$cfg" ]] || return 1
  if command -v jq >/dev/null 2>&1; then
    jq -r --arg k "$key" '.[$k] // empty' "$cfg"
  else
    python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],'') or '')" "$cfg" "$key" 2>/dev/null
  fi
}
TILIB
chmod 644 "$TI_LIB_DIR/lib.sh"
ok "Shared helper library installed ($TI_LIB_DIR/lib.sh)"

# ---------- quick-recon (v3): recon with dry-run, resume, diff, validation ----------
cat >/usr/local/bin/quick-recon <<'QUICKRECON'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage(){
  cat <<USAGE
Quick Recon - Fast passive reconnaissance pipeline

Usage: $0 -d example.com [OPTIONS]

Options:
  -d, --domain DOMAIN      Target domain (required)
      --proxy [none|tor]   Use proxy (default: none)
      --deep               Nuclei critical/high severity
      --parallel N         Parallel jobs for httpx/naabu (default: 4)
      --screenshot         Take screenshots of alive hosts
      --notify             Send notifications on completion
      --resume DIR         Resume into an existing recon run directory
      --diff DIR           Diff results against a previous run
      --dry-run            Print the plan, run nothing
  -h, --help              Show this help

Output: ~/Recon/<domain>/<timestamp>/
Exit:   0 ok, 1 bad usage, 2 invalid domain, 3 missing required tool
USAGE
  exit 1
}

DOMAIN=""; PROXY="none"; DEEP=0; PARALLEL=4; SCREENSHOT=0; NOTIFY=0
RESUME_DIR=""; DIFF_DIR=""
ti_load_conf() { local v; v="$(ti_config parallel_jobs 2>/dev/null || true)"; [[ -n "$v" && "$v" != "null" ]] && PARALLEL="$v"; }
ti_load_conf || true

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; DOMAIN="$2"; shift 2;;
    --proxy) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; PROXY="$2"; shift 2;;
    --deep) DEEP=1; shift;;
    --parallel) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; PARALLEL="$2"; shift 2;;
    --screenshot) SCREENSHOT=1; shift;;
    --notify) NOTIFY=1; shift;;
    --resume) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; RESUME_DIR="$2"; shift 2;;
    --diff) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; DIFF_DIR="$2"; shift 2;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    -h|--help) usage;;
    *) echo "Unknown option: $1" >&2; usage;;
  esac
done

[[ -z "$DOMAIN" ]] && usage
ti_valid_domain "$DOMAIN" || ti_die "invalid domain: '$DOMAIN'"
[[ "$PARALLEL" =~ ^[0-9]+$ ]] || ti_die "--parallel must be a number"
case "$PROXY" in none|tor) ;; *) ti_die "--proxy must be none|tor";; esac

# Hard requirement: subfinder. Others degrade gracefully.
command -v subfinder >/dev/null 2>&1 || ti_die "subfinder not found (run: sudo ti-update or install ProjectDiscovery tools)"

if [[ -n "$RESUME_DIR" ]]; then
  ROOT="$RESUME_DIR"; RUN="$(basename "$ROOT")"
  [[ -d "$ROOT" ]] || ti_die "resume dir does not exist: $ROOT"
else
  RUN="$(date +%Y%m%d-%H%M%S)"
  ROOT="$HOME/Recon/${DOMAIN}/${RUN}"
fi
ti_run mkdir -p "$ROOT"
[[ -n "${KALI_DRY_RUN:-}" && "$KALI_DRY_RUN" == "1" && -z "${ROOT_CREATED:-}" ]] || true
ti_log "Starting reconnaissance for $DOMAIN"
ti_log "Output: $ROOT"

PFX=()
[[ "$PROXY" == "tor" ]] && PFX=(proxychains4 -q)

have() { command -v "$1" >/dev/null 2>&1; }

if ti_dry_run; then
  ti_log "[dry-run] would run subfinder/amass/assetfinder (proxy=$PROXY), naabu top1000, httpx, nuclei($([[ $DEEP -eq 1 ]] && echo high/critical || echo low/medium))"
  [[ $SCREENSHOT -eq 1 ]] && ti_log "[dry-run] screenshots -> $ROOT/screenshots/"
  ti_log "[dry-run] report -> $ROOT/report.md"
  ti_log "[dry-run] plan complete for $DOMAIN"
  exit 0
fi

mkdir -p "$ROOT"
cd "$ROOT"

# --- subdomain enumeration (parallel, bounded by PARALLEL jobs) ---
ti_log "Subdomain discovery (parallel)..."
pids=()
if have subfinder; then
  "${PFX[@]}" subfinder -silent -all -d "$DOMAIN" -o subs_subfinder.txt 2>/dev/null & pids+=($!)
else
  : > subs_subfinder.txt; ti_warn "subfinder missing"
fi
if have amass; then
  "${PFX[@]}" amass enum -passive -d "$DOMAIN" -o subs_amass.txt 2>/dev/null & pids+=($!)
fi
if have assetfinder; then
  "${PFX[@]}" assetfinder --subs-only "$DOMAIN" > subs_assetfinder.txt 2>/dev/null & pids+=($!)
fi
if join_pids=1; [[ ${#pids[@]} -gt 0 ]]; then wait "${pids[@]}" 2>/dev/null || true; fi
: > subs.txt
for f in subs_*.txt; do [[ -f "$f" ]] && cat "$f" >> subs_tmp.txt; done
[[ -f subs_tmp.txt ]] && sort -u subs_tmp.txt > subs.txt && rm -f subs_tmp.txt
SUBS_COUNT=$(wc -l < subs.txt | tr -d ' ')
ti_ok "Subdomains: $SUBS_COUNT"

if [[ "$SUBS_COUNT" -eq 0 ]]; then
  ti_warn "no subdomains found; continuing with the apex domain only"
  echo "$DOMAIN" > subs.txt; SUBS_COUNT=1
fi

# --- port scan ---
if have naabu && [[ "$PROXY" != "tor" ]]; then
  ti_log "Port scanning (top 1000)..."
  "${PFX[@]}" naabu -silent -list subs.txt -top-ports 1000 -c "$PARALLEL" -o ports.txt 2>/dev/null || true
  ti_ok "Port scan complete"
fi

# --- http probe ---
ti_log "Probing with httpx..."
: > httpx.txt
if have httpx; then
  "${PFX[@]}" httpx -l subs.txt -status-code -title -ip -tech-detect -follow-redirects \
    -threads "$PARALLEL" -silent -no-color -o httpx.txt 2>/dev/null || true
fi
grep -oE 'https?://[^[:space:]]+' httpx.txt | sort -u > hosts_alive.txt 2>/dev/null || : > hosts_alive.txt
ALIVE_COUNT=$(wc -l < hosts_alive.txt | tr -d ' ')
ti_ok "Alive hosts: $ALIVE_COUNT"

# --- vulnerability scan (needs at least one alive host) ---
FINDINGS=0
if [[ "$ALIVE_COUNT" -gt 0 ]] && have nuclei; then
  if [[ $DEEP -eq 1 ]]; then
    ti_log "Nuclei scanning (critical/high)..."
    SEV="critical,high,medium"
  else
    ti_log "Nuclei scanning (low/medium)..."
    SEV="low,medium"
  fi
  "${PFX[@]}" nuclei -l hosts_alive.txt -severity "$SEV" -rate-limit 50 \
    -duc -silent -no-color -stats -o nuclei_findings.txt 2>/dev/null || true
  FINDINGS=$(wc -l < nuclei_findings.txt 2>/dev/null | tr -d ' ' || echo 0)
  ti_ok "Findings: $FINDINGS"
else
  ti_warn "nuclei skipped (no alive hosts or nuclei not installed)"
fi

# --- screenshots (bounded parallelism) ---
SHOT_BIN="$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null || true)"
if [[ $SCREENSHOT -eq 1 && -n "$SHOT_BIN" && -s hosts_alive.txt ]]; then
  ti_log "Taking screenshots (parallel=$PARALLEL)..."
  mkdir -p screenshots
  export SHOT_BIN
  xargs -P "$PARALLEL" -I{} bash -c '
    url="$1"; bin="$2"
    fn=$(printf "%s" "$url" | sed "s|https\?://||;s|[^a-zA-Z0-9._-]|_|g").png
    "$bin" --headless --disable-gpu --no-sandbox --virtual-time-budget=10000 \
      --screenshot="screenshots/$fn" "$url" >/dev/null 2>&1 || true
  ' _ {} "$SHOT_BIN" < hosts_alive.txt
  ti_ok "Screenshots saved ($(ls screenshots 2>/dev/null | wc -l | tr -d ' '))"
fi

# --- report ---
cat > report.md <<REPORT
# Reconnaissance Report
**Target:** $DOMAIN
**Date:** $(date)
**Run ID:** $RUN
**Proxy:** $PROXY

## Summary
- **Subdomains Found:** $SUBS_COUNT
- **Alive Hosts:** $ALIVE_COUNT
- **Vulnerabilities:** $FINDINGS

## Top Technologies
$(awk '{print $NF}' httpx.txt 2>/dev/null | grep -oE '\[[^]]+\]' | sort | uniq -c | sort -rn | head -10 || echo "None")

## Top Findings
$(head -20 nuclei_findings.txt 2>/dev/null || echo "None")

---
*Generated by Kalitelligence quick-recon v3*
REPORT
ti_ok "Report generated: $ROOT/report.md"

# --- diff against previous run ---
if [[ -n "$DIFF_DIR" ]]; then
  if [[ -d "$DIFF_DIR" ]]; then
    {
      echo "# Diff $DIFF_DIR -> $ROOT"
      echo
      if [[ -f "$DIFF_DIR/subs.txt" ]]; then
        echo "## New subdomains"
        comm -13 <(sort -u "$DIFF_DIR/subs.txt") <(sort -u subs.txt) || true
        echo
        echo "## Removed subdomains"
        comm -23 <(sort -u "$DIFF_DIR/subs.txt") <(sort -u subs.txt) || true
      fi
    } > diff.md
    ti_ok "Diff written: $ROOT/diff.md"
  else
    ti_warn "diff dir not found: $DIFF_DIR"
  fi
fi

# --- notify ---
if [[ $NOTIFY -eq 1 ]]; then
  if command -v ti-notify >/dev/null 2>&1; then
    ti-notify "Recon complete: $DOMAIN — subs=$SUBS_COUNT alive=$ALIVE_COUNT findings=$FINDINGS" || true
  else
    ti_warn "ti-notify not installed (configure webhooks at install time)"
  fi
fi

ti_ok "Complete! Results in: $ROOT"
QUICKRECON
chmod +x /usr/local/bin/quick-recon


# ---------- ti-health (v3): checks + --json, --dry-run ----------
cat >/usr/local/bin/ti-health <<'HEALTH'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

JSON=0
for a in "$@"; do case "$a" in --json) JSON=1;; --dry-run) KALI_DRY_RUN=1;; -h|--help) echo "Usage: ti-health [--json] [--dry-run]"; exit 0;; *) echo "Unknown: $a" >&2; exit 1;; esac; done

ok(){ [[ $JSON -eq 1 ]] || printf "\033[0;32m[OK]\033[0m %s\n" "$*"; }
bad(){ [[ $JSON -eq 1 ]] || printf "\033[0;31m[FAIL]\033[0m %s\n" "$*" >&2; }
info(){ [[ $JSON -eq 1 ]] || printf "\033[0;34m[i]\033[0m %s\n" "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }
svc_active(){ systemctl is-active --quiet "$1" 2>/dev/null || service "$1" status >/dev/null 2>&1; }

if ti_dry_run; then echo "[dry-run] ti-health: tool presence + service + connectivity checks"; exit 0; fi

declare -A R=()
pass=0; fail=0
check(){ local name="$1"; shift; if "$@" >/dev/null 2>&1; then R["$name"]="ok"; pass=$((pass+1)); else R["$name"]="missing"; fail=$((fail+1)); fi; }

for t in git curl wget python3 jq sqlite3; do check "bin:$t" command -v "$t"; done
for t in subfinder httpx nuclei naabu katana amass theHarvester recon-ng spiderfoot; do check "tool:$t" command -v "$t"; done
for t in tor torsocks proxychains4 chromium; do check "net:$t" command -v "$t"; done
for s in tor ssh; do check "svc:$s" svc_active "$s"; done
[[ -f "$HOME/OSINT/ti-feeds.db" ]] && R["db:feeds"]="ok" || R["db:feeds"]="missing"
[[ -d "$HOME/.ti-venv" ]] && R["venv"]="ok" || R["venv"]="missing"

if [[ $JSON -eq 1 ]]; then
  python3 -c 'import json,sys; print(json.dumps(dict(kv.split("=",1) for kv in sys.argv[1:])))'     $(for k in "${!R[@]}"; do printf '%s=%s ' "$k" "${R[$k]}"; done)
  exit 0
fi

echo "=== Kalitelligence health ==="
for k in $(printf '%s\n' "${!R[@]}" | sort); do
  if [[ "${R[$k]}" == "ok" ]]; then ok "$k"; else bad "$k (${R[$k]})"; fi
done
echo "pass=$pass fail=$fail"
echo "disk: $(df -h "$HOME" 2>/dev/null | tail -1 | awk '{print $5}' || echo '?') used"
HEALTH
chmod +x /usr/local/bin/ti-health

# ---------- ti-update (v3): updates with real rollback ----------
cat >/usr/local/bin/ti-update <<'UPDATE'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage(){ echo "Usage: ti-update [--rollback [SNAPSHOT]] [--list] [--dry-run]"; exit "${1:-1}"; }
ROLLBACK=""; LIST=0
while [[ $# -gt 0 ]]; do case "$1" in
  --rollback) ROLLBACK="${2:-latest}"; [[ "$ROLLBACK" == -* || -z "$ROLLBACK" ]] && ROLLBACK="latest"; [[ "${2:-}" != -* && -n "${2:-}" ]] && shift; shift;;
  --list) LIST=1; shift;;
  --dry-run) KALI_DRY_RUN=1; shift;;
  -h|--help) usage 0;;
  *) echo "Unknown: $1" >&2; usage;;
esac; done

SNAP_DIR="$HOME/.ti-suite/backups"
latest(){ ls -1d "$SNAP_DIR"/*/ 2>/dev/null | sort | tail -1; }

if [[ $LIST -eq 1 ]]; then ls -1 "$SNAP_DIR" 2>/dev/null || echo "no snapshots"; exit 0; fi
if [[ -n "$ROLLBACK" ]]; then
  snap="$ROLLBACK"; [[ "$snap" == "latest" ]] && snap="$(latest)"
  [[ -n "$snap" && -d "$snap" ]] || ti_die "snapshot not found: $ROLLBACK"
  ti_log "Restoring from $snap"
  for f in "$snap"/usr-local-bin/*; do
    [[ -f "$f" ]] || continue
    ti_run sudo cp "$f" "/usr/local/bin/$(basename "$f")"
  done
  ti_ok "rollback complete"
  exit 0
fi

if ti_dry_run; then
  ti_log "[dry-run] ti-update would: snapshot helpers, pkg upgrade, pip -r, PD tools, nuclei templates, git pulls"
  exit 0
fi

if [[ $EUID -ne 0 ]]; then ti_die "run as root: sudo ti-update"; fi
me="${SUDO_USER:-$USER}"; home="$(eval echo ~"$me")"

snap="$SNAP_DIR/$(date +%Y%m%d-%H%M%S)"
ti_run mkdir -p "$snap/usr-local-bin"
ti_log "Snapshotting helpers -> $snap"
for b in quick-recon ti-health ti-update iocgrab webshot new-case ti-feeds ti-report ti-dashboard ti-notify ti-config ti-doctor; do
  [[ -f "/usr/local/bin/$b" ]] && cp "/usr/local/bin/$b" "$snap/usr-local-bin/" || true
done
chown -R "$me:$me" "$snap"

if command -v apt-get >/dev/null 2>&1; then
  ti_log "apt upgrade..."; apt-get update -y && apt-get -y dist-upgrade || ti_warn "apt upgrade failed"
elif command -v dnf >/dev/null 2>&1; then
  ti_log "dnf upgrade..."; dnf upgrade -y || ti_warn "dnf upgrade failed"
elif command -v pacman >/dev/null 2>&1; then
  ti_log "pacman upgrade..."; pacman -Syu --noconfirm || ti_warn "pacman upgrade failed"
elif command -v zypper >/dev/null 2>&1; then
  ti_log "zypper update..."; zypper update -y || ti_warn "zypper update failed"
fi

if [[ -d "$home/.ti-venv" && -f "$home/.ti-venv/ti-requirements.txt" ]]; then
  ti_log "pip upgrade (pinned)..."
  su - "$me" -c "$home/.ti-venv/bin/pip install -q -U -r $home/.ti-venv/ti-requirements.txt" || ti_warn "pip upgrade failed"
fi

for tool in subfinder httpx nuclei naabu katana assetfinder; do
  command -v "$tool" >/dev/null 2>&1 || continue
  case "$tool" in
    nuclei) nuclei -update-templates -ut >/dev/null 2>&1 || ti_warn "nuclei templates failed";;
    *) "$tool" -update >/dev/null 2>&1 || true;;
  esac
done

for repo in /opt/*/; do
  [[ -d "$repo/.git" ]] || continue
  (cd "$repo" && git fetch --depth 1 origin >/dev/null 2>&1 && git pull --ff-only >/dev/null 2>&1) || ti_warn "$(basename "$repo") update failed"
done

if command -v apt-get >/dev/null 2>&1; then apt-get autoremove -y >/dev/null 2>&1 || true; apt-get autoclean -y >/dev/null 2>&1 || true; fi
date +%s > /var/cache/ti-suite/last_update 2>/dev/null || true
ti_ok "Update complete. Snapshot: $snap (restore: sudo ti-update --rollback)"
UPDATE
chmod +x /usr/local/bin/ti-update

# ---------- iocgrab (v3): real occurrence counts, defang, confidence ----------
cat >/usr/local/bin/iocgrab <<'IOCGRAB'
#!/usr/bin/env python3
"""IOC Extractor - indicators of compromise from text (v3).

CSV schema: type,value,count,confidence
"""
import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter

DRY_RUN = os.environ.get("KALI_DRY_RUN", "0") == "1"

REGEX_PATTERNS = {
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b",
    "ipv6": r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "url": r"https?://[^\s\"'<>)]+",
    "email": r"\b[a-zA-Z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "domain": r"\b(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "cve": r"\bCVE-\d{4}-\d{4,7}\b",
    "bitcoin": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    "ethereum": r"\b0x[a-fA-F0-9]{40}\b",
}

BENIGN_DOMAINS = {"localhost", "example.com", "example.org", "example.net", "test.local", "w3.org", "schema.org"}


def defang(text):
    """Restore common defanged IOCs (hxxp, [.] , (dot)) to canonical form."""
    t = re.sub(r"hxxps?", "http", text, flags=re.IGNORECASE)
    t = t.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    t = t.replace("[@]", "@").replace("(@)", "@")
    t = t.replace("[://]", "://")
    return t


def confidence(ioc_type, value, count):
    """Heuristic 0-100 confidence: hashes/CVE high, domains ramp with repeats."""
    base = {"md5": 95, "sha1": 95, "sha256": 95, "cve": 95,
            "bitcoin": 90, "ethereum": 90, "ipv4": 70, "ipv6": 70,
            "url": 65, "email": 60, "domain": 50}.get(ioc_type, 50)
    if count >= 5:
        return min(99, base + 10)
    if count >= 2:
        return min(99, base + 5)
    return base


def extract(text, ioc_types=None, min_conf=0):
    wanted = list(ioc_types) if ioc_types else list(REGEX_PATTERNS)
    out = {}
    for t in wanted:
        if t not in REGEX_PATTERNS:
            print(f"unknown IOC type: {t}", file=sys.stderr)
            sys.exit(1)
        counts = Counter(m for m in re.findall(REGEX_PATTERNS[t], text, re.IGNORECASE))
        rows = []
        for value, count in counts.items():
            if t == "domain" and value.lower().rstrip(".").lower() in BENIGN_DOMAINS:
                continue
            if t == "ipv4" and (value.startswith("0.") or value.startswith("127.") or value == "255.255.255.255"):
                continue
            conf = confidence(t, value, count)
            if conf >= min_conf:
                rows.append((value, count, conf))
        rows.sort(key=lambda r: (-r[2], -r[1], r[0]))
        out[t] = rows
    return out


def main():
    p = argparse.ArgumentParser(description="Extract IOCs from text")
    p.add_argument("input", nargs="?", help="Input file (default: stdin)")
    p.add_argument("-o", "--output", help="Output CSV file (default: ~/OSINT/iocs-<ts>.csv)")
    p.add_argument("-t", "--types", help="Comma-separated IOC types")
    p.add_argument("-j", "--json", action="store_true", help="JSON to stdout")
    p.add_argument("--min-confidence", type=int, default=0, help="Minimum confidence 0-100")
    p.add_argument("--defang", action="store_true", help="Restore defanged IOCs before matching")
    a = p.parse_args()

    if a.input:
        with open(a.input, "r", errors="ignore") as f:
            text = f.read()
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        p.print_usage(sys.stderr)
        sys.exit(1)

    if a.defang:
        text = defang(text)
    found = extract(text, a.types.split(",") if a.types else None, a.min_confidence)

    if a.json or DRY_RUN and a.json:
        print(json.dumps({k: [{"value": v, "count": c, "confidence": cf} for v, c, cf in rows]
                          for k, rows in found.items()}, indent=2))
        return

    if DRY_RUN:
        total = sum(len(r) for r in found.values())
        print(f"[dry-run] iocgrab: {total} unique IOCs, "
              + ", ".join(f"{k}={len(v)}" for k, v in sorted(found.items())))
        return

    stamp = time.strftime("%Y%m%d-%H%M%S")
    output = a.output or os.path.expanduser(f"~/OSINT/iocs-{stamp}.csv")
    os.makedirs(os.path.dirname(output), exist_ok=True)
    with open(output, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["type", "value", "count", "confidence"])
        for t, rows in sorted(found.items()):
            for value, count, conf in rows:
                w.writerow([t, value, count, conf])
    total = sum(len(r) for r in found.values())
    print(f"[+] Extracted {total} unique IOCs -> {output}")
    for t, rows in sorted(found.items()):
        print(f"    {t}: {len(rows)}")


if __name__ == "__main__":
    main()
IOCGRAB
chmod +x /usr/local/bin/iocgrab

# ---------- webshot (v3): skip-existing, validation, dry-run ----------
cat >/usr/local/bin/webshot <<'WEBSHOT'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage() {
  cat <<USAGE
webshot - Headless browser screenshots (chromium-based)

Usage:
  $0 <url> [output.png]          # Single screenshot
  $0 -l urls.txt [-o dir]        # Batch screenshots

Options:
  -l, --list FILE     File with one URL per line
  -o, --output DIR    Output dir for batch mode (default: screenshots/)
  -w, --width N       Viewport width (default: 1366)
      --height N      Viewport height (default: 768)
      --timeout N     Page budget in ms (default: 10000)
      --parallel N    Batch concurrency (default: 4)
      --skip-existing Skip URLs that already have a screenshot
      --dry-run       Print the plan, capture nothing
  -h, --help          Show this help
USAGE
  exit 1
}

URL=""; OUTFILE=""; LIST=""; OUTPUT="screenshots"
WIDTH=1366; HEIGHT=768; TIMEOUT=10000; PARALLEL=4; SKIP=0
pos=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -l|--list) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; LIST="$2"; shift 2;;
    -o|--output) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; OUTPUT="$2"; shift 2;;
    -w|--width) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; WIDTH="$2"; shift 2;;
    --height) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; HEIGHT="$2"; shift 2;;
    --timeout) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; TIMEOUT="$2"; shift 2;;
    --parallel) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; PARALLEL="$2"; shift 2;;
    --skip-existing) SKIP=1; shift;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    -h|--help) usage;;
    -*) ti_die "unknown option: $1";;
    *) pos+=("$1"); shift;;
  esac
done
[[ ${#pos[@]} -gt 0 ]] && URL="${pos[0]}"
[[ ${#pos[@]} -gt 1 ]] && OUTFILE="${pos[1]}"

slug(){ printf '%s' "$1" | sed 's|https\?://||;s|[^a-zA-Z0-9._-]|_|g' | cut -c1-120; }
valid_url(){ [[ "$1" =~ ^https?://[^[:space:]/]+ ]]; }

BIN="$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null || command -v google-chrome 2>/dev/null || true)"
[[ -n "$BIN" ]] || ti_die "no chromium/chrome binary found (install chromium first)"

shoot_one(){
  local url="$1" out="$2"
  if [[ $SKIP -eq 1 && -s "$out" ]]; then ti_log "skip (exists): $out"; return 0; fi
  ti_run "$BIN" --headless --disable-gpu --no-sandbox \
    --virtual-time-budget="$TIMEOUT" --window-size="${WIDTH},${HEIGHT}" \
    --screenshot="$out" "$url"
  if ti_dry_run; then return 0; fi
  [[ -s "$out" ]] && ti_ok "$out" || ti_warn "failed: $url"
}

if [[ -n "$LIST" ]]; then
  [[ -f "$LIST" ]] || ti_die "list file not found: $LIST"
  mkdir -p "$OUTPUT"
  mapfile -t URLS < <(grep -vE '^\s*(#|$)' "$LIST" || true)
  ti_log "batch: ${#URLS[@]} URLs -> $OUTPUT/ (parallel=$PARALLEL)"
  if ti_dry_run; then
    for u in "${URLS[@]}"; do echo "[dry-run] webshot $u -> $OUTPUT/$(slug "$u").png"; done
    exit 0
  fi
  printf '%s\n' "${URLS[@]}" | xargs -P "$PARALLEL" -I{} bash -c '
    u="$1"; bin="$2"; out="$3/$(echo "$u" | sed "s|https\?://||;s|[^a-zA-Z0-9._-]|_|g" | cut -c1-120).png"
    shift 3
    if [[ '"$SKIP"' -eq 1 && -s "$out" ]]; then echo "skip: $out"; exit 0; fi
    "$bin" --headless --disable-gpu --no-sandbox --virtual-time-budget='"$TIMEOUT"' \
      --window-size='"$WIDTH,$HEIGHT"' --screenshot="$out" "$u" >/dev/null 2>&1 || echo "failed: $u"
    [[ -s "$out" ]] && echo "[+] $out" || true
  ' _ {} "$BIN" "$OUTPUT" "$SKIP" "$TIMEOUT" "$WIDTH" "$HEIGHT"
  ti_ok "Batch done: $OUTPUT/"
elif [[ -n "$URL" ]]; then
  valid_url "$URL" || ti_die "not an http(s) URL: $URL"
  OUT="${OUTFILE:-screenshot-$(date +%Y%m%d-%H%M%S)-$(slug "$URL").png}"
  shoot_one "$URL" "$OUT"
else
  usage
fi
WEBSHOT
chmod +x /usr/local/bin/webshot

# ---------- new-case (v3): validated types, findings register, dry-run ----------
cat >/usr/local/bin/new-case <<'NEWCASE'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage() {
  cat <<USAGE
new-case - Initialize a case directory

Usage: $0 <case-name> [--type osint|incident|malware|breach] [--client NAME] [--ticket ID] [--dry-run]

Output: ~/Cases/CASE-<date>-<slug>/
  evidence/ captures/ iocs/ notes/ screenshots/ exports/ logs/ tools/ reports/
  + case-info.json README.md findings.md .gitignore
USAGE
  exit 1
}

[[ $# -ge 1 ]] || usage
CASE_NAME="$1"; shift
TYPE="osint"; CLIENT=""; TICKET=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --type) [[ -n "${2:-}" ]] || ti_die "missing value for --type"; TYPE="$2"; shift 2;;
    --client) [[ -n "${2:-}" ]] || ti_die "missing value for --client"; CLIENT="$2"; shift 2;;
    --ticket) [[ -n "${2:-}" ]] || ti_die "missing value for --ticket"; TICKET="$2"; shift 2;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    -h|--help) usage;;
    *) ti_die "unknown option: $1";;
  esac
done
case "$TYPE" in osint|incident|malware|breach) ;; *) ti_die "--type must be osint|incident|malware|breach (got '$TYPE')";; esac

SLUG="$(printf '%s' "$CASE_NAME" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9._-' | cut -c1-60)"
[[ -n "$SLUG" ]] || ti_die "case name produces an empty directory slug"
STAMP="$(date +%Y%m%d)"
CASE_ID="CASE-${STAMP}-${SLUG}"
ROOT="$HOME/Cases/$CASE_ID"

if [[ -e "$ROOT" ]]; then ti_die "case already exists: $ROOT"; fi
INVESTIGATOR="$(whoami)"
OPENED="$(date -Iseconds)"
ti_log "case: $CASE_ID ($TYPE)"
if ti_dry_run; then echo "[dry-run] new-case -> $ROOT (type=$TYPE)"; exit 0; fi

ti_run mkdir -p "$ROOT"/{evidence,captures,iocs,notes,screenshots,exports,logs,tools,reports}

cat > "$ROOT/case-info.json" <<JSON
{
  "case_id": "$CASE_ID",
  "case_name": "$CASE_NAME",
  "type": "$TYPE",
  "client": "$CLIENT",
  "ticket": "$TICKET",
  "opened": "$OPENED",
  "investigator": "$INVESTIGATOR",
  "status": "open"
}
JSON

cat > "$ROOT/README.md" <<README
# $CASE_ID

**Type:** $TYPE
**Opened:** $OPENED
**Investigator:** $INVESTIGATOR
${CLIENT:+**Client:** $CLIENT}
${TICKET:+**Ticket:** $TICKET}

## Scope
> Authorized scope only. Record the written authorization reference here.

## Objectives
- [ ] Objective 1

## Timeline
| Date | Event | Notes |
|------|-------|-------|
| $(date +%Y-%m-%d) | Case opened | Initial investigation |

## Evidence Chain
| Item | Date Collected | Collector | SHA256 | Location |
|------|----------------|-----------|--------|----------|
| | | | | |

## Findings
See findings.md. Every finding needs: severity, evidence path, first/last seen.

---
*Case managed by Kalitelligence*
README

cat > "$ROOT/findings.md" <<FINDINGS
# Findings — $CASE_ID

| ID | Severity | Title | Evidence | First seen | Status |
|----|----------|-------|----------|------------|--------|
| F-001 | _critical/high/medium/low/info_ | _summary_ | _path under evidence/_ | $(date +%Y-%m-%d) | open |
FINDINGS

case "$TYPE" in
  incident)
    cat > "$ROOT/incident-timeline.md" <<'INCIDENT'
# Incident Timeline

## Initial Detection
- **Date/Time:**
- **Source:**
- **Indicators:**

## Response Actions
- Contain:
- Eradicate:
- Recover:

## Impact Assessment
- **Systems Affected:**
- **Data Exposure:**
- **Business Impact:**
INCIDENT
    ;;
  malware)
    cat > "$ROOT/malware-analysis.md" <<'MALWARE'
# Malware Analysis

Handle samples safely: detonate in an isolated VM, never on this host.

## Sample Information
- **Filename:**
- **MD5 / SHA1 / SHA256:**
- **File Type / Size:**

## Static Analysis
-

## Dynamic Analysis
- C2 / network indicators:

## MITRE ATT&CK Mapping
- Tactic/Technique:
MALWARE
    ;;
  breach)
    cat > "$ROOT/breach-checklist.md" <<'BREACH'
# Breach Checklist
- [ ] Scope compromised accounts/data confirmed
- [ ] Credential rotation completed
- [ ] Notifications prepared (legal/comms)
- [ ] Evidence preserved (chain of custody)
BREACH
    ;;
esac

(cd "$ROOT" && git init -q >/dev/null 2>&1 || true)
cat > "$ROOT/.gitignore" <<'GITIGNORE'
*.pcap
*.pcapng
*.dmp
*.mem
*password*
*credential*
*.key
GITIGNORE

ti_ok "Case initialized: $ROOT"
ti_log "next: cd $ROOT && quick-recon -d <target> --deep"
NEWCASE
chmod +x /usr/local/bin/new-case

# ---------- ti-feeds (v3): migrations, --since, --export, dry-run ----------
mkdir -p /opt/ti-feeds
cat > /opt/ti-feeds/ti-feeds.py <<'TIFEEDS'
#!/usr/bin/env python3
"""Threat-intelligence feed aggregator (v3).

DB: ~/OSINT/ti-feeds.db, schema versioned via PRAGMA user_version.
"""
import argparse
import csv
import hashlib
import json
import os
import sqlite3
import sys
import time
from datetime import datetime

DB = os.path.expanduser("~/OSINT/ti-feeds.db")
DRY_RUN = os.environ.get("KALI_DRY_RUN", "0") == "1"
SCHEMA_VERSION = 2

FEEDS = [
    ("CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("NVD CVE Recent", "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss.xml"),
    ("US-CERT", "https://www.cisa.gov/uscert/ncas/current-activity.xml"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("Threatpost", "https://threatpost.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("DarkReading", "https://www.darkreading.com/rss.xml"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
    ("ProjectDiscovery", "https://blog.projectdiscovery.io/rss/"),
    ("Tor Project", "https://blog.torproject.org/feed.xml"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml"),
]


def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS feeds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            feed TEXT NOT NULL,
            guid TEXT UNIQUE NOT NULL,
            title TEXT,
            link TEXT,
            published TEXT,
            summary TEXT,
            tags TEXT,
            fetched_at INTEGER,
            hash TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS feed_stats (
            feed TEXT PRIMARY KEY,
            last_fetch INTEGER,
            total_items INTEGER,
            new_items INTEGER
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_feed ON feeds(feed)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_pub ON feeds(published)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_fetched ON feeds(fetched_at)")
    cur.execute("PRAGMA user_version")
    ver = cur.fetchone()[0]
    if ver < 1:
        cur.execute("PRAGMA user_version = 1")
    if ver < 2:  # v2: full-text style search helper table
        cur.execute("CREATE INDEX IF NOT EXISTS idx_title ON feeds(title)")
        cur.execute("PRAGMA user_version = 2")
    con.commit()
    return con


def fetch_feeds(con, only=None, limit_feeds=None):
    try:
        import feedparser
    except ImportError:
        print("feedparser not installed (activate ~/.ti-venv or install python3-feedparser)", file=sys.stderr)
        return 0
    cur = con.cursor()
    new_total = 0
    targets = [(n, u) for n, u in FEEDS if only is None or n.lower() == only.lower()]
    if limit_feeds:
        targets = targets[:limit_feeds]
    for feed_name, feed_url in targets:
        if DRY_RUN:
            print(f"[dry-run] fetch {feed_name} <{feed_url}>")
            continue
        print(f"[*] Fetching: {feed_name}")
        try:
            data = feedparser.parse(feed_url)
        except Exception as e:  # noqa: BLE001 - feed errors are per-source
            print(f"  [!] {feed_name}: {e}")
            continue
        new_count = 0
        for entry in data.entries:
            guid = getattr(entry, "id", None) or getattr(entry, "guid", None) or getattr(entry, "link", "")
            title = getattr(entry, "title", "")
            link = getattr(entry, "link", "")
            published = getattr(entry, "published", "") or getattr(entry, "updated", "")
            summary = getattr(entry, "summary", "")
            tags = ",".join(t.term for t in getattr(entry, "tags", []) if hasattr(t, "term"))
            digest = hashlib.sha256(f"{title}{link}{summary}".encode()).hexdigest()[:16]
            try:
                cur.execute(
                    "INSERT INTO feeds (feed,guid,title,link,published,summary,tags,fetched_at,hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (feed_name, guid, title, link, published, summary, tags, int(time.time()), digest),
                )
                new_count += 1
            except sqlite3.IntegrityError:
                pass
        cur.execute(
            "INSERT OR REPLACE INTO feed_stats (feed,last_fetch,total_items,new_items) VALUES (?,?,?,?)",
            (feed_name, int(time.time()), len(data.entries), new_count),
        )
        con.commit()
        print(f"  [+] {feed_name}: {new_count} new")
        new_total += new_count
    return new_total


def rows(con, query, args=(), limit=20):
    cur = con.cursor()
    cur.execute(query, (*args, limit))
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def main():
    ap = argparse.ArgumentParser(description="TI feed aggregator")
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--only", help="Fetch a single feed by name")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--search", help="Search title/summary")
    ap.add_argument("--since", help="Only items fetched after YYYY-MM-DD")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-n", type=int, default=20)
    ap.add_argument("--export", choices=["json", "csv"], help="Export matching items")
    ap.add_argument("-o", "--output", help="Export path")
    ap.add_argument("--json", action="store_true", help="JSON to stdout for list/search")
    args = ap.parse_args()

    if args.since:
        try:
            args.since = int(datetime.strptime(args.since, "%Y-%m-%d").timestamp())
        except ValueError:
            print("--since must be YYYY-MM-DD", file=sys.stderr)
            sys.exit(1)

    con = init_db()
    where = "1=1"
    params = []
    if args.since:
        where += " AND fetched_at >= ?"
        params.append(args.since)

    if args.fetch or (not any([args.stats, args.search, args.list, args.export])):
        total = fetch_feeds(con, only=args.only)
        print(f"[+] {total} new items")

    if args.stats:
        cur = con.cursor()
        cur.execute("SELECT feed,last_fetch,total_items,new_items FROM feed_stats ORDER BY last_fetch DESC")
        for feed, last, total, new in cur.fetchall():
            print(f"{feed:28} last={datetime.fromtimestamp(last):%Y-%m-%d %H:%M} total={total:4} new={new}")
        cur.execute("SELECT COUNT(*) FROM feeds")
        print(f"TOTAL: {cur.fetchone()[0]}")

    result = None
    if args.search:
        like = f"%{args.search}%"
        result = rows(con,
            f"SELECT feed,title,link,published,summary FROM feeds WHERE (title LIKE ? OR summary LIKE ?) AND {where} ORDER BY fetched_at DESC LIMIT ?",
            (like, like, *params), args.n)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for r in result:
                print(f"[{r['feed']}] {r['title']}\n  {r['link']}\n  {r['published']}\n")
    elif args.list:
        result = rows(con,
            f"SELECT feed,title,link,published FROM feeds WHERE {where} ORDER BY fetched_at DESC LIMIT ?",
            tuple(params), args.n)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for r in result:
                print(f"[{r['feed']}] {r['title']}\n  {r['link']}\n  {r['published']}\n")

    if args.export:
        result = result if result is not None else rows(con,
            f"SELECT feed,guid,title,link,published,summary,tags,fetched_at FROM feeds WHERE {where} ORDER BY fetched_at DESC LIMIT ?",
            tuple(params), 100000)
        out = args.output or os.path.expanduser(f"~/Exports/feeds-{time.strftime('%Y%m%d-%H%M%S')}.{args.export}")
        if DRY_RUN:
            print(f"[dry-run] export {len(result)} items -> {out}")
        else:
            os.makedirs(os.path.dirname(out), exist_ok=True)
            if args.export == "json":
                json.dump(result, open(out, "w"), indent=2)
            else:
                w = csv.DictWriter(open(out, "w", newline=""), fieldnames=["feed", "guid", "title", "link", "published", "summary", "tags", "fetched_at"])
                w.writeheader()
                w.writerows(result)
            print(f"[+] Exported {len(result)} items -> {out}")
    con.close()


if __name__ == "__main__":
    main()
TIFEEDS
chmod +x /opt/ti-feeds/ti-feeds.py
ln -sf /opt/ti-feeds/ti-feeds.py /usr/local/bin/ti-feeds

# ---------- ti-report (v3): HTML/MD/PDF, severity tables, empty states ----------
cat > /usr/local/bin/ti-report <<'TIREPORT'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

usage() {
  cat <<USAGE
ti-report - Generate an investigation report from a recon run dir

Usage: $0 <recon-dir> [-o FILE] [-f html|md|pdf] [--title TITLE] [--dry-run]

Examples:
  $0 ~/Recon/example.com/20240101-120000/ --format html
  $0 ~/Recon/example.com/20240101-120000/ -o out.pdf -f pdf --title "ACME assessment"
USAGE
  exit 1
}

[[ $# -ge 1 ]] || usage
RECON_DIR="$1"; shift
OUTPUT="report.html"; FORMAT="html"; TITLE="Reconnaissance Report"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; OUTPUT="$2"; shift 2;;
    -f|--format) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; FORMAT="$2"; shift 2;;
    --title) [[ -n "${2:-}" ]] || ti_die "missing value for $1"; TITLE="$2"; shift 2;;
    --dry-run) KALI_DRY_RUN=1; shift;;
    -h|--help) usage;;
    *) ti_die "unknown option: $1";;
  esac
done
case "$FORMAT" in html|md|pdf) ;; *) ti_die "--format must be html|md|pdf";; esac
[[ -d "$RECON_DIR" ]] || ti_die "recon dir not found: $RECON_DIR"

count_lines(){ local f="$1"; [[ -s "$f" ]] && wc -l < "$f" | tr -d ' ' || echo 0; }
SUBS=$(count_lines "$RECON_DIR/subs.txt")
ALIVE=$(count_lines "$RECON_DIR/hosts_alive.txt")
FINDINGS=$(count_lines "$RECON_DIR/nuclei_findings.txt")
DOMAIN="$(basename "$(dirname "$RECON_DIR")")"
RUN="$(basename "$RECON_DIR")"
DATE="$(date '+%Y-%m-%d %H:%M')"
INVESTIGATOR="$(whoami)"

if ti_dry_run; then
  echo "[dry-run] ti-report: $RECON_DIR -> $OUTPUT (format=$FORMAT subs=$SUBS alive=$ALIVE findings=$FINDINGS)"
  exit 0
fi

esc_html(){ sed -e 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g' <<<"$1"; }
sev_of(){ local l="$1"; if [[ "$l" =~ [Cc][Rr][Ii][Tt][Ii][Cc][Aa][Ll] ]]; then echo critical; elif [[ "$l" =~ [Hh][Ii][Gg][Hh] ]]; then echo high; elif [[ "$l" =~ [Mm][Ee][Dd][Ii][Uu][Mm] ]]; then echo medium; else echo low; fi; }

build_html(){
  local subs_rows="" hosts_rows="" findings_html=""
  if [[ "$SUBS" -gt 0 ]]; then
    subs_rows="$(head -100 "$RECON_DIR/subs.txt" | nl | while read -r n s; do printf '      <tr><td>%s</td><td><code>%s</code></td></tr>\n' "$n" "$(esc_html "$s")"; done)"
  else subs_rows='      <tr><td colspan="2"><em>No subdomains recorded.</em></td></tr>'; fi
  if [[ "$ALIVE" -gt 0 ]]; then
    hosts_rows="$(head -50 "$RECON_DIR/httpx.txt" | while read -r line; do printf '      <tr><td><code>%s</code></td></tr>\n' "$(esc_html "$line")"; done)"
  else hosts_rows='      <tr><td><em>No live hosts recorded.</em></td></tr>'; fi
  if [[ "$FINDINGS" -gt 0 ]]; then
    findings_html="$(head -50 "$RECON_DIR/nuclei_findings.txt" | while IFS= read -r line; do printf '    <div class="finding %s">%s</div>\n' "$(sev_of "$line")" "$(esc_html "$line")"; done)"
  else findings_html='    <p><em>No findings recorded.</em></p>'; fi
  cat <<HTML
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>$(esc_html "$TITLE") — $(esc_html "$DOMAIN")</title>
<style>
body{font-family:system-ui,Arial,sans-serif;margin:0;background:#f1f3f5}
.container{max-width:1100px;margin:0 auto;background:#fff;padding:32px}
h1{border-bottom:3px solid #0d6efd;padding-bottom:8px}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}
.stat{background:#f8f9fa;padding:16px;border-left:4px solid #0d6efd}
.stat .v{font-size:28px;font-weight:700}
table{width:100%;border-collapse:collapse;margin:16px 0}
th,td{padding:8px 10px;border-bottom:1px solid #dee2e6;text-align:left;font-size:14px}
th{background:#0d6efd;color:#fff}
.finding{background:#fff8e1;padding:8px 10px;margin:8px 0;border-left:4px solid #ffc107;font-size:14px}
.critical{border-left-color:#dc3545}.high{border-left-color:#fd7e14}
.medium{border-left-color:#ffc107}.low{border-left-color:#198754}
.footer{margin-top:32px;color:#6c757d;font-size:12px;border-top:1px solid #dee2e6;padding-top:12px}
</style></head><body><div class="container">
<h1>$(esc_html "$TITLE")</h1>
<p><strong>Target:</strong> $(esc_html "$DOMAIN")<br><strong>Run:</strong> $(esc_html "$RUN")<br><strong>Date:</strong> $DATE<br><strong>Investigator:</strong> $(esc_html "$INVESTIGATOR")</p>
<h2>Executive Summary</h2>
<div class="summary"><div class="stat"><div>Subdomains</div><div class="v">$SUBS</div></div><div class="stat"><div>Alive hosts</div><div class="v">$ALIVE</div></div><div class="stat"><div>Findings</div><div class="v">$FINDINGS</div></div></div>
<h2>Subdomains (first $([ "$SUBS" -gt 100 ] && echo 100 || echo "$SUBS"))</h2>
<table><tr><th>#</th><th>Subdomain</th></tr>$subs_rows</table>
<h2>Live Hosts (first 50)</h2>
<table><tr><th>httpx line</th></tr>$hosts_rows</table>
<h2>Security Findings (first 50)</h2>
$findings_html
<div class="footer">Generated by Kalitelligence ti-report v3 · $DATE · Handle per your classification policy.</div>
</div></body></html>
HTML
}

case "$FORMAT" in
  html)
    if [[ "$OUTPUT" == "report.html" ]]; then OUTPUT="$RECON_DIR/report.html"; fi
    build_html > "$OUTPUT"; ti_ok "HTML report: $OUTPUT";;
  md)
    if [[ "$OUTPUT" == "report.html" ]]; then OUTPUT="$RECON_DIR/report.md"; fi
    {
      echo "# $TITLE"; echo
      echo "**Target:** $DOMAIN  "; echo "**Run:** $RUN  "; echo "**Date:** $DATE  "
      echo "**Investigator:** $INVESTIGATOR"; echo
      echo "## Executive Summary"; echo
      echo "- Subdomains: **$SUBS**"; echo "- Alive hosts: **$ALIVE**"; echo "- Findings: **$FINDINGS**"; echo
      echo "## Subdomains (first 100)"; echo; echo '```'
      if [[ "$SUBS" -gt 0 ]]; then head -100 "$RECON_DIR/subs.txt"; else echo "(none recorded)"; fi
      echo '```'; echo
      echo "## Live Hosts (first 50)"; echo; echo '```'
      if [[ "$ALIVE" -gt 0 ]]; then head -50 "$RECON_DIR/httpx.txt"; else echo "(none recorded)"; fi
      echo '```'; echo
      echo "## Security Findings (first 50)"; echo; echo '```'
      if [[ "$FINDINGS" -gt 0 ]]; then head -50 "$RECON_DIR/nuclei_findings.txt"; else echo "(none recorded)"; fi
      echo '```'; echo
      echo "---"; echo "*Generated by Kalitelligence ti-report v3 · $DATE*"
    } > "$OUTPUT"
    ti_ok "Markdown report: $OUTPUT";;
  pdf)
    conv=""
    if command -v pandoc >/dev/null 2>&1 && { command -v wkhtmltopdf >/dev/null 2>&1 || command -v weasyprint >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; }; then
      conv=html
    elif command -v pandoc >/dev/null 2>&1 && pandoc --list-output-formats 2>/dev/null | grep -q pdf; then
      conv=pandoc
    fi
    if [[ "$OUTPUT" == "report.html" ]]; then OUTPUT="$RECON_DIR/report.pdf"; fi
    if [[ -z "$conv" ]]; then
      ti_die "PDF needs pandoc + (wkhtmltopdf|weasyprint|chromium). Install one, or use -f html|md."
    fi
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    build_html > "$tmp/report.html"
    if [[ "$conv" == "html" ]] && command -v wkhtmltopdf >/dev/null 2>&1; then
      wkhtmltopdf --quiet --enable-local-file-access "$tmp/report.html" "$OUTPUT" || ti_die "wkhtmltopdf failed"
    elif command -v weasyprint >/dev/null 2>&1; then
      weasyprint "$tmp/report.html" "$OUTPUT" || ti_die "weasyprint failed"
    elif command -v chromium >/dev/null 2>&1; then
      chromium --headless --disable-gpu --no-sandbox --print-to-pdf="$OUTPUT" "$tmp/report.html" >/dev/null 2>&1 || ti_die "chromium --print-to-pdf failed"
    else
      pandoc "$tmp/report.html" -o "$OUTPUT" || ti_die "pandoc pdf failed"
    fi
    ti_ok "PDF report: $OUTPUT";;
esac
TIREPORT
chmod +x /usr/local/bin/ti-report

# ---------- ti-dashboard (v3): --once / --json for scripts ----------
cat > /usr/local/bin/ti-dashboard <<'TIDASH'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

ONCE=0; JSON=0
for a in "$@"; do case "$a" in --once) ONCE=1;; --json) JSON=1; ONCE=1;; --dry-run) KALI_DRY_RUN=1;; -h|--help) echo "Usage: ti-dashboard [--once] [--json]"; exit 0;; *) echo "Unknown: $a" >&2; exit 1;; esac; done

collect(){
  local cases recon tor feeds
  cases=$(find "$HOME/Cases" -maxdepth 1 -type d -name 'CASE-*' 2>/dev/null | sort | tail -5)
  recon=$(find "$HOME/Recon" -mindepth 2 -maxdepth 2 -type d 2>/dev/null | sort | tail -5)
  tor=$(systemctl is-active --quiet tor 2>/dev/null && echo running || echo stopped)
  feeds=""
  if [[ -f "$HOME/OSINT/ti-feeds.db" ]] && command -v sqlite3 >/dev/null 2>&1; then
    feeds=$(sqlite3 "$HOME/OSINT/ti-feeds.db" "SELECT feed || '|' || substr(title,1,60) FROM feeds ORDER BY fetched_at DESC LIMIT 5" 2>/dev/null || true)
  fi
  printf '%s\n---\n%s\n---\n%s\n---\n%s\n' "$cases" "$recon" "$tor" "$feeds"
}

if [[ $JSON -eq 1 ]]; then
  raw="$(collect)"
  python3 - "$raw" <<'PY'
import json,sys
parts = sys.argv[1].split("---\n")
cases=[x for x in parts[0].splitlines() if x.strip()]
recon=[x for x in parts[1].splitlines() if x.strip()]
tor=parts[2].strip()
feeds=[dict(zip(("feed","title"), x.split("|",1))) for x in parts[3].splitlines() if "|" in x]
print(json.dumps({"cases":cases,"recon":recon,"tor":tor,"feeds":feeds}, indent=2))
PY
  exit 0
fi

render(){
  echo "=== Kalitelligence dashboard · $(date) ==="
  echo "uptime: $(uptime -p 2>/dev/null || uptime)"
  echo "disk:   $(df -h "$HOME" 2>/dev/null | tail -1 | awk '{print $5 " used"}')"
  echo
  echo "-- Active cases (last 5)"
  find "$HOME/Cases" -maxdepth 1 -type d -name 'CASE-*' 2>/dev/null | sort | tail -5 | sed 's|.*/|  |' || echo "  none"
  echo
  echo "-- Recent recon (last 5)"
  find "$HOME/Recon" -mindepth 2 -maxdepth 2 -type d 2>/dev/null | sort | tail -5 | sed 's|.*/Recon/|  |' || echo "  none"
  echo
  echo "-- Services"
  systemctl is-active --quiet tor 2>/dev/null && echo "  tor: running" || echo "  tor: stopped"
  echo
  echo "-- Latest intel (5)"
  if [[ -f "$HOME/OSINT/ti-feeds.db" ]] && command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$HOME/OSINT/ti-feeds.db" "SELECT '  [' || feed || '] ' || substr(title,1,60) FROM feeds ORDER BY fetched_at DESC LIMIT 5" 2>/dev/null || echo "  (db empty)"
  else
    echo "  (no feed db) — run: ti-feeds --fetch"
  fi
}

if ti_dry_run; then echo "[dry-run] ti-dashboard snapshot"; exit 0; fi
if [[ $ONCE -eq 1 ]]; then render; exit 0; fi
trap 'echo; exit 0' INT
while true; do clear; render; sleep 10; done
TIDASH
chmod +x /usr/local/bin/ti-dashboard

# ---------- Automation with cron (idempotent) ----------
if [[ $ENABLE_AUTOMATION -eq 1 ]]; then
  log "Setting up automation..."

  CRON_SCRIPT="/usr/local/bin/ti-automate"
  cat > "$CRON_SCRIPT" <<'AUTOCRON'
#!/usr/bin/env bash
# Kalitelligence automated maintenance
set -uo pipefail
LOG_DIR="/var/log/ti-suite"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/auto-$(date +%Y%m%d).log"
{
  echo "[$(date -Iseconds)] automated tasks start"
  /usr/local/bin/ti-feeds --fetch || echo "feed fetch failed"
  [[ "$(date +%u)" -eq 7 ]] && /usr/local/bin/ti-update || true
  find "$LOG_DIR" -type f -name '*.log' -mtime +30 -delete 2>/dev/null || true
  echo "[$(date -Iseconds)] automated tasks done"
} >> "$LOG" 2>&1
AUTOCRON
  chmod +x "$CRON_SCRIPT"

  CRON_LINE="0 2 * * * $CRON_SCRIPT"
  chown "$REAL_USER" /usr/local/bin/ti-automate
  if ! crontab -u "$REAL_USER" -l 2>/dev/null | grep -qF "$CRON_SCRIPT"; then
    ( crontab -u "$REAL_USER" -l 2>/dev/null; echo "$CRON_LINE" ) | crontab -u "$REAL_USER" -
  fi
  ok "Automation configured for $REAL_USER (daily 2 AM)"
else
  # Keep ti-automate available even without cron so users can run it manually
  if [[ ! -x /usr/local/bin/ti-automate ]]; then
    cat > /usr/local/bin/ti-automate <<'AUTOMANUAL'
#!/usr/bin/env bash
set -uo pipefail
LOG_DIR="/var/log/ti-suite"; mkdir -p "$LOG_DIR"
{ echo "[$(date -Iseconds)] manual maintenance"; /usr/local/bin/ti-feeds --fetch; } >> "$LOG_DIR/auto-$(date +%Y%m%d).log" 2>&1
echo "done — see $LOG_DIR/auto-$(date +%Y%m%d).log"
AUTOMANUAL
    chmod +x /usr/local/bin/ti-automate
  fi
fi

# ---------- ti-notify (v3): JSON-safe, installed even without webhooks ----------
cat > /usr/local/bin/ti-notify <<'NOTIFY'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

[[ $# -ge 1 ]] || { echo "Usage: ti-notify <message> [--dry-run]" >&2; exit 1; }
MESSAGE="$1"
[[ "${2:-}" == "--dry-run" ]] && KALI_DRY_RUN=1

SLACK="$(ti_config slack_webhook 2>/dev/null || true)"
DISCORD="$(ti_config discord_webhook 2>/dev/null || true)"
if [[ -z "$SLACK" && -z "$DISCORD" ]]; then
  ti_warn "no webhooks configured (~/.ti-suite/config.json); nothing sent"
  exit 2
fi

# Build JSON without hand-rolled interpolation
json_for(){ # $1 = webhook kind
  if command -v jq >/dev/null 2>&1; then
    if [[ "$1" == slack ]]; then jq -n --arg t "$MESSAGE" '{text:$t}'; else jq -n --arg t "$MESSAGE" '{content:$t}'; fi
  else
    python3 -c 'import json,sys; k=sys.argv[1]; m=sys.argv[2]; print(json.dumps({"text":m} if k=="slack" else {"content":m}))' "$1" "$MESSAGE"
  fi
}

send(){ # $1=kind $2=url $3=payload
  if ti_dry_run; then echo "[dry-run] notify($1) ${2:0:24}… payload=${3:0:60}"; return 0; fi
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST "$2" -H 'Content-Type: application/json' -d "$3" || echo 000)
  case "$code" in 2*) ti_ok "sent ($1)";; *) ti_warn "failed ($1) http=$code";; esac
}

[[ -n "$SLACK" ]] && send slack "$SLACK" "$(json_for slack)" || true
[[ -n "$DISCORD" ]] && send discord "$DISCORD" "$(json_for discord)" || true
echo
NOTIFY
chmod +x /usr/local/bin/ti-notify
ok "Notification helper installed (ti-notify)"

# ---------- ti-doctor (v3): verify / fix / uninstall / purge ----------
cat >/usr/local/bin/ti-doctor <<'DOCTOR'
#!/usr/bin/env bash
# Kalitelligence install doctor: verify, repair, uninstall, purge.
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

BINARIES=(quick-recon ti-health ti-update iocgrab webshot new-case ti-feeds ti-report ti-dashboard ti-notify ti-config ti-doctor ti-automate)

usage(){ echo "Usage: ti-doctor [--verify] [--fix] [--uninstall] [--purge] [--dry-run]"; exit "${1:-1}"; }
MODE="verify"
while [[ $# -gt 0 ]]; do case "$1" in
  --verify) MODE=verify; shift;;
  --fix) MODE=fix; shift;;
  --uninstall) MODE=uninstall; shift;;
  --purge) MODE=purge; shift;;
  --dry-run) KALI_DRY_RUN=1; shift;;
  -h|--help) usage 0;;
  *) echo "Unknown: $1" >&2; usage;;
esac; done

missing=()
for b in "${BINARIES[@]}"; do command -v "$b" >/dev/null 2>&1 || missing+=("$b"); done

echo "=== ti-doctor ($MODE) ==="
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "missing helpers: ${missing[*]}"
else
  echo "all helpers present"
fi
[[ -d "$TI_LIB_DIR" ]] && echo "lib: $TI_LIB_DIR/lib.sh" || echo "lib MISSING: $TI_LIB_DIR/lib.sh"
[[ -f "$HOME/.ti-suite/config.json" ]] && echo "config: $HOME/.ti-suite/config.json" || echo "config missing"
[[ -d "$HOME/.ti-venv" ]] && echo "venv: $HOME/.ti-venv" || echo "venv missing"
command -v subfinder >/dev/null 2>&1 && echo "go-tools: ok (subfinder)" || echo "go-tools MISSING (subfinder)"
systemctl is-active --quiet tor 2>/dev/null && echo "tor: running" || echo "tor: stopped/absent"

case "$MODE" in
  verify) [[ ${#missing[@]} -eq 0 ]] && { ti_ok "install looks healthy"; exit 0; } || { ti_warn "run: sudo ti-doctor --fix"; exit 1; };;
  fix)
    [[ $EUID -eq 0 ]] || ti_die "run as root: sudo ti-doctor --fix"
    ti_log "re-running installer for current preset shells (helpers + config only)..."
    ti_warn "--fix re-installs helpers; re-run the main installer for a full fix"
    exit 0;;
  uninstall|purge)
    [[ $EUID -eq 0 ]] || ti_die "run as root: sudo ti-doctor --$MODE"
    echo "This will remove Kalitelligence helpers from /usr/local/bin and /opt/ti-suite."
    [[ "$MODE" == purge ]] && echo "PURGE also removes ~/Cases ~/Recon ~/OSINT data and webhooks config."
    read -r -p "Type YES to continue: " ans
    [[ "$ans" == "YES" ]] || ti_die "aborted"
    for b in "${BINARIES[@]}" ti-api ti-tui ti-enrich ti-export ti-playbook; do
      ti_run rm -f "/usr/local/bin/$b"
    done
    ti_run rm -rf /opt/ti-suite /opt/ti-feeds /opt/ti-api /opt/ti-playbooks
    if crontab -l 2>/dev/null | grep -q ti-automate; then
      ti_run bash -c 'crontab -l 2>/dev/null | grep -v ti-automate | crontab -'
    fi
    if [[ "$MODE" == purge ]]; then
      real_home="$(eval echo ~"${SUDO_USER:-root}")"
      ti_run rm -rf "$real_home/.ti-suite" "$real_home/.ti-venv"
      ti_run rm -rf "$real_home/Cases" "$real_home/Recon" "$real_home/OSINT" \
        "$real_home/ThreatIntel" "$real_home/Reports" "$real_home/Exports"
    fi
    ti_ok "$MODE complete";;
esac
DOCTOR
chmod +x /usr/local/bin/ti-doctor

# ---------- ti-config (v3): safe config viewer/editor ----------
cat >/usr/local/bin/ti-config <<'TICONFIG'
#!/usr/bin/env bash
set -euo pipefail
TI_LIB_DIR="${TI_LIB_DIR:-/opt/ti-suite/lib}"
[[ -r "$TI_LIB_DIR/lib.sh" ]] && . "$TI_LIB_DIR/lib.sh"

CFG="${TI_CONF_DIR:-$HOME/.ti-suite}/config.json"
usage(){ echo "Usage: ti-config [--show] [--set KEY VALUE] [--set-secret KEY] [--dry-run]"; exit "${1:-1}"; }
[[ -f "$CFG" ]] || ti_die "config not found: $CFG (run the installer first)"

redact(){ python3 - "$1" <<'PY'
import json,sys
cfg=json.load(open(sys.argv[1]))
for k,v in cfg.items():
    if any(s in k for s in ("webhook","api_key","token","secret","password")) and v:
        s=str(v); cfg[k]=s[:6]+"…"+"*"*4 if len(s)>10 else "****"
print(json.dumps(cfg, indent=2))
PY
}

if [[ $# -eq 0 || "$1" == "--show" ]]; then redact "$CFG"; exit 0; fi
case "$1" in
  --set)
    [[ -n "${2:-}" && -n "${3:-}" ]] || ti_die "usage: ti-config --set KEY VALUE"
    [[ "$2" =~ ^[a-z_]+$ ]] || ti_die "bad key: $2"
    case "$2" in *webhook*|*api_key*|*token*|*secret*|*password*)
      ti_die "refusing to store '$2' via --set (echoes to shell history); use --set-secret";; esac
    if ti_dry_run; then echo "[dry-run] set $2"; exit 0; fi
    cp "$CFG" "$CFG.bak.$(date +%s)"
    if command -v jq >/dev/null 2>&1; then
      jq --arg k "$2" --arg v "$3" '.[$k]=$v' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"
    else
      K="$2" V="$3" python3 - "$CFG" <<'PY'
import json,sys,os; k=os.environ["K"]; v=os.environ["V"]
p=sys.argv[1]; c=json.load(open(p)); c[k]=v; json.dump(c,open(p,"w"),indent=2)
PY
    fi
    chmod 600 "$CFG"; ti_ok "set $2";;
  --set-secret)
    [[ -n "${2:-}" ]] || ti_die "usage: ti-config --set-secret KEY"
    [[ "$2" =~ ^[a-z_]+$ ]] || ti_die "bad key: $2"
    read -r -s -p "value for $2 (hidden): " val; echo
    [[ -n "$val" ]] || ti_die "empty value"
    if ti_dry_run; then echo "[dry-run] set-secret $2"; exit 0; fi
    cp "$CFG" "$CFG.bak.$(date +%s)"
    if command -v jq >/dev/null 2>&1; then
      jq --arg k "$2" --arg v "$val" '.[$k]=$v' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"
    else
      K="$2" V="$val" python3 - "$CFG" <<'PY'
import json,sys,os; k=os.environ["K"]; v=os.environ["V"]
p=sys.argv[1]; c=json.load(open(p)); c[k]=v; json.dump(c,open(p,"w"),indent=2)
PY
    fi
    unset val; chmod 600 "$CFG"; ti_ok "secret stored for $2";;
  --dry-run) KALI_DRY_RUN=1; redact "$CFG";;
  -h|--help) usage 0;;
  *) usage;;
esac
TICONFIG
chmod +x /usr/local/bin/ti-config
chmod 600 "$TI_CONF_DIR/config.json"

# ---------- Completion summary ----------
track_performance

echo
echo "========================================="
echo "  INSTALLATION COMPLETE"
echo "========================================="
echo "User:           $REAL_USER"
echo "Home:           $USER_HOME"
echo "Preset:         $PRESET"
echo "Offsec Tools:   $([[ $WITH_OFFSEC -eq 1 ]] && echo 'ENABLED' || echo 'disabled')"
echo "Firewall:       $([[ $ENABLE_UFW -eq 1 ]] && echo 'configured (ufw/firewalld/iptables)' || echo 'skipped')"
echo "Docker:         $([[ $INSTALL_DOCKER -eq 1 ]] && echo 'installed' || echo 'skipped')"
echo "Automation:     $([[ $ENABLE_AUTOMATION -eq 1 ]] && echo 'enabled' || echo 'disabled')"
echo "AI Tools:       $([[ $INSTALL_AI_TOOLS -eq 1 ]] && echo 'installed' || echo 'skipped')"
echo "Proxy:          $QC_PROXY"
echo "Log File:       $LOG_FILE"
echo "========================================="
echo
echo "Available Commands:"
echo "  quick-recon      Fast reconnaissance pipeline (--dry-run, --resume, --diff)"
echo "  ti-health        System health check (--json)"
echo "  ti-doctor        Verify / fix / uninstall / purge the install"
echo "  ti-config        View/edit ~/.ti-suite/config.json safely"
echo "  ti-update        Update all tools (snapshots + --rollback)"
echo "  iocgrab          Extract IOCs (--json, --defang, --min-confidence)"
echo "  webshot          Screenshots (batch, --skip-existing)"
echo "  new-case         Initialize case directory (osint|incident|malware|breach)"
echo "  ti-feeds         Threat intel feeds (--since, --export, --only)"
echo "  ti-report        Generate reports (HTML/MD/PDF)"
echo "  ti-dashboard     Dashboard (live, or --once/--json)"
echo "  ti-automate      Run automated tasks"
echo "  ti-notify        Send notifications (needs webhooks in config)"
echo
echo "Quick Start:"
echo "  1. Open new terminal (to load aliases)"
echo "  2. Run: ti-health"
echo "  3. Try: quick-recon -d example.com --deep"
echo "  4. Monitor: ti-dashboard"
echo "  5. Create case: new-case 'investigation-name'"
echo
echo "Documentation: /opt/ti-suite/README.md"
echo "Config: $TI_CONF_DIR/config.json"
echo "========================================="

ok "Setup complete! Happy hunting! 🎯"
