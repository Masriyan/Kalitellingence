#!/usr/bin/env bash
# verify-local.sh — static + mocked dry-run verification for Kalitelligence v3.
# Safe on ANY distro, no root, no host mutation, no network.
# Exit nonzero on first failure.
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export PATH="$HOME/.local/bin:/usr/bin:/bin"

pass=0
step() { printf '== %s\n' "$*"; }
ok()   { pass=$((pass+1)); printf '[PASS] %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

step "1/6 bash syntax (both installers)"
bash -n "$REPO/kalitelligence.sh" || fail "kalitelligence.sh syntax"
bash -n "$REPO/kalitelligence-v3-features.sh" || fail "v3 syntax"
ok "bash -n clean"

step "2/6 shellcheck (errors only)"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S error "$REPO/kalitelligence.sh" || fail "shellcheck core"
  shellcheck -S error "$REPO/kalitelligence-v3-features.sh" || fail "shellcheck v3"
  ok "shellcheck errors: none"
else
  echo "[SKIP] shellcheck not installed"
fi

step "3/6 extract embedded Python + compile"
python3 - "$REPO" "$TMP" <<'PYEOF' || exit 1
import sys
repo, tmp = sys.argv[1], sys.argv[2]
core = open(f"{repo}/kalitelligence.sh").read()
v3 = open(f"{repo}/kalitelligence-v3-features.sh").read()
def grab(src, start, end):
    i = src.index(start) + len(start)
    j = src.index("\n" + end, i)
    return src[i:j].lstrip("\n")
blocks = [
    (core, "/opt/ti-feeds/ti-feeds.py <<'TIFEEDS'", "TIFEEDS", "core-feeds.py"),
    (core, "/usr/local/bin/iocgrab <<'IOCGRAB'", "IOCGRAB", "core-iocgrab.py"),
    (v3, "/opt/ti-api/main.py <<'APICODE'", "APICODE", "v3-api.py"),
    (v3, "/usr/local/bin/ti-enrich <<'ENRICHCODE'", "ENRICHCODE", "v3-enrich.py"),
    (v3, "/usr/local/bin/ti-export <<'EXPORTCODE'", "EXPORTCODE", "v3-export.py"),
]
for src, s, e, name in blocks:
    open(f"{tmp}/{name}", "w").write(grab(src, s, e))
print("extracted", len(blocks))
PYEOF
python3 -m py_compile "$TMP"/core-*.py "$TMP"/v3-*.py || fail "py_compile"
ok "embedded python compiles"

step "4/6 iocgrab counts / defang / confidence"
cat > "$TMP/sample.txt" <<'EOF'
admin@example.com CVE-2024-1234 10.0.0.5 10.0.0.5
http://evil.com/x hxxp://defanged[.]example[.]org/y
d41d8cd98f00b204e9800998ecf8427e d41d8cd98f00b204e9800998ecf8427e
localhost example.com
EOF
python3 "$TMP/core-iocgrab.py" "$TMP/sample.txt" -o "$TMP/iocs.csv" >/dev/null || fail "iocgrab run"
grep -q "ipv4,10.0.0.5,2,75" "$TMP/iocs.csv" || fail "iocgrab counts ipv4"
grep -q "md5,d41d8cd98f00b204e9800998ecf8427e,2,99" "$TMP/iocs.csv" || fail "iocgrab counts md5"
python3 "$TMP/core-iocgrab.py" "$TMP/sample.txt" --defang -j | grep -q "defanged.example.org" || fail "iocgrab defang"
! grep -q "localhost" "$TMP/iocs.csv" || fail "iocgrab benign filter"
ok "iocgrab counts/defang/confidence"

step "5/6 feeds migrate + search + export, export STIX bundle, enrich dry-run"
python3 - "$TMP" <<'PYEOF' || exit 1
import sqlite3, sys
tmp = sys.argv[1]
con = sqlite3.connect(f"{tmp}/feeds.db")
con.execute("CREATE TABLE feeds (id INTEGER PRIMARY KEY, feed TEXT, guid TEXT UNIQUE, title TEXT, link TEXT, published TEXT, summary TEXT, tags TEXT, fetched_at INTEGER, hash TEXT)")
con.execute("INSERT INTO feeds (feed,guid,title,link,published,summary,tags,fetched_at,hash) VALUES ('X','g1','ransomware hits hospitals','http://x','2024-05-01','ransomware','',1714521600,'h')")
con.commit()
PYEOF
HOME="$TMP" KALI_DRY_RUN=0 python3 "$TMP/core-feeds.py" --list -n 5 --json 2>/dev/null | grep -q "db" && fail "feeds honors HOME (expected missing db)"
mkdir -p "$TMP/OSINT" && cp "$TMP/feeds.db" "$TMP/OSINT/ti-feeds.db"
HOME="$TMP" python3 "$TMP/core-feeds.py" --search ransomware --json | grep -q "ransomware hits" || fail "feeds search"
HOME="$TMP" python3 "$TMP/core-feeds.py" --since 2026-01-01 --list | grep -q "ransomware" && fail "feeds --since filter"
HOME="$TMP" python3 "$TMP/core-feeds.py" --export json -o "$TMP/feeds.json" >/dev/null || fail "feeds export"
python3 -c "import sqlite3; v=sqlite3.connect('$TMP/OSINT/ti-feeds.db').execute('PRAGMA user_version').fetchone()[0]; assert v==2, v" || fail "feeds schema v2"
# STIX: seed IOC rows, export, validate shape
python3 - "$TMP" <<'PYEOF' || exit 1
import csv
from pathlib import Path
p = Path(f"{__import__('sys').argv[1]}/OSINT"); p.mkdir(exist_ok=True)
with open(p / "iocs-seed.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["type", "value", "count", "confidence"])
    w.writerow(["ipv4", "1.2.3.4", 3, 80]); w.writerow(["sha256", "a" * 64, 1, 95])
PYEOF
HOME="$TMP" python3 "$TMP/v3-export.py" stix -o "$TMP/bundle.json" >/dev/null || fail "stix export"
python3 - "$TMP/bundle.json" <<'PYEOF' || exit 1
import json, sys
b = json.load(open(sys.argv[1]))
assert b["type"] == "bundle", "not a bundle"
objs = b["objects"]
assert any(o["type"] == "identity" for o in objs), "no identity"
inds = [o for o in objs if o["type"] == "indicator"]
assert inds, "no indicators"
for o in objs:
    assert o.get("spec_version") == "2.1", o
    assert o["id"].count("--") == 1, o
    if o["type"] == "indicator":
        assert o["pattern"].startswith("["), o
rels = [o for o in objs if o["type"] == "relationship"]
assert all(r["relationship_type"] == "indicates" for r in rels), "bad relationship"
print(f"stix ok: {len(objs)} objects")
PYEOF
HOME="$TMP" KALI_DRY_RUN=1 python3 "$TMP/v3-enrich.py" 1.2.3.4 -t ipv4 | grep -q '"vt_key": "<none>"' || fail "enrich dry-run"
ok "feeds + stix + enrich"

step "6/6 bash helpers: extract + syntax + dry-run matrix"
python3 - "$REPO" "$TMP" <<'PYEOF' || exit 1
import sys
repo, tmp = sys.argv[1], sys.argv[2]
src = open(f"{repo}/kalitelligence.sh").read()
def grab(start, end, name):
    i = src.index(start) + len(start)
    j = src.index("\n" + end, i)
    open(f"{tmp}/{name}", "w").write(src[i:j].lstrip("\n"))
for sm, em, name in [
    ('"$TI_LIB_DIR/lib.sh" <<\'TILIB\'', "TILIB", "h-lib"),
    ("/usr/local/bin/quick-recon <<'QUICKRECON'", "QUICKRECON", "h-quickrecon"),
    ("/usr/local/bin/ti-health <<'HEALTH'", "HEALTH", "h-tihealth"),
    ("/usr/local/bin/ti-report <<'TIREPORT'", "TIREPORT", "h-tireport"),
    ("/usr/local/bin/ti-dashboard <<'TIDASH'", "TIDASH", "h-tidashboard"),
    ("/usr/local/bin/ti-notify <<'NOTIFY'", "NOTIFY", "h-tinotify"),
    ("/usr/local/bin/ti-update <<'UPDATE'", "UPDATE", "h-tiupdate"),
    ("/usr/local/bin/new-case <<'NEWCASE'", "NEWCASE", "h-newcase"),
    ("/usr/local/bin/webshot <<'WEBSHOT'", "WEBSHOT", "h-webshot"),
    ("/usr/local/bin/ti-doctor <<'DOCTOR'", "DOCTOR", "h-tidoctor"),
    ("/usr/local/bin/ti-config <<'TICONFIG'", "TICONFIG", "h-ticonfig"),
]:
    grab(sm, em, name)
print("helpers extracted")
PYEOF
for f in "$TMP"/h-*; do bash -n "$f" || fail "syntax $f"; done
ok "helper syntax"
# stub PATH: fake every external binary so dry-runs never touch the host
mkdir -p "$TMP/stub" "$TMP/home/.ti-suite" "$TMP/home/Recon/example.com/R1"
for t in subfinder amass assetfinder naabu httpx nuclei chromium proxychains4 sqlite3; do
  printf '#!/usr/bin/env bash\necho "stub-%s"\n' "$t" > "$TMP/stub/$t"; chmod +x "$TMP/stub/$t"
done
export HOME="$TMP/home" TI_LIB_DIR="$TMP" PATH="$TMP/stub:/usr/bin:/bin"
cp "$TMP/h-lib" "$TMP/lib.sh"
sed -i "s#TI_LIB_DIR:-/opt/ti-suite/lib#TI_LIB_DIR:-$TMP#" "$TMP"/h-*
H="$TMP/home"
KALI_DRY_RUN=1 bash "$TMP/h-quickrecon" -d example.com --deep --screenshot | grep -q "plan complete for example.com" || fail "qr dry"
set +e
KALI_DRY_RUN=1 bash "$TMP/h-quickrecon" -d 'a;b' >"$TMP/out-qr-bad.log" 2>&1
rc=$?
set -e
grep -q "invalid domain" "$TMP/out-qr-bad.log" || fail "qr rejects bad domain (message)"
[ $rc -ne 0 ] || fail "qr bad domain rc=0 (want nonzero)"
KALI_DRY_RUN=1 bash "$TMP/h-tireport" "$H/Recon/example.com/R1" --format pdf | grep -q "format=pdf" || fail "report dry"
set +e
bash "$TMP/h-tinotify" "hello" >"$TMP/out-notify.log" 2>&1
rc=$?
set -e
grep -q "no webhooks" "$TMP/out-notify.log" || fail "notify no-config message"
[ $rc -eq 2 ] || fail "notify no-config rc=$rc (want 2)"
echo '{"slack_webhook":"https://hooks/x","discord_webhook":""}' > "$H/.ti-suite/config.json"
bash "$TMP/h-tinotify" "hi" --dry-run | grep -q "notify(slack)" || fail "notify dry"
KALI_DRY_RUN=1 bash "$TMP/h-webshot" https://example.com o.png | grep -q "dry-run" || fail "webshot dry"
KALI_DRY_RUN=1 bash "$TMP/h-newcase" "T C" --type incident | grep -q "type=incident" || fail "newcase dry"
set +e
bash "$TMP/h-newcase" x --type bogus >"$TMP/out-newcase.log" 2>&1
rc=$?
set -e
grep -q "must be osint" "$TMP/out-newcase.log" || fail "newcase bad type message"
[ $rc -ne 0 ] || fail "newcase bad type rc=0 (want nonzero)"
KALI_DRY_RUN=1 bash "$TMP/h-tiupdate" | grep -q "snapshot" || fail "update dry"
set +e
KALI_DRY_RUN=1 bash "$TMP/h-tidoctor" --verify >"$TMP/out-doctor.log" 2>&1
set -e
grep -q "missing helpers" "$TMP/out-doctor.log" || fail "doctor dry"
echo '{"slack_webhook":"https://hooks.slack.com/services/SECRET123","api_token":"ABCDEFGH12345678","preset":"full"}' > "$H/.ti-suite/config.json"
bash "$TMP/h-ticonfig" --show >"$TMP/out-config.log" 2>&1 || fail "ticonfig --show rc"
grep -q '"preset"' "$TMP/out-config.log" || fail "ticonfig shows config"
grep -q "SECRET123\|ABCDEFGH" "$TMP/out-config.log" && fail "ticonfig leaks secrets"
ok "config redaction"
ok "helper dry-run matrix"

printf '\nALL CHECKS PASSED (%s)\n' "$pass"
