#!/usr/bin/env bash
# Clean-install check: installs the package into a fresh virtual environment
# and exercises it from an empty folder with an empty home, the way a new user
# would meet it. Nothing outside a temporary folder is touched.
#
#   scripts/verify_install.sh <wheel-or-project-folder> [sample.pcap] [python]
#
# Prints INSTALL OK, or the step that failed (exit 1).
set -u

TARGET="${1:?usage: verify_install.sh <wheel-or-project-folder> [sample.pcap] [python]}"
SAMPLE="${2:-}"
PYTHON="${3:-python3}"

TARGET="$(realpath "$TARGET")"
[ -n "$SAMPLE" ] && SAMPLE="$(realpath "$SAMPLE")"

WORK="$(mktemp -d)"
GUI_PID=""
cleanup() { [ -n "$GUI_PID" ] && kill "$GUI_PID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

fail() { echo "INSTALL FAILED at: $1"; [ -f "$WORK/last.log" ] && tail -n 15 "$WORK/last.log"; exit 1; }
step() { echo "== $1"; }

step "create a virtual environment with $("$PYTHON" --version 2>&1)"
"$PYTHON" -m venv "$WORK/venv" >"$WORK/last.log" 2>&1 || fail "venv"

step "install $TARGET"
"$WORK/venv/bin/pip" install --quiet "$TARGET" >"$WORK/last.log" 2>&1 || fail "pip install"

# From here on: an empty home and an empty current folder, no override.
export HOME="$WORK/home"
mkdir -p "$HOME" "$WORK/empty"
unset CHANGELING_HOME XDG_DATA_HOME XDG_CONFIG_HOME
cd "$WORK/empty" || fail "cd"
APP="$WORK/venv/bin/changeling"

step "changeling --help"
"$APP" --help >"$WORK/last.log" 2>&1 || fail "--help"

step "changeling setup"
"$APP" setup >"$WORK/last.log" 2>&1 || fail "setup"
grep -q "\[ok\] Python" "$WORK/last.log" || fail "setup output"
grep -q "$HOME/.local/share/changeling" "$WORK/last.log" || fail "setup does not report the per-user data folder"
sed 's/^/   /' "$WORK/last.log"

step "changeling demo (expects TP=12 FP=0 TN=8 FN=0)"
"$APP" demo >"$WORK/last.log" 2>&1 || fail "demo"
grep -q "TP=12 FP=0 TN=8 FN=0" "$WORK/last.log" || fail "demo metrics"
[ ! -e "$HOME/.local/share/changeling/results.db" ] || fail "demo must not store into the results database"

if [ -n "$SAMPLE" ]; then
  step "changeling analyze $(basename "$SAMPLE") (stores into the per-user database)"
  "$APP" analyze "$SAMPLE" >"$WORK/last.log" 2>&1 || fail "analyze"
  [ -f "$HOME/.local/share/changeling/results.db" ] || fail "results.db was not created in the per-user folder"
  [ -f "$HOME/.config/changeling/config.yaml" ] || fail "config.yaml was not created in the per-user folder"
  "$APP" db-summary >"$WORK/last.log" 2>&1 || fail "db-summary"
  grep -q "1 runs\?" "$WORK/last.log" || fail "db-summary does not show the stored run"
fi

step "changeling gui (static files and API served from the installed package)"
PORT="$("$WORK/venv/bin/python" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
"$APP" gui --no-browser --port "$PORT" >"$WORK/gui.log" 2>&1 &
GUI_PID=$!
fetch() {  # fetch <path> [header]; prints the HTTP status
  "$WORK/venv/bin/python" - "$PORT" "$@" <<'PY'
import sys, urllib.request, urllib.error
port, path, *header = sys.argv[1:]
request = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
if header:
    name, value = header[0].split(":", 1)
    request.add_header(name, value.strip())
try:
    print(urllib.request.urlopen(request, timeout=5).status)
except urllib.error.HTTPError as error:
    print(error.code)
except Exception as error:
    print(f"error: {error}")
PY
}
for _ in $(seq 1 40); do [ "$(fetch /)" = "200" ] && break; sleep 0.25; done
cp "$WORK/gui.log" "$WORK/last.log"
[ "$(fetch /)" = "200" ] || fail "gui: /"
[ "$(fetch /static/theme.css)" = "200" ] || fail "gui: /static/theme.css"
[ "$(fetch /static/js/app.js)" = "200" ] || fail "gui: /static/js/app.js"
[ "$(fetch /api/runs "X-Requested-With: dashboard")" = "200" ] || fail "gui: /api/runs"
[ "$(fetch /api/config "X-Requested-With: dashboard")" = "200" ] || fail "gui: /api/config"
kill "$GUI_PID" 2>/dev/null; GUI_PID=""

echo "INSTALL OK"
