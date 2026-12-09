#!/usr/bin/env bash
# #634: run the BApp harness (verify.py) with no repo credentials in reach.
# /root and /home are empty tmpfs (no gh token, SSH keys or agent
# credentials), the environment is cleared, and the network namespace has
# loopback only, so a third-party jar can reach the planted targets and
# nothing else. Xvfb runs inside the sandbox (an abstract X socket outside
# the network namespace is unreachable).
#
# Usage: qa/bapps/run-sandboxed.sh RESULTS_DIR [bapp ...]
# Overrides (defaults in brackets):
#   BAPP_BIN       app built with --features mcp [$CARGO_TARGET_DIR/debug/webprobe]
#   BAPP_MCP       egui-mcp-server binary [$CARGO_TARGET_DIR/release/egui-mcp-server]
#   BAPP_DIR       directory of the pinned jars [/tmp/bapp-run/jars]
#   BAPP_JAVA      JDK with javac (the Montoya bridge compiles at start)
#   BAPP_BURP_JAR  Burp jar for the Montoya API classes [/opt/BurpSuite/burpsuite.jar]
#   BAPP_STATE     writable HOME and XDG_RUNTIME_DIR root [/tmp/bapp-run]
#   BAPP_DISPLAY   X display number inside the sandbox [93]
set -u
RESULTS="$1"; shift
WT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-$WT/app/target}"
BIN="${BAPP_BIN:-$TARGET/debug/webprobe}"
MCP="${BAPP_MCP:-$TARGET/release/egui-mcp-server}"
JAVA="${BAPP_JAVA:-$(command -v java)}"
BURP="${BAPP_BURP_JAR:-/opt/BurpSuite/burpsuite.jar}"
STATE="${BAPP_STATE:-/tmp/bapp-run}"
DNUM="${BAPP_DISPLAY:-93}"
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
mkdir -p "$STATE/xdg" && chmod 700 "$STATE/xdg"
# A fresh HOME per run: the app keeps its project there, and history rows
# from an earlier run point at plant ports that are gone.
HOME_DIR="$(mktemp -d "$STATE/home.XXXXXX")"
trap 'rm -rf "$HOME_DIR"' EXIT
EXTRA=()
[ -d "$CARGO_BIN" ] && EXTRA+=(--ro-bind "$CARGO_BIN" "$CARGO_BIN")
bwrap --dev-bind / / \
  --tmpfs /root --tmpfs /home \
  --bind "$WT" "$WT" \
  --ro-bind "$(dirname "$BIN")" "$(dirname "$BIN")" \
  --ro-bind "$MCP" "$MCP" \
  --ro-bind "$BURP" "$BURP" \
  "${EXTRA[@]}" \
  --unshare-net --die-with-parent --chdir "$WT" \
  /usr/bin/env -i \
    PATH="$CARGO_BIN:/usr/local/bin:/usr/bin:/bin" \
    HOME="$HOME_DIR" LANG=C.UTF-8 \
    QA_BIN="$BIN" QA_DISPLAY=":$DNUM" \
    EGUI_MCP_SERVER="$MCP" XDG_RUNTIME_DIR="$STATE/xdg" \
    BAPP_DIR="${BAPP_DIR:-$STATE/jars}" BAPP_RESULTS="$RESULTS" \
    WEBPROBE_JAVA="$JAVA" WEBPROBE_BURP_JAR="$BURP" DNUM="$DNUM" STATE="$STATE" \
    bash -c 'Xvfb ":$DNUM" -screen 0 1920x1080x24 -nolisten tcp +extension XTEST +extension RANDR -noreset >"$STATE/xvfb.log" 2>&1 &
      x=$!; for _ in $(seq 1 20); do DISPLAY=":$DNUM" xdpyinfo >/dev/null 2>&1 && break; sleep 0.5; done
      python3 -I qa/bapps/verify.py "$@"; rc=$?; kill $x 2>/dev/null; exit $rc' _ "$@"
