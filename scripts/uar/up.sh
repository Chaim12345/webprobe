#!/usr/bin/env bash
# Start a private X display + D-Bus session + AT-SPI, then launch WebProbe with
# the MCP automation endpoint (opt-in feature `mcp`: the binary must be built
# with `cargo build --features mcp`) so an agent can drive the UI.
#
#   scripts/uar/up.sh [WEBPROBE_TAB=proxy ...]
#   UAR_BACKEND=wayland scripts/uar/up.sh    # headless Wayland (weston) instead of Xvfb:
#                                            # the app takes its GPU path (d3d12 on WSL), as on
#                                            # a user's desktop, without opening on that desktop.
#                                            # Drive it through the MCP tools; xdotool does not apply.
#   source /tmp/uar/env   # to reuse DISPLAY / DBUS_SESSION_BUS_ADDRESS
#   scripts/uar/down.sh
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DISP="${UAR_DISPLAY:-:99}"
SCREEN="${UAR_SCREEN:-1600x1000x24}"
STATE=/tmp/uar
mkdir -p "$STATE"
BACKEND="${UAR_BACKEND:-x11}"
# Never the user's own desktop: with WSLg's WAYLAND_DISPLAY inherited, winit
# would open the window there instead of on the private display (#1681).
unset WAYLAND_DISPLAY WAYLAND_SOCKET
# A socket of this run's own: the default one may belong to another instance.
export EGUI_MCP_SOCKET="${EGUI_MCP_SOCKET:-$STATE/egui-mcp.sock}"

if [ "$BACKEND" = wayland ]; then
  # A private, headless Wayland compositor. Its own runtime directory keeps
  # its socket apart from the desktop's.
  command -v weston >/dev/null || { echo "UAR_BACKEND=wayland needs weston (apt-get install weston)" >&2; exit 1; }
  WL_DIR="$STATE/wl"
  mkdir -p "$WL_DIR" && chmod 700 "$WL_DIR"
  export XDG_RUNTIME_DIR="$WL_DIR"
  if [ ! -S "$WL_DIR/uar" ] || ! pgrep -f "weston --backend=headless.*--socket=uar" >/dev/null; then
    rm -f "$WL_DIR/uar" "$WL_DIR/uar.lock"
    w="${SCREEN%%x*}"; rest="${SCREEN#*x}"; h="${rest%%x*}"
    (setsid weston --backend=headless --renderer=pixman --socket=uar --width="$w" --height="$h" \
       --idle-time=0 >"$STATE/weston.log" 2>&1 </dev/null &)
    for _ in $(seq 1 40); do [ -S "$WL_DIR/uar" ] && break; sleep 0.25; done
  fi
  [ -S "$WL_DIR/uar" ] || { echo "weston did not start: $STATE/weston.log" >&2; exit 1; }
  unset DISPLAY
  export WAYLAND_DISPLAY=uar
else
  export DISPLAY="$DISP"
  if ! xdpyinfo >/dev/null 2>&1; then
    (Xvfb "$DISP" -screen 0 "$SCREEN" -nolisten tcp -ac +extension GLX +extension XTEST \
       +extension RANDR +render -noreset >"$STATE/xvfb.log" 2>&1 &)
    for _ in $(seq 1 40); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.25; done
  fi
  xdpyinfo >/dev/null 2>&1 || { echo "Xvfb $DISP failed: $STATE/xvfb.log" >&2; exit 1; }
fi

# One D-Bus session for the app and every later mcp.py call.
if [ ! -s "$STATE/dbus.addr" ] || ! DBUS_SESSION_BUS_ADDRESS="$(cat "$STATE/dbus.addr")" \
     dbus-send --session --dest=org.freedesktop.DBus --type=method_call --print-reply \
     /org/freedesktop/DBus org.freedesktop.DBus.ListNames >/dev/null 2>&1; then
  rm -f "$STATE/dbus.addr"
  dbus-daemon --session --fork --print-address=1 --print-pid=1 >"$STATE/dbus.out" 2>&1
  head -1 "$STATE/dbus.out" >"$STATE/dbus.addr"
  sed -n 2p "$STATE/dbus.out" >"$STATE/dbus.pid"
fi
export DBUS_SESSION_BUS_ADDRESS="$(cat "$STATE/dbus.addr")"
export NO_AT_BRIDGE=0
export GTK_A11Y=1

# Accessibility bus (AT-SPI) is D-Bus activated; warm it up so the first
# MCP query does not time out.
(timeout 20 dbus-send --session --dest=org.a11y.Bus --type=method_call --print-reply \
   /org/a11y/bus org.a11y.Bus.GetAddress >/dev/null 2>&1 &)

if [ "$BACKEND" != wayland ] && ! xprop -root _NET_SUPPORTING_WM_CHECK 2>/dev/null | grep -q 'window id'; then
  (openbox >"$STATE/openbox.log" 2>&1 &)
  sleep 0.7
fi

# Deterministic origin server the seeded traffic and later Repeater sends hit.
if ! curl -s -o /dev/null --max-time 2 http://127.0.0.1:8008/; then
  nohup python3 "$ROOT/scripts/uar/backend.py" 8008 >"$STATE/backend.log" 2>&1 &
  echo $! >"$STATE/backend.pid"
  for _ in $(seq 1 40); do
    curl -s -o /dev/null --max-time 1 http://127.0.0.1:8008/ && break
    sleep 0.25
  done
fi

BIN="${UAR_BIN:-$ROOT/app/target/debug/webprobe}"
[ -x "$BIN" ] || { echo "missing $BIN (the socket is opt-in: cargo build --features mcp)" >&2; exit 1; }

# Scripted runs: no autosave, no recovery prompt, fixed proxy ports. On X11 the
# software renderer is asked for; on Wayland the app picks its own (the GPU).
GL_ENV=""
[ "$BACKEND" = wayland ] || GL_ENV="WEBPROBE_GL=${WEBPROBE_GL:-soft}"
pkill -f "$BIN" 2>/dev/null || true
sleep 0.3
env WEBPROBE_NO_AUTOSAVE=1 WEBPROBE_TEMP_PROJECT=1 WEBPROBE_NO_START_SCREEN=1 \
    WEBPROBE_NO_EXTENSIONS=1 WEBPROBE_PORT=6566 WEBPROBE_COLLAB_PORT=6567 \
    ${GL_ENV:+"$GL_ENV"} "$@" \
    "$BIN" >"$STATE/app.log" 2>&1 &
echo $! >"$STATE/app.pid"

# A debug build takes its time to map the window: up to 90 s.
rm -f "$STATE/wid"
if [ "$BACKEND" = wayland ]; then
  # No window ids on Wayland: the automation socket answering is the sign.
  for _ in $(seq 1 360); do
    [ -S "$EGUI_MCP_SOCKET" ] && { echo wayland >"$STATE/wid"; break; }
    kill -0 "$(cat "$STATE/app.pid")" 2>/dev/null || break
    sleep 0.25
  done
  sleep 2
else
  for _ in $(seq 1 360); do
    wid=$(xdotool search --onlyvisible --name '^WebProbe$' 2>/dev/null | head -1)
    [ -n "${wid:-}" ] && { echo "$wid" >"$STATE/wid"; break; }
    kill -0 "$(cat "$STATE/app.pid")" 2>/dev/null || break
    sleep 0.25
  done
fi
[ -s "$STATE/wid" ] || { echo "window did not map; see $STATE/app.log" >&2; tail -20 "$STATE/app.log" >&2; exit 1; }

cat >"$STATE/env" <<EOF
$( [ "$BACKEND" = wayland ] && printf "unset DISPLAY\nexport XDG_RUNTIME_DIR='%s'\nexport WAYLAND_DISPLAY=uar" "$XDG_RUNTIME_DIR" || printf "export DISPLAY=%s" "$DISPLAY" )
export DBUS_SESSION_BUS_ADDRESS='$DBUS_SESSION_BUS_ADDRESS'
export EGUI_MCP_APP_NAME=WebProbe
export EGUI_MCP_SOCKET='$EGUI_MCP_SOCKET'
export NO_AT_BRIDGE=0
EOF
echo "up: backend=$BACKEND display=${DISPLAY:-$WAYLAND_DISPLAY} wid=$(cat "$STATE/wid") env=$STATE/env"
