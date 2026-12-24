# Paths, ports and process helpers for the Burp sitting. Sourced, not run.
# Everything it writes goes under $RV_ROOT (on disk; /tmp is RAM-backed).

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HERE=$REPO/qa/burp-2026-11-sitting
RV_ROOT=${RV_ROOT:-/var/tmp/rv-sitting}

JAVA=${JAVA:-/opt/BurpSuite/jre/bin/java}
BURP_JAR=${BURP_JAR:-/root/burp-re/in/2026.11.3/burpsuite_v2026.11.3.jar}
BURP_OLD_JAR=${BURP_OLD_JAR:-/opt/BurpSuite/burpsuite.jar}   # 2026.7.3, build 52685
API_JAR=${API_JAR:-/root/burp-re/tools/montoya-api-2026.7.jar}
TARGET_BIN=${TARGET_BIN:-/root/webprobe-parity/baseline-2026-12-07/demo-target}
PREFS=${PREFS:-/root/.java/.userPrefs/burp/prefs.xml}       # holds the licence

XDISPLAY=:143
PORT_RELAY=3011      # the seed URLs name this port, as in the earlier baselines
PORT_TARGET=3012
PORT_LOG=3031        # fixtures.py
PORT_PAIR=3021       # pair.py takes 3021 to 3026
PORT_API=6572        # Burp REST API
PORT_PROXY=6573      # Burp proxy listener (the default, 8080, must stay unused)

die() { echo "rv-sitting: $*" >&2; exit 1; }

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

need_free() {
  local p
  for p in "$@"; do ! port_open "$p" || die "port $p is already in use (see stop.sh)"; done
}

wait_port() {   # port seconds
  local i
  for ((i = 0; i < $2; i++)); do port_open "$1" && return 0; sleep 1; done
  die "nothing listens on port $1 after $2 s"
}

SPAWNED=()

# cleanup: stop what this script itself started (the display stays).
cleanup() {
  local p
  for p in "${SPAWNED[@]}"; do stop_one "$p"; done
}

# spawn NAME LOG COMMAND...: start in its own session, record the pid and the
# process start time, so a reused pid is never taken for ours.
spawn() {
  local name=$1 log=$2; shift 2
  setsid "$@" >"$log" 2>&1 </dev/null &
  mkdir -p "$RV_ROOT/pids"
  echo "$! $(started_at $!)" >"$RV_ROOT/pids/$name"
  [ "$name" = xvfb ] || SPAWNED+=("$name")
}

started_at() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null; }

pid_of() { local pid rest; read -r pid rest <"$RV_ROOT/pids/$1" && echo "$pid"; }

alive() {
  local pid since
  [ -f "$RV_ROOT/pids/$1" ] && read -r pid since <"$RV_ROOT/pids/$1" &&
    [ -n "$since" ] && [ "$(started_at "$pid")" = "$since" ]
}

stop_one() {
  alive "$1" && kill -- "-$(pid_of "$1")" 2>/dev/null
  local i
  for ((i = 0; i < 20; i++)); do alive "$1" || break; sleep 0.5; done
  alive "$1" && kill -9 -- "-$(pid_of "$1")" 2>/dev/null
  rm -f "$RV_ROOT/pids/$1"
  return 0
}

# run_dir NAME: print a fresh run directory. A finished one (with DONE) is
# kept and the caller skips it; an unfinished one is set aside.
run_dir() {
  local d=$RV_ROOT/runs/$1
  if [ -d "$d" ] && [ ! -f "$d/DONE" ]; then mv "$d" "$d.partial-$(date +%H%M%S)"; fi
  if [ -f "$d/DONE" ] && [ "${FORCE:-0}" = 1 ]; then mv "$d" "$d.old-$(date +%H%M%S)"; fi
  mkdir -p "$d"
  echo "$d"
}

start_display() {
  export DISPLAY=$XDISPLAY
  if ! xdpyinfo >/dev/null 2>&1; then
    mkdir -p "$RV_ROOT"
    spawn xvfb "$RV_ROOT/xvfb.log" Xvfb $XDISPLAY -screen 0 1920x1080x24 -nolisten tcp -noreset
    local i
    for ((i = 0; i < 20; i++)); do xdpyinfo >/dev/null 2>&1 && return 0; sleep 0.5; done
    die "Xvfb $XDISPLAY did not start (see $RV_ROOT/xvfb.log)"
  fi
}

# project_config FILE [modify]: proxy on its own port, no Collaborator (the
# earlier reference had none, and nothing may leave this machine).
project_config() {
  local mod=""
  if [ "${2:-}" = modify ]; then
    mod=',"response_modification":{"convert_https_links_to_http":true,"enable_disabled_form_fields":true,"highlight_unhidden_fields":true,"remove_all_javascript":true,"remove_input_field_length_limits":true,"remove_javascript_form_validation":true,"remove_object_tags":true,"remove_secure_flag_from_cookies":true,"unhide_hidden_form_fields":true}'
  fi
  cat >"$1" <<JSON
{"proxy":{"request_listeners":[{"certificate_mode":"per_host","listen_mode":"loopback_only","listener_port":$PORT_PROXY,"running":true}]$mod},
 "project_options":{"misc":{"collaborator_server":{"type":"none"}}}}
JSON
}

# user_config FILE [EXTENSION_JAR]: the REST API, or one Java extension.
# ALLOW_NO_SANDBOX=1 lets Burp's browser run as root (owner's call, see README).
user_config() {
  local misc='"api":{"enabled":true,"insecure_mode":true,"keys":[],"listen_mode":"loopback_only","port":'$PORT_API'}'
  if [ "${ALLOW_NO_SANDBOX:-0}" = 1 ]; then
    misc+=',"embedded_browser":{"allow_running_without_sandbox":true}'
  fi
  local ext=""
  if [ -n "${2:-}" ]; then
    ext=',"extender":{"extensions":[{"errors":"ui","extension_file":"'$2'","extension_type":"java","loaded":true,"name":"rv-sitting audit","output":"ui"}]}'
  fi
  echo '{"user_options":{"misc":{'"$misc"'}'"$ext"'}}' >"$1"
}

# start_burp RUN_DIR JAR [JAVA_PROPERTY...]: a private user.home per start, so
# no earlier crash prompt, setting or extension carries over. Needs
# RUN_DIR/user.json and RUN_DIR/project.json.
start_burp() {
  local d=$1 jar=$2; shift 2
  [ -f "$jar" ] || die "no Burp jar at $jar"
  [ -f "$PREFS" ] || die "no Burp preferences at $PREFS (licence not accepted on this account)"
  need_free $PORT_PROXY
  start_display
  local home=$RV_ROOT/home
  rm -rf "$home"; mkdir -p "$home/.java/.userPrefs/burp" "$RV_ROOT/jtmp"
  cp "$PREFS" "$home/.java/.userPrefs/burp/"; chmod -R go-rwx "$home"
  spawn burp "$d/burp.log" "$JAVA" -Xmx3g -Duser.home="$home" -Djava.util.prefs.userRoot="$home" \
    -Djava.io.tmpdir="$RV_ROOT/jtmp" -Djava.awt.headless=false "$@" -jar "$jar" \
    --project-file="$d/project.burp" --config-file="$d/project.json" \
    --user-config-file="$d/user.json" --unpause-spider-and-scanner
  wait_port $PORT_PROXY 300
}
