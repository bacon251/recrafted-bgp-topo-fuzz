#!/bin/bash
set -euo pipefail

usage() {
  echo "usage: $0 {up|down|_inside} PLAN_DIR RUNTIME_DIR GOBGP_BIN" >&2
  exit 2
}

[ "$#" -eq 4 ] || usage
action=$1
mkdir -p "$3"
plan=$(realpath "$2")
runtime=$(realpath "$3")
gobgp_bin=$4

node_pid() { cat "$runtime/$1.pid"; }
ns() {
  local target=$1
  shift
  nsenter -t "$target" -n "$@"
}

stop_pid() {
  local signal=$1 file=$2 pid
  [ -f "$file" ] || return 0
  pid=$(cat "$file")
  case "$pid" in
    ''|*[!0-9]*) echo "invalid PID in $file" >&2; return 0;;
  esac
  kill "-$signal" "$pid" 2>/dev/null || true
}

stop_daemons() {
  local signal=$1 kind name role
  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    [ "$role" = router ] || continue
    stop_pid "$signal" "$runtime/$name/gobgpd.pid"
  done < "$plan/topo.conf"
}

remove_node_files() {
  local kind name role
  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    rm -f "$runtime/$name.pid"
    if [ "$role" = router ]; then
      rm -f "$runtime/$name/gobgpd.pid" "$runtime/$name/gobgp.sock"
    fi
  done < "$plan/topo.conf"
}

inside_cleanup() {
  local status=$? jobs_alive
  trap - EXIT TERM INT
  stop_daemons TERM
  jobs_alive=$(jobs -p)
  if [ -n "$jobs_alive" ]; then
    kill -TERM $jobs_alive 2>/dev/null || true
  fi
  sleep 1
  stop_daemons KILL
  jobs_alive=$(jobs -p)
  if [ -n "$jobs_alive" ]; then
    kill -KILL $jobs_alive 2>/dev/null || true
  fi
  remove_node_files
  exit "$status"
}

validate_up() {
  local saved_bin
  [ -f "$plan/topo.conf" ] || { echo "missing topology $plan/topo.conf" >&2; exit 1; }
  [ -f "$plan/gobgp-binary" ] || { echo "missing GoBGP binary path in plan" >&2; exit 1; }
  saved_bin=$(cat "$plan/gobgp-binary")
  gobgp_bin=$(realpath "$gobgp_bin")
  saved_bin=$(realpath "$saved_bin")
  [ "$gobgp_bin" = "$saved_bin" ] || {
    echo "GoBGP binary differs from the path frozen in the plan" >&2
    exit 1
  }
  [ -x "$gobgp_bin" ] || { echo "GoBGP binary is not executable: $gobgp_bin" >&2; exit 1; }
}

up_inside() {
  local kind name role a ifa ipa b ifb ipb pid node_dir conf daemon_pid
  ip link set lo up
  trap inside_cleanup EXIT
  trap 'exit 0' TERM INT
  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    [ ! -e "$runtime/$name.pid" ] || {
      echo "runtime PID file already exists for node $name; run down first" >&2
      exit 1
    }
    unshare -n sleep infinity &
    echo $! > "$runtime/$name.pid"
    ns "$(node_pid "$name")" ip link set lo up
    ns "$(node_pid "$name")" sysctl -w net.ipv4.ip_forward=1
    echo "node $name role=$role pid=$(node_pid "$name")"
  done < "$plan/topo.conf"

  cfg_side() {
    ns "$(node_pid "$1")" ip addr add "$3" dev "$2"
    ns "$(node_pid "$1")" ip link set "$2" up
  }
  while read -r kind a ifa ipa b ifb ipb _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = link ] || continue
    ip link add "$ifa" netns "$(node_pid "$a")" type veth peer name "$ifb" netns "$(node_pid "$b")"
    cfg_side "$a" "$ifa" "$ipa"
    cfg_side "$b" "$ifb" "$ipb"
    echo "link $a:$ifa($ipa) <-> $b:$ifb($ipb)"
  done < "$plan/topo.conf"

  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    [ "$role" = router ] || continue
    pid=$(node_pid "$name")
    node_dir="$runtime/$name"
    conf="$plan/configs/$name-gobgp.conf"
    [ -f "$conf" ] || { echo "missing config $conf" >&2; exit 1; }
    mkdir -p "$node_dir"
    [ ! -e "$node_dir/gobgpd.pid" ] || {
      echo "daemon PID file already exists for node $name; run down first" >&2
      exit 1
    }
    rm -f "$node_dir/gobgp.sock"
    if [ -n "${GOBGP_TRACE_FILE:-}" ]; then
      nsenter -t "$pid" -n strace -f -tt -e trace=network,read,write,close,shutdown,connect,accept,accept4 \
        -o "$GOBGP_TRACE_FILE" unshare -m --propagation private bash -c \
        'mount --bind "$1" /var/lib && cd /var/lib && rm -f gobgp.sock && exec "$2" -f "$3" -t toml --log-level=trace --api-hosts=unix://gobgp.sock' \
        _ "$node_dir" "$gobgp_bin" "$conf" > "$node_dir/gobgpd.log" 2>&1 &
    else
      nsenter -t "$pid" -n unshare -m --propagation private bash -c \
        'mount --bind "$1" /var/lib && cd /var/lib && rm -f gobgp.sock && exec "$2" -f "$3" -t toml --log-level=trace --api-hosts=unix://gobgp.sock' \
        _ "$node_dir" "$gobgp_bin" "$conf" > "$node_dir/gobgpd.log" 2>&1 &
    fi
    daemon_pid=$!
    echo "$daemon_pid" > "$node_dir/gobgpd.pid"
    echo "daemon-started node=$name pid=$daemon_pid"
  done < "$plan/topo.conf"

  echo $$ > "$runtime/topo.pid"
  echo "TOPO_UP main=$$"
  wait
}

case "$action" in
  up)
    validate_up
    [ ! -e "$runtime/topo.pid" ] && [ ! -e "$runtime/launcher.pid" ] || {
      echo "runtime already has a launcher; run down first" >&2
      exit 1
    }
    setsid nohup unshare -Urn bash "$0" _inside "$plan" "$runtime" "$gobgp_bin" \
      > "$runtime/topo_up.log" 2>&1 &
    echo $! > "$runtime/launcher.pid"
    for _ in $(seq 1 100); do
      [ -f "$runtime/topo.pid" ] && { echo "TOPO_UP main=$(cat "$runtime/topo.pid")"; exit 0; }
      kill -0 "$(cat "$runtime/launcher.pid")" 2>/dev/null || break
      sleep 0.2
    done
    echo "topology failed to start; see $runtime/topo_up.log" >&2
    exit 1
    ;;
  _inside)
    validate_up
    up_inside
    ;;
  down)
    [ -f "$plan/topo.conf" ] || { echo "missing topology $plan/topo.conf" >&2; exit 1; }
    stop_daemons TERM
    stop_pid TERM "$runtime/topo.pid"
    stop_pid TERM "$runtime/launcher.pid"
    sleep 1
    stop_daemons KILL
    stop_pid KILL "$runtime/topo.pid"
    stop_pid KILL "$runtime/launcher.pid"
    while read -r kind name role _; do
      case "$kind" in ''|\#*) continue;; esac
      [ "$kind" = node ] || continue
      stop_pid KILL "$runtime/$name.pid"
    done < "$plan/topo.conf"
    remove_node_files
    rm -f "$runtime/topo.pid" "$runtime/launcher.pid"
    echo "TOPO_DOWN"
    ;;
  *) usage;;
esac
