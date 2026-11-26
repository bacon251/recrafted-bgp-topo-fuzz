#!/bin/bash
set -u

usage() {
  echo "usage: $0 {up|down|_inside} PLAN_DIR RUNTIME_DIR [FRR_ROOT]" >&2
  exit 2
}

[ "$#" -ge 3 ] || usage
action=$1
plan=$(realpath "$2")
runtime=$(realpath "$3")
frr_root=${4:-}
mkdir -p "$runtime"

node_pid() { cat "$runtime/$1.pid"; }
ns() { nsenter -t "$1" -n "${@:2}"; }

inside_cleanup() {
  local file pid
  for file in "$runtime"/*.pid "$runtime"/*/*.pid; do
    [ -f "$file" ] || continue
    pid=$(cat "$file")
    kill -TERM "$pid" 2>/dev/null || true
  done
  kill $(jobs -p) 2>/dev/null || true
}

frr_exec() {
  local pkg=$1
  shift
  local lib="$pkg/usr/lib/x86_64-linux-gnu"
  ns "$pid" env \
    LD_LIBRARY_PATH="$lib/frr:$lib" \
    LD_PRELOAD="$lib/libnss_wrapper.so" \
    NSS_WRAPPER_PASSWD="$runtime/nss-passwd" \
    NSS_WRAPPER_GROUP="$runtime/nss-group" \
    unshare -m bash -c \
    'mount --bind "$1" /var/lib && mount --bind "$1/run" /var/run && mount --bind "$1/etc" /etc && cd "$1" && shift && exec "$@"' \
    _ "$node_dir" "$@"
}

wait_for_static_backend() {
  local pkg=$1 output=
  for _ in $(seq 1 100); do
    if [ -S "$node_dir/run/frr/lab/mgmtd.vty" ] && [ -S "$node_dir/run/frr/lab/staticd.vty" ]; then
      if output=$(frr_exec "$pkg" "$pkg/usr/bin/vtysh" -N lab -d mgmtd \
        -c "show mgmt backend-adapter all" 2>&1); then
        case "$output" in
          *staticd*)
            printf '%s\n' "$output" > "$node_dir/mgmtd-backends.log"
            return 0
            ;;
        esac
      fi
    fi
    sleep 0.1
  done
  printf '%s\n' "$output" > "$node_dir/mgmtd-backends.log"
  return 1
}

up_inside() {
  local kind name role a ifa ipa b ifb ipb na nb pid pkg node_dir conf host_user
  ip link set lo up
  trap inside_cleanup EXIT
  trap 'exit 0' TERM INT
  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    unshare -n --fork sleep infinity &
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

  host_user=$(cat "$runtime/host-user")
  getent passwd root > "$runtime/nss-passwd"
  getent passwd "$host_user" >> "$runtime/nss-passwd"
  printf 'frr:x:1000:1000:FRR:/nonexistent:/bin/false\n' >> "$runtime/nss-passwd"
  getent group root > "$runtime/nss-group"
  getent group "$host_user" >> "$runtime/nss-group"
  printf 'frrvty:x:1000:%s,root\n' "$host_user" >> "$runtime/nss-group"

  while read -r kind name role _; do
    case "$kind" in ''|\#*) continue;; esac
    [ "$kind" = node ] || continue
    [ "$role" = router ] || continue
    pid=$(node_pid "$name")
    pkg=$frr_root
    node_dir="$runtime/$name"
    mkdir -p "$node_dir/run"
    conf="$plan/configs/$name.conf"
    [ -f "$conf" ] || { echo "missing config $conf" >&2; exit 1; }
    mkdir -p "$node_dir/etc/frr/lab" "$node_dir/etc/pam.d" "$node_dir/run/frr/lab"
    cp "$conf" "$node_dir/etc/frr/lab/bgpd.conf"
    cp "$plan/configs/$name-zebra.conf" "$node_dir/etc/frr/lab/zebra.conf"
    cp "$plan/configs/$name-static.conf" "$node_dir/etc/frr/lab/frr.conf"
    cp "$pkg/etc/frr/vtysh.conf" "$node_dir/etc/frr/lab/vtysh.conf"
    cp "$pkg/etc/pam.d/frr" "$node_dir/etc/pam.d/frr"
    frr_exec "$pkg" "$pkg/usr/lib/frr/zebra" -d -u root -g root \
      --log-level=info --vty_socket . -z zserv.api \
      -i zebra.pid -f "$plan/configs/$name-zebra.conf" \
      > "$node_dir/zebra.log" 2>&1 || exit 1
    frr_exec "$pkg" "$pkg/usr/lib/frr/mgmtd" -N lab -d -u root -g root \
      --log-level=info --vty_socket run/frr/lab -z zserv.api \
      -i mgmtd.pid \
      > "$node_dir/mgmtd.log" 2>&1 || exit 1
    frr_exec "$pkg" "$pkg/usr/lib/frr/staticd" -N lab -d -u root -g root \
      --log-level=info --vty_socket run/frr/lab -z zserv.api \
      -i staticd.pid \
      > "$node_dir/staticd.log" 2>&1 || exit 1
    wait_for_static_backend "$pkg" || exit 1
    frr_exec "$pkg" "$pkg/usr/bin/vtysh" -N lab -b \
      > "$node_dir/vtysh-boot.log" 2>&1 || exit 1
    frr_exec "$pkg" "$pkg/usr/lib/frr/bgpd" -S -d -p 179 \
      --log-level=info --vty_socket . -z zserv.api \
      -i bgpd.pid -f "$conf" \
      > "$node_dir/bgpd.log" 2>&1 || exit 1
    echo "daemon-loaded node=$name"
  done < "$plan/topo.conf"

  echo $$ > "$runtime/topo.pid"
  echo "TOPO_UP main=$$"
  wait
}

case "$action" in
  up)
    [ -n "$frr_root" ] || usage
    id -un > "$runtime/host-user"
    setsid nohup unshare -Urn bash "$0" _inside "$plan" "$runtime" "$frr_root" \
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
    up_inside
    ;;
  down)
    for file in "$runtime"/*/*.pid; do
      [ -f "$file" ] || continue
      kill -TERM "$(cat "$file")" 2>/dev/null || true
    done
    if [ -f "$runtime/topo.pid" ]; then
      pid=$(cat "$runtime/topo.pid")
      kill -TERM -- "-$pid" 2>/dev/null || true
      sleep 1
      kill -KILL -- "-$pid" 2>/dev/null || true
    fi
    while read -r kind name role _; do
      case "$kind" in ''|\#*) continue;; esac
      [ "$kind" = node ] || continue
      [ -f "$runtime/$name.pid" ] || continue
      kill -KILL "$(cat "$runtime/$name.pid")" 2>/dev/null || true
      rm -f "$runtime/$name.pid"
    done < "$plan/topo.conf"
    rm -f "$runtime/topo.pid" "$runtime/launcher.pid"
    echo "TOPO_DOWN"
    ;;
  *) usage;;
esac
