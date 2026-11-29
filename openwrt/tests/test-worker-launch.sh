#!/bin/sh
# Run on the disposable OpenWrt guest with its actual ash, Lua and nixio.
set -e
. /usr/share/passwall/utils.sh
tmp=$(mktemp -d)
TMP_SCRIPT_FUNC_PATH="$tmp/records"
mkdir "$TMP_SCRIPT_FUNC_PATH"
cleanup() {
	if [ -s "$tmp/worker.log" ]; then
		read -r pid _ < "$tmp/worker.log"
		kill "$pid" 2>/dev/null || true
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT

# apk waits for EOF on both post-upgrade pipes even after its hook exits.
mkfifo "$tmp/stdout" "$tmp/stderr"
timeout 8 cat "$tmp/stdout" >/dev/null & stdout_reader=$!
timeout 8 cat "$tmp/stderr" >/dev/null & stderr_reader=$!
worker_script='
    printf "%s %s\n" "$$" "$(id -g)"
    printf "%s\n" "$1"
    exec sleep 60
'
worker_arg="node 'a' with spaces"
(
	PROBE_WORKER=1 ln_run sh worker "$tmp/worker.log" -c "$worker_script" sh "$worker_arg"
) >"$tmp/stdout" 2>"$tmp/stderr"
wait "$stdout_reader"
wait "$stderr_reader"

set -- "$TMP_SCRIPT_FUNC_PATH"/*
record=$1
check_worker() {
	for i in 1 2 3 4 5; do
		grep -q "^$1 " "$tmp/worker.log" 2>/dev/null && grep -Fxq "node 'a' with spaces" "$tmp/worker.log" && break
		sleep 1
	done
	read -r pid gid < "$tmp/worker.log"
	test "$pid" = "$1"
	test "$gid" = "${2:-$DIRECT_GID}"
	kill -0 "$pid"
	grep -Fxq "node 'a' with spaces" "$tmp/worker.log"
}
check_worker "$(sed -n '1p' "$record")"
worker_cmd=$(sed '1,2d' "$record")
kill "$pid"
# Replay the recorded command as the monitor would, after the guard is gone.
pid=$(sh -c "nohup $worker_cmd & echo \$!" </dev/null)
check_worker "$pid"
kill "$pid"
ensure_recorded_process "$record"
check_worker "$(sed -n '1p' "$record")"
ensure_recorded_process "$record"
test "$(sed -n '1p' "$record")" = "$pid"
kill "$pid"

# An older unwrapped command must still inherit the probe group on restart.
printf '0\n0\nsh -c %s sh %s >%s 2>&1\n' "$(shell_quote "$worker_script")" \
    "$(shell_quote "$worker_arg")" "$(shell_quote "$tmp/worker.log")" > "$record"
ensure_recorded_process "$record"
check_worker "$(sed -n '1p' "$record")"
kill "$pid"

# Ordinary launches keep the caller's group when the switch guard is idle.
test ! -s /tmp/passwall_switch_guard
rm "$record"
ln_run sh worker "$tmp/worker.log" -c "$worker_script" sh "$worker_arg"
set -- "$TMP_SCRIPT_FUNC_PATH"/*
check_worker "$(sed -n '1p' "$1")" "$(id -g)"

status=0
run_as_direct_gid no-such-passwall-worker 2>"$tmp/launch-error" || status=$?
test "$status" = 127
grep -Fq no-such-passwall-worker "$tmp/launch-error"
echo 'PASS: upgrade pipes close while workers live; monitor and probe restarts preserve PID tracking, GID and arguments'
