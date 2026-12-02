#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OPENWRT_DIR=$(cd -- "${SCRIPT_DIR}/.." && pwd)
REPO_ROOT=$(cd -- "${OPENWRT_DIR}/.." && pwd)

# shellcheck source=../versions.env
source "${OPENWRT_DIR}/versions.env"

DIST_DIR=${FIRMWARE_OUTPUT_DIR:-"${REPO_ROOT}/dist/openwrt/${OPENWRT_VERSION}"}
EXPECTED_CHINADNS_VERSION=$(awk -F':=' '/^PKG_VERSION:=/{v=$2} /^PKG_RELEASE:=/{r=$2} END{print v "-r" r}' \
    "${OPENWRT_DIR}/chinadns-ng/package.mk")
PASSWALL_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "${REPO_ROOT}/luci-app-passwall/Makefile")
PASSWALL_RELEASE=$(sed -n 's/^PKG_RELEASE:=//p' "${REPO_ROOT}/luci-app-passwall/Makefile")
EXPECTED_PASSWALL_VERSION="${PASSWALL_VERSION}-r${PASSWALL_RELEASE}"
EZCNET_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "${REPO_ROOT}/luci-app-passwall-ezcnet/Makefile")
EZCNET_RELEASE=$(sed -n 's/^PKG_RELEASE:=//p' "${REPO_ROOT}/luci-app-passwall-ezcnet/Makefile")
EXPECTED_EZCNET_VERSION="${EZCNET_VERSION}-r${EZCNET_RELEASE}"
SSH_PORT=${QEMU_SSH_PORT:-2222}
PROBE_PORT=${QEMU_PROBE_PORT:-2233}
TEST_DIR=$(mktemp -d -t passwall-plus-qemu.XXXXXX)
PID_FILE="${TEST_DIR}/qemu.pid"
SERIAL_LOG="${TEST_DIR}/serial.log"
RAW_IMAGE="${TEST_DIR}/firmware.img"

cleanup() {
	local status=$?
	trap - EXIT INT TERM
	if [ "${status}" -ne 0 ] && [ -f "${SERIAL_LOG}" ]; then
		echo '--- QEMU serial log (last 100 lines) ---' >&2
		tail -n 100 "${SERIAL_LOG}" >&2
	fi
	if [ -f "${PID_FILE}" ]; then
		kill "$(cat "${PID_FILE}")" >/dev/null 2>&1 || true
	fi
	rm -rf -- "${TEST_DIR}"
	exit "${status}"
}
trap cleanup EXIT INT TERM

for command_name in find gzip qemu-system-x86_64 seq ssh tail; do
	command -v "${command_name}" >/dev/null 2>&1 || {
		echo "error: required command not found: ${command_name}" >&2
		exit 1
	}
done

COMPRESSED_IMAGE=$(find "${DIST_DIR}" -maxdepth 1 -type f \
	-name '*-generic-ext4-combined.img.gz' -print | sort | head -n 1)
[ -n "${COMPRESSED_IMAGE}" ] || {
	echo "error: BIOS ext4 combined image not found in ${DIST_DIR}" >&2
	exit 1
}

gzip --decompress --stdout "${COMPRESSED_IMAGE}" > "${RAW_IMAGE}"
qemu-system-x86_64 \
	-machine pc,accel=tcg \
	-cpu max \
	-smp 2 \
	-m 768 \
	-drive "file=${RAW_IMAGE},format=raw,if=ide" \
	-netdev 'user,id=wan,net=10.77.0.0/24,dhcpstart=10.77.0.15' \
	-device e1000,netdev=wan,mac=52:54:00:00:00:20 \
	-netdev "user,id=lan,net=10.0.0.0/24,hostfwd=tcp:127.0.0.1:${SSH_PORT}-10.0.0.1:22" \
	-device e1000,netdev=lan,mac=52:54:00:00:00:10 \
	-netdev "socket,id=probe,udp=127.0.0.1:$((PROBE_PORT + 1)),localaddr=127.0.0.1:${PROBE_PORT}" \
	-device e1000,netdev=probe,mac=52:54:00:00:00:40 \
	-netdev user,id=extra,net=10.79.0.0/24 \
	-device e1000,netdev=extra,mac=52:54:00:00:00:50 \
	-display none \
	-monitor none \
	-serial "file:${SERIAL_LOG}" \
	-daemonize \
	-pidfile "${PID_FILE}"

SSH_OPTIONS=(
	-p "${SSH_PORT}"
	-o BatchMode=yes
	-o ConnectTimeout=2
	-o StrictHostKeyChecking=no
	-o UserKnownHostsFile=/dev/null
	-o LogLevel=ERROR
)

for _ in $(seq 1 90); do
	if ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 true >/dev/null 2>&1; then
		break
	fi
	sleep 2
done

if ! ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 true >/dev/null 2>&1; then
	echo 'error: firmware did not become reachable over its LAN interface' >&2
	tail -n 100 "${SERIAL_LOG}" >&2
	exit 1
fi

ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 /bin/sh -s -- "${EXPECTED_PASSWALL_VERSION}" "${EXPECTED_EZCNET_VERSION}" "${XRAY_VERSION}" "${EXPECTED_CHINADNS_VERSION}" <<'EOF'
set -eux
trap 'status=$?; if [ "$status" -ne 0 ]; then tail -n 100 /tmp/log/passwall.log 2>/dev/null || true; fi; exit "$status"' EXIT

test "$(uci -q get system.@system[0].hostname)" = 'EzWrt'
test "$(uci -q get network.lan.device)" = 'br-lan'
test "$(uci -q get network.br_lan.ports)" = 'eth1 eth2 eth3'
test "$(uci -q get network.lan.ipaddr)" = '10.0.0.1'
test "$(uci -q get network.wan.device)" = 'eth0'
test "$(uci -q get network.wan.proto)" = 'dhcp'
test "$(uci -q get dhcp.lan.ra)" = 'disabled'
test "$(uci -q get dhcp.lan.dhcpv6)" = 'disabled'
test "$(uci -q get dhcp.lan.ndp)" = 'disabled'
test "$(uci -q get firewall.passwall_plus_reject_ipv6.target)" = 'REJECT'
test "$(uci -q get passwall.@global[0].reject_ipv6)" = '1'
test "$(sysctl -n net.ipv6.conf.all.disable_ipv6)" = '1'
test "$(sysctl -n net.ipv6.conf.default.disable_ipv6)" = '1'
global_v6=$(ip -6 -o address show scope global)
test -z "$global_v6"

ip link show eth0 >/dev/null
ip link show eth1 >/dev/null
for port in eth1 eth2 eth3; do
	test "$(basename "$(readlink /sys/class/net/$port/master)")" = br-lan
done
test ! -e /sys/class/net/eth0/master
test "$(uci -q get luci.main.mediaurlbase)" = /luci-static/ezwrt
test "$(uci -q get luci.themes.EzWrt)" = /luci-static/ezwrt
apk info -e luci-theme-ezwrt
test -r /lib/functions/network.sh
for _ in $(seq 1 30); do
	if ubus call network.interface.wan status | grep -q '"up": true'; then
		break
	fi
	sleep 1
done
ubus call network.interface.wan status | grep -q '"up": true'

apk info -e "luci-app-passwall=$1"
apk info -e "luci-i18n-passwall-zh-cn=$1"
apk info -e "luci-app-passwall-ezcnet=$2"
apk info -e "chinadns-ng=$4"
apk list --installed --providers chinadns-ng-any | grep -Fq "chinadns-ng-$4 "
test -x /usr/bin/chinadns-ng
grep -q 'usr/bin/chinadns-ng' /lib/apk/packages/chinadns-ng.list
chinadns-ng -V 2>&1 | grep -qi wolfssl
/etc/init.d/passwall-guard enabled
for helper in check restore stage watch; do
	test -x "/usr/libexec/passwall-guard-$helper"
done
test "$(uci -q get passwall_ezcnet.main.enabled)" = '0'
test "$(uci -q get passwall_ezcnet.main.server)" = 'https://passwall.ezcnet.com'
test -z "$(uci -q get passwall_ezcnet.main.key)"
test -x /etc/init.d/passwall-ezcnet
test -f /usr/share/passwall-ezcnet/agent.lua
apk info -e openvpn-openssl
apk info -e xray-core
apk info -e sing-box
test -x /usr/sbin/openvpn
test -x /usr/bin/xray
test -x /usr/bin/sing-box
xray version | grep -Fq "Xray $3"
sing-box version | grep -q 'with_wireguard'
sing-box version | grep -q 'with_gvisor'
xray version | grep -q 'go1.27.3'
if [ -e /proc/sys/net/mptcp/enabled ]; then
	test "$(sysctl -n net.mptcp.enabled)" = 0
fi
pgrep -f uhttpd >/dev/null

# Finish the delayed first-boot startup before changing any test configuration.
for _ in $(seq 1 120); do
	[ -f /var/lock/passwall_ready.lock ] && break
	sleep 1
done
test -f /var/lock/passwall_ready.lock

# Compile every installed Lua source with the firmware's native Lua compiler.
# lua is installed by LuCI; standalone luac is not part of the firmware.
lua - <<'LUA'
local command = "find /usr/lib/lua/luci/passwall /usr/lib/lua/luci/model/cbi/passwall /usr/lib/lua/luci/controller/passwall.lua /usr/share/passwall /usr/share/passwall-ezcnet /usr/lib/lua/luci/controller/passwall_ezcnet.lua /usr/lib/lua/luci/model/cbi/passwall_ezcnet.lua /usr/libexec/passwall-guard-digest.lua -name '*.lua'"
local files = assert(io.popen(command))
local count = 0
for path in files:lines() do
	assert(loadfile(path))
	count = count + 1
end
files:close()
assert(count > 0, "No PassWall Lua files found")
print("Native Lua syntax checks passed: " .. count .. " files")
LUA

# All synthetic profiles and settings exist only on this disposable QEMU disk.
cp /etc/config/passwall /tmp/passwall-qemu-original
uci set passwall.qemu_vpn=nodes
uci set passwall.qemu_vpn.type=OpenVPN
uci set passwall.qemu_vpn.remarks='QEMU unreachable test'
uci set passwall.qemu_vpn.username=test
uci set passwall.qemu_vpn.password=test
uci set passwall.qemu_vpn.vpn_dns=1.1.1.1
uci set passwall.qemu_vpn.config="$(printf 'client\ndev tun\nproto udp\nremote 192.0.2.1 1194\nnobind\nca /etc/ssl/certs/ca-certificates.crt\nremote-cert-tls server\nauth-nocache\n')"
uci set passwall.qemu_device=acl_rule
uci set passwall.qemu_device.enabled=0
uci set passwall.qemu_device.remarks='QEMU device'
uci set passwall.qemu_device.bind_enable=1
uci set passwall.qemu_device.bind_mac=52:54:00:aa:bb:cc
uci set passwall.qemu_device.bind_ip=10.0.0.250
uci set passwall.qemu_device.bind_hostname=qemu-device
uci set passwall.qemu_device.mode=1
uci set passwall.qemu_device.node=qemu_vpn
uci set passwall.qemu_device.openvpn_allow_lan=1
uci set passwall.@global[0].node=qemu_vpn
uci set passwall.@global[0].enabled=1
uci set passwall.@global[0].acl_enable=0
uci set passwall.@global[0].client_proxy=1
uci set passwall.@global[0].localhost_proxy=1
uci set passwall.@global[0].openvpn_global_allow_lan=1
uci set passwall.@global[0].log_node=1
uci set passwall.@global_delay[0].start_delay=0
uci set passwall.@global_delay[0].start_daemon=1
uci commit passwall

# Render real authenticated LuCI pages, including their Lua models/templates.
# Set the same session token field as LuCI's login handler, without logging it.
set +x
session=$(ubus call session login '{"username":"root","password":""}' | jsonfilter -e '@.ubus_rpc_session')
test -n "$session"
ubus call session set "{\"ubus_rpc_session\":\"$session\",\"values\":{\"token\":\"qemu-test-only\"}}" >/dev/null
for page in overview openvpn settings node_config/qemu_vpn acl_config/qemu_device; do
	case "$page" in
		overview) control=pw-devices ;;
		openvpn) control=pw-add-vpn ;;
		settings) control=openvpn_global_allow_lan ;;
		node_config/*) control=openvpn_config ;;
		acl_config/*) control=bind_enable ;;
	esac
	status=$(curl --max-time 45 --silent --show-error --location \
		--output /tmp/passwall-qemu-form.html --write-out '%{http_code}' \
		--cookie "sysauth_http=$session" \
		"http://127.0.0.1/cgi-bin/luci/admin/services/passwall/$page")
	test "$status" = 200
	grep -q "$control" /tmp/passwall-qemu-form.html
	grep -q 'ez-sidebar' /tmp/passwall-qemu-form.html
	grep -q 'menu-ezwrt' /tmp/passwall-qemu-form.html
	if grep -q 'media_error' /tmp/passwall-qemu-form.html; then
		echo "error: LuCI reported a media error on $page" >&2
		exit 1
	fi
	printf 'LuCI form passed: %s\n' "$page"
done
status=$(curl --max-time 15 --silent --show-error --output /tmp/passwall-plus-status.json --write-out '%{http_code}' \
	--cookie "sysauth_http=$session" 'http://127.0.0.1/cgi-bin/luci/admin/services/passwall/plus_status')
test "$status" = 200
lua -e 'local d=require("luci.jsonc").parse(require("nixio.fs").readfile("/tmp/passwall-plus-status.json")); assert(d.global and d.guard and d.vpns); for _,n in ipairs(d.nodes) do assert(not n.config and not n.password and not n.username) end'
status=$(curl --max-time 15 --silent --output /dev/null --write-out '%{http_code}' \
	--cookie "sysauth_http=$session" 'http://127.0.0.1/cgi-bin/luci/admin/services/passwall/plus_create?kind=device')
test "$status" = 405
status=$(curl --max-time 15 --silent --output /dev/null --write-out '%{http_code}' \
	--cookie "sysauth_http=$session" --data 'kind=device&token=invalid' \
	'http://127.0.0.1/cgi-bin/luci/admin/services/passwall/plus_create')
test "$status" = 403
status=$(curl --max-time 45 --silent --show-error --location \
	--output /tmp/passwall-ezcnet-qemu-form.html --write-out '%{http_code}' \
	--cookie "sysauth_http=$session" \
	'http://127.0.0.1/cgi-bin/luci/admin/services/passwall_ezcnet')
test "$status" = 200
grep -q 'cbid.passwall_ezcnet.main.key' /tmp/passwall-ezcnet-qemu-form.html
printf 'LuCI form passed: passwall-EzCNet\n'
for resource in ezwrt/cascade.css ezwrt/logo.svg resources/menu-ezwrt.js; do
	status=$(curl --max-time 10 --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1/luci-static/$resource")
	test "$status" = 200
done
# Even a valid CSRF token must not grant configuration writes to a read-only session.
ubus call session revoke "{\"ubus_rpc_session\":\"$session\",\"scope\":\"uci\",\"objects\":[[\"*\",\"*\"],[\"passwall\",\"write\"],[\"*\",\"write\"]]}" >/dev/null
status=$(curl --max-time 15 --silent --output /dev/null --write-out '%{http_code}' \
	--cookie "sysauth_http=$session" --data 'kind=device&token=qemu-test-only' \
	'http://127.0.0.1/cgi-bin/luci/admin/services/passwall/plus_create')
test "$status" = 403
ubus call session destroy "{\"ubus_rpc_session\":\"$session\"}" >/dev/null
unset session
set -x

# An unreachable global tunnel stays protected and independently supervised.
if /etc/init.d/passwall restart; then
	echo 'error: restart reported success with an unreachable OpenVPN node' >&2
	exit 1
fi
. /usr/share/passwall/utils.sh
test "$(get_cache_var GLOBAL_OPENVPN)" = 1
test "$(get_cache_var ENABLED_DEFAULT_ACL)" = 0
test "$(get_cache_var ENABLED_ACLS)" = 0
sleep 2
pgrep -f '^/bin/sh /usr/libexec/passwall-guard-watch$' >/dev/null
test -s /tmp/passwall_switch_guard
pgrep -f '^/tmp/etc/passwall/bin/openvpn_qemu_vpn ' >/dev/null
ip -4 route show table 20000 | grep -q '^unreachable default.*metric 42760'
nft list chain inet passwall PSW_OPENVPN_FWD | grep -q 'reject.*PSW_OPENVPN_GLOBAL_KILLSWITCH_default'
nft list chain inet passwall PSW_OPENVPN_OUTPUT | grep -q 'reject.*PSW_OPENVPN_GLOBAL_OUTPUT_KILLSWITCH'
if ip -4 route get 198.51.100.1 from 10.0.0.250 iif br-lan >/tmp/passwall-qemu-route 2>&1; then
	echo 'error: disconnected global OpenVPN permitted a WAN route' >&2
	cat /tmp/passwall-qemu-route >&2
	exit 1
fi

# A bound direct device must get a permanent lease and both anti-spoof guards.
uci set passwall.@global[0].enabled=0
uci set passwall.@global[0].acl_enable=1
uci set passwall.qemu_device.enabled=1
uci set passwall.qemu_device.mode=0
uci commit passwall
/etc/init.d/passwall restart
test "$(uci -q get dhcp.passwall_qemu_device.passwall_managed)" = 1
test "$(uci -q get dhcp.passwall_qemu_device.passwall_acl)" = qemu_device
test "$(uci -q get dhcp.passwall_qemu_device.mac)" = 52:54:00:AA:BB:CC
test "$(uci -q get dhcp.passwall_qemu_device.ip)" = 10.0.0.250
test "$(uci -q get dhcp.passwall_qemu_device.leasetime)" = infinite
nft list chain inet passwall PSW_DEVICE_GUARD > /tmp/passwall-qemu-guard
grep -q 'ether saddr 52:54:00:aa:bb:cc ip saddr != 10.0.0.250.*drop' /tmp/passwall-qemu-guard
grep -q 'ip saddr 10.0.0.250 ether saddr != 52:54:00:aa:bb:cc.*drop' /tmp/passwall-qemu-guard

# Removing the device must also remove its managed lease and firewall guards.
cp /tmp/passwall-qemu-original /etc/config/passwall
/etc/init.d/passwall restart
if uci -q get dhcp.passwall_qemu_device >/dev/null; then
	echo 'error: stale managed DHCP lease after deleting the device' >&2
	exit 1
fi
if nft list chain inet passwall PSW_DEVICE_GUARD | grep -q qemu_device; then
	echo 'error: stale device firewall rules after deleting the device' >&2
	exit 1
fi
ip -4 route get 198.51.100.1 from 10.0.0.250 iif br-lan >/dev/null

echo 'PassWall Plus LuCI, OpenVPN fail-closed, and device binding checks passed'

fw4 check
fw4 reload
if dmesg | grep -Eiq 'segfault|nft.*(fault|crash)'; then
	echo 'nftables crash signature found in dmesg' >&2
	exit 1
fi

echo 'PassWall Plus QEMU firmware checks passed'
EOF

# Exercise the installed writer lock and HTTP endpoints before packet fixtures.
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 /bin/sh -s < "${OPENWRT_DIR}/tests/test-worker-launch.sh"
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-config-transaction.lua"
python3 "${OPENWRT_DIR}/tests/test-config-http.py" --ssh-port "${SSH_PORT}"
python3 "${OPENWRT_DIR}/tests/test-http-security.py" --ssh-port "${SSH_PORT}"
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-cloud-rollback.lua"

# Reference migration tests use an isolated UCI directory in the disposable VM.
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-ezcnet-catalog.lua"
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-subscription-import.lua"
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-subscription-remap.lua"
ssh "${SSH_OPTIONS[@]}" root@127.0.0.1 lua - < "${OPENWRT_DIR}/tests/test-upstream-config.lua"
python3 "${OPENWRT_DIR}/tests/test-switch-guard.py" "${SSH_PORT}" "${PROBE_PORT}"
python3 "${OPENWRT_DIR}/tests/test-management-access.py" "${SSH_PORT}" "${PROBE_PORT}" "${COMPRESSED_IMAGE}"
python3 "${OPENWRT_DIR}/tests/test-openvpn-health.py" "${SSH_PORT}" "${COMPRESSED_IMAGE}"
python3 "${OPENWRT_DIR}/tests/test-global-failover.py" "${SSH_PORT}"
