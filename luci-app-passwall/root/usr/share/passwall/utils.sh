#!/bin/sh
# Copyright (C) 2022-2025 xiaorouji
# Copyright (C) 2026 Openwrt-Passwall Organization

CONFIG=passwall
DIRECT_GID=9911
APP_PATH=/usr/share/${CONFIG}
TMP_PATH=/tmp/etc/${CONFIG}
TMP_PATH2=${TMP_PATH}_tmp
LOCK_PATH=/var/lock
LOG_FILE=/tmp/log/${CONFIG}.log
TMP_ACL_PATH=${TMP_PATH}/acl
TMP_BIN_PATH=${TMP_PATH}/bin
TMP_IFACE_PATH=${TMP_PATH}/iface
TMP_ROUTE_PATH=${TMP_PATH}/route
TMP_SCRIPT_FUNC_PATH=${TMP_PATH}/script_func
RULES_PATH=/usr/share/${CONFIG}/rules
USER_RULES_PATH=/etc/${CONFIG}/rules

IPv6_REGEX="([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,7}:|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|"
IPv6_REGEX="${IPv6_REGEX}[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|"
IPv6_REGEX="${IPv6_REGEX}:((:[0-9a-fA-F]{1,4}){1,7}|:)|"
IPv6_REGEX="${IPv6_REGEX}fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|"
IPv6_REGEX="${IPv6_REGEX}::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|"
IPv6_REGEX="${IPv6_REGEX}([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])"
IPv4_REGEX="((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"

. /lib/functions/network.sh

echolog() {
	local d="$(date "+%Y-%m-%d %H:%M:%S")"
	echo -e "$d: $*" >>$LOG_FILE
}

clean_log() {
	logsnum=$(cat $LOG_FILE 2>/dev/null | wc -l)
	[ "$logsnum" -gt 1000 ] && {
		echo "" > $LOG_FILE
		echolog "日志文件过长，清空处理！"
	}
}

config_get_type() {
	local ret=$(uci -q get "${CONFIG}.${1}" 2>/dev/null)
	printf '%s' "${ret:=$2}"
}

config_n_get() {
	local ret=$(uci -q get "${CONFIG}.${1}.${2}" 2>/dev/null)
	printf '%s' "${ret:=$3}"
}

config_t_get() {
	local index=${4:-0}
	local ret=$(uci -q get "${CONFIG}.@${1}[${index}].${2}" 2>/dev/null)
	printf '%s' "${ret:=${3}}"
}

# Only pair concrete exits with the same routing semantics (proxy or full VPN).
global_backup_node() {
	local primary="$1" backup type node_id vpn=0
	backup=$(config_n_get '@global[0]' backup_node)
	[ -n "$backup" ] && [ -n "$primary" ] && [ "$primary" != "$backup" ] || return 1
	for node_id in "$primary" "$backup"; do
		case "$node_id" in *[!A-Za-z0-9_+-]*) return 1 ;; esac
		[ "$(config_get_type "$node_id")" = nodes ] || return 1
		type=$(config_n_get "$node_id" type)
		case "$type" in OpenVPN) vpn=$((vpn + 1)) ;; '') return 1 ;; esac
		case "$(config_n_get "$node_id" protocol)" in _*) return 1 ;; esac
	done
	[ "$vpn" != 1 ] || return 1
	printf '%s\n' "$backup"
}

eval_set_val() {
	for i in $@; do
		for j in $i; do
			eval $j
		done
	done
}

eval_unset_val() {
	for i in $@; do
		for j in $i; do
			eval unset $j
		done
	done
}

lua_api() {
	local func=${1}
	[ -z "${func}" ] && {
		echo "nil"
		return
	}
	echo $(lua -e "local api = require 'luci.passwall.api' print(api.${func})")
}

eval_cache_var() {
	[ -s "$TMP_PATH/var" ] && . "$TMP_PATH/var"
}

del_cache_var() {
	local key="${1}"
	[ -n "${key}" ] && [ -f "${TMP_PATH}/var" ] && {
		sed -i "/^${key}=/d" "$TMP_PATH/var" >/dev/null 2>&1
	}
}

set_cache_var() {
	local key="${1}"
	shift 1
	[ -n "${key}" ] && {
		del_cache_var ${key}
		local val="$@"
		[ -n "${val}" ] && {
			[ ! -d $TMP_PATH ] && mkdir -p $TMP_PATH
			printf '%s=%s\n' "$key" "$(shell_quote "$val")" >> "$TMP_PATH/var"
			eval "$key=\$val"
		}
	}
}

get_cache_var() {
	[ -n "$1" ] && [ -s "$TMP_PATH/var" ] && (
		. "$TMP_PATH/var"
		eval "printf '%s' \"\${$1-}\""
	)
}

first_type() {
	[ "${1#/}" != "$1" ] && [ -x "$1" ] && echo "$1" && return
	for p in "/bin/$1" "/usr/bin/$1" "${TMP_BIN_PATH:-/tmp}/$1"; do
		[ -x "$p" ] && echo "$p" && return
	done
	command -v "$1" 2>/dev/null || command -v "$2" 2>/dev/null
}

get_enabled_anonymous_secs() {
	uci -q show "${CONFIG}" | grep "${1}\[.*\.enabled='1'" | cut -d '.' -sf2
}

get_geoip() {
	local geo_output_path="$TMP_PATH2/geo_output"
	mkdir -p ${geo_output_path}
	local geoip_code="$1"
	local geoip_type_flag=""
	local output_path="${geo_output_path}/geoip-${geoip_code}-$2"
	[ ! -s "${output_path}" ] && {
		local geoip_path="$(config_n_get @global_rules[0] v2ray_location_asset)"
		geoip_path="${geoip_path%*/}/geoip.dat"
		local bin="$(first_type $(config_n_get @global_app[0] geoview_file) geoview)"
		[ -n "$bin" ] && [ -s "$geoip_path" ] || { echo ""; return; }
		case "$2" in
			"ipv4") geoip_type_flag="-ipv6=false" ;;
			"ipv6") geoip_type_flag="-ipv4=false" ;;
		esac
		"$bin" -input "$geoip_path" -list "$geoip_code" $geoip_type_flag -lowmem=true -output ${output_path}
	}
	[ -s "${output_path}" ] && cat "${output_path}"
}

get_host_ip() {
	local host=$2
	local count=$3
	[ -z "$count" ] && count=3
	local isip=""
	local ip=""
	if [ "$1" = "ipv6" ]; then
		host=${host#[}
		host=${host%]}
		printf '%s' "$host" | grep -qE "^($IPv4_REGEX)$" && return 1
		isip=$(printf '%s' "$host" | grep -E "^($IPv6_REGEX)$")
		[ -n "$isip" ] && ip=$isip
	else
		case "$host" in *:*) return 1 ;; esac
		isip=$(printf '%s' "$host" | grep -E "^($IPv4_REGEX)$")
		[ -n "$isip" ] && ip=$isip
	fi
	[ -z "$isip" ] && {
		if [ -s /tmp/passwall_switch_guard ]; then
			# The system resolver is blocked during transitions. Only the startup
			# process group may resolve the node's bootstrap hostname upstream.
			case "$host" in ''|-*|*[!A-Za-z0-9_.-]*) return 1 ;; esac
			local rr=1 query=A response candidate resolver
			[ "$1" = ipv6 ] && { rr=28; query=AAAA; }
			resolver=$(awk '$1 == "nameserver" && $2 !~ /^(127\.|::1$)/ {print $2; exit}' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null)
			[ -n "$resolver" ] || resolver=223.5.5.5
			response=$(run_as_direct_gid timeout 4 nslookup -type="$query" "$host" "$resolver" 2>/dev/null)
			for candidate in $(printf '%s\n' "$response" | awk '/^Name:/ {answer=1} answer && /^Address/ {print $NF}'); do
				if [ "$rr" = 1 ]; then
					printf '%s\n' "$candidate" | grep -E "^($IPv4_REGEX)$" && return 0
				else
					printf '%s\n' "$candidate" | grep -E "^($IPv6_REGEX)$" && return 0
				fi
			done
			response=$(run_as_direct_gid curl -4 -fsS --connect-timeout 3 --max-time 5 \
				-H 'accept: application/dns-json' \
				"https://1.1.1.1/dns-query?name=${host}&type=${rr}" 2>/dev/null) || return 1
			for candidate in $(printf '%s' "$response" | jsonfilter -e "@.Answer[@.type=${rr}].data"); do
				if [ "$rr" = 1 ]; then
					printf '%s\n' "$candidate" | grep -E "^($IPv4_REGEX)$" && return 0
				else
					printf '%s\n' "$candidate" | grep -E "^($IPv6_REGEX)$" && return 0
				fi
			done
			return 1
		fi
		local t=4
		[ "$1" = "ipv6" ] && t=6
		local vpsrip=$(resolveip -$t -t "$count" "$host" | awk 'NR==1{print}')
		ip=$vpsrip
	}
	[ -n "$ip" ] && echo "$ip"
}

get_node_host_ip() {
	local ip
	local address=$(config_n_get $1 address)
	[ -n "$address" ] && {
		local use_ipv6=$(config_n_get $1 use_ipv6)
		local network_type="ipv4"
		[ "$use_ipv6" = "1" ] && network_type="ipv6"
		ip=$(get_host_ip $network_type $address)
	}
	echo $ip
}

get_ip_port_from() {
	local __host=${1}; shift 1
	local __ipv=${1}; shift 1
	local __portv=${1}; shift 1
	local __ucipriority=${1}; shift 1

	local val1="$__host" val2
	case "$__host" in
		*\#*) val1=${__host%#*}; val2=${__host##*#} ;;
		\[*\]:*) val1=${__host%\]:*}; val2=${__host##*:} ;;
		*:*:*) ;;
		*:*) val1=${__host%:*}; val2=${__host##*:} ;;
	esac
	if [ -n "${__ucipriority}" ]; then
		val2=$(config_n_get "$__host" port "$val2")
		val1=$(config_n_get "$__host" address "$val1")
	fi
	val1=${val1#[}
	val1=${val1%]}
	eval "${__ipv}=\$val1; ${__portv}=\$val2"
}

parse_doh() {
	local __doh=$1 __url_var=$2 __host_var=$3 __port_var=$4 __bootstrap_var=$5
	__doh=$(printf '%s' "$__doh" | tr -d ' \t\n')
	local __url=${__doh%%,*}
	local __bootstrap=${__doh#*,}
	[ "$__bootstrap" = "$__doh" ] && __bootstrap=""
	local __host_port=$(lua_api "get_domain_from_url(\"${__url}\")")
	local __host __port
	if echo "${__host_port}" | grep -q '^\[.*\]:[0-9]\+$'; then
		__host=${__host_port%%]:*}]
		__port=${__host_port##*:}
	elif echo "${__host_port}" | grep -q ':[0-9]\+$'; then
		__host=${__host_port%:*}
		__port=${__host_port##*:}
	else
		__host=${__host_port}
		__port=443
	fi
	__host=${__host#[}
	__host=${__host%]}
	if [ "$(lua_api "is_ip(\"${__host}\")")" = "true" ]; then
		__bootstrap=${__host}
	fi
	__bootstrap=${__bootstrap#[}
	__bootstrap=${__bootstrap%]}
	eval "${__url_var}='${__url}' ${__host_var}='${__host}' ${__port_var}='${__port}' ${__bootstrap_var}='${__bootstrap}'"
}

host_from_url(){
	local f="${1}"
	f=${f#*://}
	f=${f%%[/?#]*}
	f=${f##*@}
	case "$f" in
		\[*\]*) f=${f#\[}; f=${f%%\]*} ;;
		*) f=${f%%:*} ;;
	esac
	printf '%s' "$f"
}

hosts_foreach() {
	local __hosts
	eval "__hosts=\$${1}"; shift 1
	local __func=${1}; shift 1
	local __default_port=${1}; shift 1
	local __ret=1

	[ -z "${__hosts}" ] && return 0
	local __ip __port
	for __host in $(echo $__hosts | sed 's/[ ,]/\n/g'); do
		get_ip_port_from "$__host" "__ip" "__port"
		eval "$__func \"${__host}\" \"\${__ip}\" \"\${__port:-${__default_port}}\" \"$@\""
		__ret=$?
		[ ${__ret} -ge ${ERROR_NO_CATCH:-1} ] && return ${__ret}
	done
	return 0
}

check_host() {
	local f=${1}
	a=$(echo $f | grep "\/")
	[ -n "$a" ] && return 1
	# 判断是否包含汉字~
	local tmp=$(echo -n $f | awk '{print gensub(/[!-~]/,"","g",$0)}')
	[ -n "$tmp" ] && return 1
	return 0
}

normalize_dns() {
	local s="$1"
	local addr port="${2-}"
	case "$s" in
		\[*\]:*)
			# [ip6]:port
			addr="${s%\]:*}"
			addr="${addr#\[}"
			port="${s##*:}"
		;;
		*\#*)
			# ip4#port or ip6#port
			addr="${s%\#*}"
			port="${s##*\#}"
		;;
		*.*:*)
			# ip4:port
			addr="${s%:*}"
			port="${s##*:}"
		;;
		\[*\])
			# [ip6]
			addr="${s#\[}"
			addr="${addr%\]}"
		;;
		*)
			addr="$s"
		;;
	esac
	[ -n "$port" ] && echo "${addr}#${port}" || echo "$addr"
}

format_dns() {
	local dns="${1%%#*}"
	local port="${1#*#}"
	[ "$port" = "$1" ] && port="${2-53}"
	case "$dns" in
		*:*) echo "[$dns]:$port" ;;
		*)   echo "$dns:$port" ;;
	esac
}

chinadns_direct_upstream() {
	case "$1" in
		udp|tcp) printf '%s://%s\n' "$1" "$(normalize_dns "$(config_n_get @global[0] direct_dns 223.5.5.5:53)")" ;;
		*) printf '%s\n' "$2" ;; # A bare address follows the incoming transport in Auto mode.
	esac
}

# Return the family, numeric address and transport only when the selected
# direct DNS upstream is a local port 53 listener. ip canonicalizes IPv6 too.
local_dns_upstream() {
	local endpoint="$1" proto=udp family=4 addr
	case "$endpoint" in
		udp://*|tcp://*) proto=${endpoint%%://*}; endpoint=${endpoint#*://} ;;
	esac
	endpoint=$(normalize_dns "$endpoint" 53)
	[ "${endpoint##*#}" = 53 ] || return 0
	addr=${endpoint%#*}
	case "$addr" in ''|*[!0-9a-fA-F:.]*) return 0 ;; *:*) family=6 ;; esac
	ip "-$family" route get "$addr" 2>/dev/null | awk -v family="$family" -v proto="$proto" \
		'$1 == "local" && / dev lo( |$)/ { print family, $2, proto; exit }'
}

# Use the same LAN CIDRs as the firewall. A trusted resolver on this router
# or in a configured direct network must remain reachable from that network.
trusted_dns_is_local() {
	local addr=${1%%#*} family=4 lan_device
	case "$addr" in *:*) family=6 ;; esac
	ip "-$family" route get "$addr" 2>/dev/null | grep -q '^local ' && return 0
	lan_device=$(uci -q -p /tmp/state get network.lan.ifname)
	{
		if [ "$family" = 6 ]; then gen_lanlist_6; else gen_lanlist; fi
		if [ -n "$lan_device" ]; then
			ip -o "-$family" addr show dev "$lan_device" | awk '{print $4}'
		fi
	} | DNS_ADDRESS="$addr" lua -e '
		local ip = require "luci.ip"
		local addr = ip.new(os.getenv("DNS_ADDRESS"))
		for line in io.lines() do
			local cidr = line:match("^%s*([^%s#]+)")
			local net = cidr and ip.new(cidr)
			if net and addr and net:contains(addr) then os.exit(0) end
		end
		os.exit(1)
	'
}

chinadns_local_tcp_upstreams() {
	[ "$ENABLED_DEFAULT_ACL" = 1 ] && [ -n "$NODE" ] && [ -n "$DNS_REDIRECT_PORT" ] || return 0
	local upstream
	for upstream in $CHINADNS_AUTO_UPSTREAM $CHINADNS_LOCAL_TRUSTED_TCP; do
		local_dns_upstream "tcp://$upstream"
	done | awk '!seen[$0]++'
}

check_port_exists() {
	local port=$1
	local protocol=$2
	[ -n "$protocol" ] || protocol="tcp,udp"
	local result=
	if [ "$protocol" = "tcp" ]; then
		result=$(netstat -tln | grep -c ":$port ")
	elif [ "$protocol" = "udp" ]; then
		result=$(netstat -uln | grep -c ":$port ")
	elif [ "$protocol" = "tcp,udp" ]; then
		result=$(netstat -tuln | grep -c ":$port ")
	elif [ "$protocol" = dns2socks ]; then
		# DNS2SOCKS binds without SO_REUSEADDR. A previous connection in
		# TIME_WAIT can block bind() even when neither protocol is listening.
		set -- /proc/net/tcp /proc/net/udp
		[ ! -r /proc/net/tcp6 ] || set -- "$@" /proc/net/tcp6
		[ ! -r /proc/net/udp6 ] || set -- "$@" /proc/net/udp6
		result=$(awk -v port="$(printf ':%04X$' "$port")" '$2 ~ port {n++} END {print n+0}' "$@")
	fi
	echo "${result}"
}

get_new_port() {
	local default_start_port=2001
	local min_port=1025
	local max_port=49151
	local port="$1" # Required parameter; please pass "auto" if you want it to be automatic.
	local protocol=$(echo "$2" | tr 'A-Z' 'a-z')
	local is_auto
	if [ "$port" = "auto" ]; then
		is_auto=1
		local last_get_new_port_auto=$(get_cache_var "last_get_new_port_auto")
		if [ -n "$last_get_new_port_auto" ]; then
			port=$(expr "$last_get_new_port_auto" + 1)
		else
			port=$default_start_port
		fi
	fi
	([ "$port" -lt "$min_port" ] || [ "$port" -gt "$max_port" ]) && port=$default_start_port
	local start_port=$port
	while :; do
		local result=$(check_port_exists "$port" "$protocol")
		if [ "$is_auto" = "1" ] && [ -n "$(get_cache_var "get_port_${port}")" ]; then
			# The port has already been allocated, continue to the next port.
			result=1
		fi
		[ "$result" = "0" ] && break
		if [ "$port" -lt "$max_port" ]; then
			# If the port is smaller than the maximum port, increment by 1 and continue.
			port=$(expr "$port" + 1)
		else
			port=$min_port
		fi
		[ "$port" -eq "$start_port" ] && return 1
	done
	if [ "$is_auto" = "1" ]; then
		# Set cache to prevent the port from being allocated again.
		set_cache_var "get_port_${port}" "1"
		set_cache_var "last_get_new_port_auto" "$port"
	fi
	echo "$port"
}

check_ver() {
	local version1="$1"
	local version2="$2"
	local i v1 v1_1 v1_2 v1_3 v2 v2_1 v2_2 v2_3
	local old_ifs="$IFS"
	IFS='.'
	set -- $version1; v1_1=${1:-0}; v1_2=${2:-0}; v1_3=${3:-0}
	set -- $version2; v2_1=${1:-0}; v2_2=${2:-0}; v2_3=${3:-0}
	IFS="$old_ifs"
	for i in 1 2 3; do
		eval v1=\$v1_$i
		eval v2=\$v2_$i
		if [ "$v1" -gt "$v2" ]; then
			# $1 大于 $2
			echo 0
			return
		elif [ "$v1" -lt "$v2" ]; then
			# $1 小于 $2
			echo 1
			return
		fi
	done
	# $1 等于 $2
	echo 255
}

has_1_65535() {
	local val="$1"
	val=${val//:/-}
	case ",$val," in
		*,1-65535,*) return 0 ;;
		*) return 1 ;;
	esac
}

add_ip2route() {
	local ip=$(get_host_ip "ipv4" $1)
	[ -z "$ip" ] && {
		echolog "  - 无法解析[${1}]，路由表添加失败！"
		return 1
	}
	local remarks="${1}"
	[ "$remarks" != "$ip" ] && remarks="${1}(${ip})"

	local gateway device
	network_get_gateway gateway "$2"
	network_get_device device "$2"
	[ -z "${device}" ] && device=$(ubus call "network.interface.$2" status 2>/dev/null | jsonfilter -e '@.device' 2>/dev/null)
	[ -z "${device}" ] && [ -d "/sys/class/net/$2" ] && device="$2"
	[ -z "${device}" ] && device="$2"

	if [ -n "${gateway}" ]; then
		if route add -host "$ip" gw "$gateway" dev "$device" >/dev/null 2>&1; then
			printf '%s\n' "$ip" >> "$TMP_ROUTE_PATH/$device"
			echolog "  - [${remarks}]添加到接口[${device}]路由表成功！"
		else
			echolog "  - [${remarks}]添加到接口[${device}]路由表失败！"
			return 1
		fi
	else
		echolog "  - [${remarks}]添加到接口[${device}]路由表失败！原因是找不到[${device}]网关。"
		return 1
	fi
}

delete_ip2route() {
	[ -d "${TMP_ROUTE_PATH}" ] && {
		local interface
		for interface in $(ls ${TMP_ROUTE_PATH}); do
			for ip in $(cat ${TMP_ROUTE_PATH}/${interface}); do
				route del -host ${ip} dev ${interface} >/dev/null 2>&1
			done
		done
	}
}

shell_quote() {
	printf "'"
	printf '%s' "$1" | sed "s/'/'\\\\''/g"
	printf "'"
}

get_process_start_time() {
	sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'
}

run_as_direct_gid() {
	lua "$APP_PATH/direct_worker.lua" "$DIRECT_GID" "$@"
}

ln_run() {
	local file_func=${1}
	local ln_name=${2}
	local output=${3}

	shift 3;
	case "$ln_name" in
		dnsmasq*) set -- -k "$@" ;;
		haproxy) set -- -db "$@" ;;
	esac
	if [  "${file_func%%/*}" != "${file_func}" ]; then
		[ ! -L "${file_func}" ] && {
			ln -s "${file_func}" "${TMP_BIN_PATH}/${ln_name}" >/dev/null 2>&1
			file_func="${TMP_BIN_PATH}/${ln_name}"
		}
		[ -x "${file_func}" ] || {
			echolog "  - ${ln_name} 没有执行权限，无法启动。"
			return 1
		}
	fi
	[ -n "${file_func}" ] || {
		echolog "  - 找不到 ${ln_name}，无法启动..."
		return 1
	}

	# Grant upstream access only to the network workers. Configuration generation
	# and ubus calls retain root's primary group and normal OpenWrt ACL identity.
	set -- "$file_func" "$@"
	if [ -s /tmp/passwall_switch_guard ] || [ "$PROBE_WORKER" = 1 ]; then
		set -- lua "$APP_PATH/direct_worker.lua" "$DIRECT_GID" "$@"
	fi
	# Background an executable. A redirected ash function keeps copies of the
	# caller's stdout/stderr open and can prevent apk post-upgrade from finishing.
	"$@" </dev/null >"$output" 2>&1 &
	local pid=$!

	[ "$NO_REC_PROCESS" = "1" ] && return
	local process_file=$(mktemp "$TMP_SCRIPT_FUNC_PATH/XXXXXX")
	local arg
	{
		printf '%s\n' "$pid" "$(get_process_start_time "$pid")"
		printf '%s' "$(shell_quote "$1")"
		shift
		for arg in "$@"; do
			printf ' %s' "$(shell_quote "$arg")"
		done
		printf ' >%s 2>&1\n' "$(shell_quote "$output")"
	} > "$process_file"
}

# Restart only the failed member of a probe, preserving its siblings (for
# example the OpenVPN pre-proxy). The record was shell-quoted by ln_run.
ensure_recorded_process() {
	local file="$1" pid started cmd
	{ read -r pid; read -r started; } < "$file" || return 1
	[ -n "$started" ] && [ "$(get_process_start_time "$pid")" = "$started" ] && return 0
	cmd=$(sed '1,2d' "$file")
	[ -n "$cmd" ] || return 1
	# Probe records from earlier versions lack the GID launcher.
	lua "$APP_PATH/direct_worker.lua" "$DIRECT_GID" /bin/sh -c "exec $cmd" </dev/null >/dev/null 2>&1 &
	pid=$!
	printf '%s\n' "$pid" "$(get_process_start_time "$pid")" "$cmd" > "$file"
}

kill_all() {
	kill -9 $(pidof "$@") >/dev/null 2>&1
}

gen_lanlist() {
	cat $USER_RULES_PATH/lanlist_ipv4 | tr -s '\n' | grep -v "^#"
}

gen_lanlist_6() {
	cat $USER_RULES_PATH/lanlist_ipv6 | tr -s '\n' | grep -v "^#"
}

get_firewall_zone_devices() {
	local zone section network device devices
	for zone in "$@"; do
		case "$zone" in
			*[!A-Za-z0-9_.-]*|"") continue ;;
		esac
		for section in $(uci -q show firewall | sed -n "s/^firewall\.\([^.=]*\)\.name='${zone}'$/\1/p"); do
			devices=$(uci -q get "firewall.${section}.device")
			for device in $devices; do
				case "$device" in
					*[!A-Za-z0-9_.:-]*|"") ;;
					*) echo "$device" ;;
				esac
			done
			for network in $(uci -q get "firewall.${section}.network"); do
				device=""
				network_get_device device "$network"
				[ -z "$device" ] && device=$(uci -q get "network.${network}.device")
				case "$device" in
					*[!A-Za-z0-9_.:-]*|"") ;;
					*) echo "$device" ;;
				esac
			done
		done
	done | awk '!seen[$0]++'
}

get_wan_ips() {
	local family="$1"
	local NET_ADDR
	local iface addr addrs
	local INTERFACES=$(ubus call network.interface dump | jsonfilter -e \
			'@.interface[!(@.interface ~ /lan/) && @.route[0]].interface')
	for iface in $INTERFACES; do
		if [ "$family" = "ip6" ]; then
			network_get_ipaddrs6 addrs "$iface"
		else
			network_get_ipaddrs addrs "$iface"
		fi
		for addr in $addrs; do
			case "$addr" in
				""|0.0.0.0|::|fe80:*) continue ;;
			esac
			case " $NET_ADDR " in
				*" $addr "*) ;;
				*) NET_ADDR="${NET_ADDR:+$NET_ADDR }$addr" ;;
			esac
		done
	done
	echo "$NET_ADDR"
}

get_local_ips() {
	local family="$1"
	local ALL_IPS WAN_IPS ip NET_ADDR
	if [ "$family" = "ip6" ]; then
		ALL_IPS=$(ip -o -6 addr show scope global | awk '{print $4}' | cut -d/ -f1)
		WAN_IPS=$(get_wan_ips ip6)
	else
		ALL_IPS=$(ip -o -4 addr show scope global | awk '{print $4}' | cut -d/ -f1)
		WAN_IPS=$(get_wan_ips ip4)
	fi
	# 补充回环（scope global 不包含）
	[ "$family" = "ip6" ] && ALL_IPS="$ALL_IPS ::1"
	[ "$family" != "ip6" ] && ALL_IPS="$ALL_IPS 127.0.0.1"
	for ip in $ALL_IPS; do
		case "$ip" in
			""|0.0.0.0|::) continue ;;
		esac
		case " $WAN_IPS " in
			*" $ip "*) continue ;;
		esac
		case " $NET_ADDR " in
			*" $ip "*) ;;
			*) NET_ADDR="${NET_ADDR:+$NET_ADDR }$ip" ;;
		esac
	done
	for ip in $NET_ADDR; do
		echo "$ip"
	done
}
