#!/usr/bin/env python3
"""Exercise the production global/ACL launch paths with disposable UCI and worker stubs."""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / 'luci-app-passwall/root/usr/share/passwall'
# Source functions without running the OpenWrt entry point or modifying a host service.
FUNCTIONS = '\n'.join(function
    for filename in ('utils.sh', 'app.sh')
    for function in re.findall(r'^\w+\(\) \{[^\n]*\n.*?^\}', (SCRIPTS / filename).read_text(), re.M | re.S))

FIXTURE = r'''
CONFIG=passwall
NODE=global_node
REDIRECT_LIST=xray
TPROXY_LIST=xray
PROXY_IPV6=0
ENABLED_DEFAULT_ACL=1
DNS_REDIRECT=1
DNS_CACHE=0
REDIR_PORT=1041
NEXT_DNS_LISTEN_PORT=15353
LOCAL_DNS=192.0.2.10
TMP_PATH=$1
TMP_PATH2=$TMP_PATH/cache
USER_RULES_PATH=$2/rules
TMP_ACL_PATH=$TMP_PATH/acl
GLOBAL_ACL_PATH=$TMP_ACL_PATH/default
APP_PATH=$TMP_PATH/bin
mkdir -p "$APP_PATH" "$GLOBAL_ACL_PATH"
printf '#!/bin/sh\nexit 0\n' > "$APP_PATH/lease2hosts.sh"
chmod +x "$APP_PATH/lease2hosts.sh"
# Distinct nodes share the same test DNS IP. 'repeat' must reuse node_a's relay.
uci() {
    local id
    case "$*" in
        "-q -p /tmp/state get network.lan.ifname") echo br-test ;;
        "show passwall")
            for id in a b repeat inherited ${EXTRA_ACL:-}; do echo "passwall.$id=acl_rule"; done ;;
        "-q show passwall."*)
            id=${3#passwall.}
            if [ "$id" = inherited ]; then echo "passwall.$id.use_global_config=1"; return; fi
            local remote="$REMOTE_DNS" value
            case "$id" in a|repeat|alternate) value=node_a ;; b) value=node_b ;; esac
            if [ "$id" = alternate ]; then remote=198.18.0.53#6353; fi
            for entry in mode=1 node=$value dns_mode=tcp dns_shunt=$DNS_SHUNT remote_dns=$remote; do
                echo "passwall.$id.$entry"
            done ;;
        "-q get passwall."*.enabled) echo 1 ;;
        "-q get passwall."*.type) echo Xray ;;
        "-q get passwall."*.protocol) echo vless ;;
        "-q get passwall.@global[0].node_socks_port") echo 11070 ;;
        "-q get passwall."*node*) case "$3" in *.node_a|*.node_b|*.global_node) echo nodes ;; esac ;;
    esac
}
ip() {
    case "$*" in
        "-4 route get 127.0.0.1") echo 'local 127.0.0.1 dev lo' ;;
        "-6 route get ::1") echo 'local ::1 dev lo' ;;
        "-o -4 addr show dev br-test") echo '2: br-test inet 198.19.20.1/24 scope global' ;;
    esac
}
echolog() { :; }
json_init() { :; }
json_add_string() { :; }
if [ "$KERNEL_PORTS" != 1 ]; then
    check_port_exists() { echo 0; }
elif ! command -v netstat >/dev/null; then
    netstat() { ss "$@"; }
fi
# This fixture captures launch arguments. The wire test invokes the actual
# readiness probe on the PID and sockets of each real replacement worker.
wait_dns2socks() { return 0; }
first_type() { echo "$1"; }
chinadns-ng() { echo "ChinaDNS-NG $CHINA_VERSION"; }
lua() {
    # Record the exact upstreams handed to the ChinaDNS config generator.
    case "${1##*/}" in
        -e)
            # Mirror LuCI's CIDR membership primitive. Run the shell's real LAN
            # list selection, local route and interface address handling.
            python3 -c 'import ipaddress as ip, os, sys
addr = ip.ip_address(os.environ["DNS_ADDRESS"])
sys.exit(0 if any(addr in ip.ip_network(line.strip(), strict=False) for line in sys.stdin if line.strip()) else 1)' ;;
        helper_chinadns_add.lua) printf '%s\n' "$*" >> "$TMP_PATH/china" ;;
        helper_dnsmasq.lua) [ "$2" != add_rule ] || printf '%s\n' "$*" >> "$TMP_PATH/dnsmasq" ;;
    esac
}
ln_run() {
    # This boundary is after format_dns, cache flags and SOCKS address selection.
    case "${1##*/}" in
        dns2socks) printf '%s\n' "$*" >> "$TMP_PATH/relays" ;;
        dnsmasq) case "$2" in dnsmasq_trusted_*) printf '%s\n' "$*" >> "$TMP_PATH/compat" ;; esac ;;
        chinadns-ng) [ "$4" != -b ] || printf '%s\n' "$*" >> "$TMP_PATH/bridges" ;;
    esac
}
run_xray() {
    local node socks_address socks_port
    eval_set_val "$@"
    printf '%s %s:%s\n' "$node" "$socks_address" "$socks_port" >> "$TMP_PATH/nodes"
}
start_global || exit 1
start_dns || exit 1
acl_app || exit 1
printf '%s\n' "$NODE_DNS_UPSTREAM" "$(get_cache_var ACL_inherited_dns_port)" "$DNS_REDIRECT_PORT" "$CHINADNS_LOCAL_TRUSTED_TCP" > "$TMP_PATH/state"
'''


def generate(backend, way, upstream='198.18.0.53#5353', extra_acl='', shunt='chinadns-ng', filter_ipv6='0', version='2025.08.09', kernel_ports=False):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        env = {'PATH': os.environ['PATH'], 'LC_ALL': 'C', 'USE_TABLES': backend, 'DNS_SHUNT': shunt, 'FILTER_PROXY_IPV6': filter_ipv6,
               'TCP_PROXY_WAY': way, 'DNS_MODE': 'tcp', 'REMOTE_DNS': upstream, 'EXTRA_ACL': extra_acl, 'CHINA_VERSION': version,
               'KERNEL_PORTS': str(int(kernel_ports)),
               'nftflag': str(int(backend == 'nftables'))}
        proc = subprocess.run(['bash', '-c', FUNCTIONS + '\n' + FIXTURE, 'fixture', temp, str(SCRIPTS)],
                              env=env, text=True, capture_output=True)
        if proc.returncode or proc.stderr:
            raise AssertionError(proc.stderr or f'fixture exited {proc.returncode}')
        nodes = dict(x.split() for x in (root / 'nodes').read_text().splitlines())

        def rows(filename):
            path = root / filename
            return [line.split() for line in path.read_text().splitlines()] if path.exists() else []

        def options(filename, *keys):
            return {args[args.index('-FLAG') + 1]: tuple(args[args.index(key) + 1] for key in keys)
                    for args in rows(filename)}

        china = options('china', '-DNS_LOCAL', '-DNS_TRUST')
        relay_args = rows('relays')
        assert all('/d' in args[3:-3] for args in relay_args), relay_args
        relays = [args[-3:] for args in relay_args]
        bridges = {args[args.index('-l') + 1]: args for args in rows('bridges')}
        dnsmasq = options('dnsmasq', '-TUN_DNS', '-CHINADNS_DNS')
        return nodes, china, relays, (root / 'state').read_text().splitlines(), bridges, dnsmasq, rows('compat')


def local_listener(upstream):
    return upstream.partition('?')[0].removeprefix('tcp://').replace('#', ':')


def check(backend, way, upstream_address='198.18.0.53', version='2025.08.09'):
    upstream_port = 53 if way == 'redirect' else 5353
    nodes, china, relays, state, bridges, _, compat = generate(
        backend, way, upstream=f'{upstream_address}#{upstream_port}', version=version)
    bootstrap, inherited_port, global_dns_port, local_trust = state
    assert not bridges and not local_trust
    assert nodes.keys() == {'global_node', 'node_a', 'node_b'}, nodes
    assert len(set(nodes.values())) == 3 and nodes['global_node'] == '127.0.0.1:11070', nodes
    assert bootstrap == '192.0.2.10' and inherited_port == global_dns_port and global_dns_port
    assert set(china) == {'default', 'a', 'b', 'repeat'}, china
    assert len(relays) == 3, relays
    for flag, node in [('default', 'global_node'), ('a', 'node_a'), ('b', 'node_b'), ('repeat', 'node_a')]:
        direct, trust = china[flag]
        assert direct.removesuffix('#53') == bootstrap, (flag, direct)
        listener = local_listener(trust)
        if '2024.04.27' <= version < '2024.09.08':
            bridge = next(args for args in compat if '--port=' + listener.split(':')[1] in args)
            assert '--listen-address=127.0.0.1' in bridge and '--no-resolv' in bridge
            listener, = [v.removeprefix('--server=').replace('#', ':') for v in bridge if v.startswith('--server=')]
        assert trust.endswith('?count=1') == (version >= '2024.09.08'), trust
        host = f'[{upstream_address}]' if ':' in upstream_address else upstream_address
        expected = [nodes[node], f'{host}:{upstream_port}', listener]
        assert listener.startswith('127.0.0.1:') and expected in relays, (flag, expected, relays)
    assert china['a'][1] == china['repeat'][1]
    assert len(compat) == (3 if '2024.04.27' <= version < '2024.09.08' else 0)
    return nodes, china, relays, [args[3:] for args in compat]


def check_native_socks():
    # A minimal install may use a remote native SOCKS node or an existing
    # local SOCKS service. Capture argv with a NUL delimiter to preserve auth.
    shell = r'''
CHINADNS_TCP_REUSE=count
wait_dns2socks() { return 0; }
trusted_dns_is_local() { return 1; }
first_type() { echo "$1"; }
config_get_type() { echo "$KIND"; }
config_n_get() {
    case "$2" in
        type) echo Socks ;; port) echo 1088 ;; address) echo node.example ;;
        username) printf '%s' "$TEST_USER" ;; password) printf '%s' "$TEST_PASSWORD" ;;
    esac
}
get_host_ip() {
    [ "$2" = node.example ] && [ "$1" = "$FAMILY" ] && printf '%s' "$TEST_IP"
}
ln_run() { printf '%s\0' "$@"; }
run_trusted_tcp_dns test 11070 15555 198.18.0.53#53 raw_node
'''
    for kind, family, address, target in [('nodes', 'ipv4', '192.0.2.8', '192.0.2.8:1088'),
                                           ('nodes', 'ipv6', '2001:db8::8', '[2001:db8::8]:1088'),
                                           ('socks', '', '', '127.0.0.1:1088'), ('nodes', '', '', None)]:
        env = {'PATH': os.environ['PATH'], 'KIND': kind, 'FAMILY': family, 'TEST_IP': address,
               'TEST_USER': "fixture 'user'", 'TEST_PASSWORD': 'fixture "pass" *'}
        result = subprocess.run(['bash', '-c', FUNCTIONS + '\n' + shell], env=env, capture_output=True)
        if target is None:
            assert result.returncode and not result.stdout
            continue
        auth = ['/u:' + env['TEST_USER'], '/p:' + env['TEST_PASSWORD']] if kind == 'nodes' else []
        args = result.stdout.decode().split('\0')[:-1]
        assert not result.returncode and args == ['dns2socks', 'dns2socks_test', '/dev/null', *auth,
                                                  '/d', target, '198.18.0.53:53', '127.0.0.1:15555']


def check_failed_worker_log():
    # Exercise the actual launcher and log writer with a non-executable binary.
    shell = '''
TMP_BIN_PATH=$1
TMP_SCRIPT_FUNC_PATH=$1
LOG_FILE=$1/passwall.log
ln_run "$1/binary" dns2socks_test /dev/null /u:fixture-user /p:fixture-password
'''
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'binary').touch(mode=0o600)
        result = subprocess.run(['bash', '-c', FUNCTIONS + shell, 'fixture', directory],
                                capture_output=True, text=True, timeout=5)
        assert result.returncode == 1 and not result.stderr, result
        log = (root / 'passwall.log').read_text()
        assert 'dns2socks_test' in log
        assert 'fixture-user' not in log and 'fixture-password' not in log


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wire', metavar=('CHINADNS_NG', 'DNS2SOCKS'), nargs=2, type=Path,
                        help='also run real binaries under sudo on Linux in isolated network namespaces')
    args = parser.parse_args()
    check_failed_worker_log()
    check_native_socks()
    version = '2025.08.09'
    if args.wire:
        banner = subprocess.check_output([str(args.wire[0].resolve(strict=True)), '-V'], stderr=subprocess.STDOUT,
                                         text=True, timeout=5)
        version = re.search(r'ChinaDNS-NG (\d{4}\.\d{2}\.\d{2})', banner).group(1)
    cases = [(backend, way, '198.18.0.53') for backend in ('iptables', 'nftables') for way in ('redirect', 'tproxy')]
    cases.append(('nftables', 'tproxy', '2001:2::53'))
    for backend, way, address in cases:
        launch = check(backend, way, address, version)
        if args.wire:
            command = ['unshare', '--net', sys.executable, str(Path(__file__).with_name('trusted_dns_wire.py')),
                       backend, way, *(str(binary.resolve(strict=True)) for binary in args.wire)]
            subprocess.run(command, input=json.dumps(launch), text=True, check=True, timeout=45)
    if args.wire:
        subprocess.run(['unshare', '--net', sys.executable, str(Path(__file__).with_name('trusted_dns_wire.py')),
                        'restart', version, *(str(binary.resolve(strict=True)) for binary in args.wire)],
                       check=True, timeout=45)
    # Cover each supported connection-reuse behavior in the ordinary offline check.
    for release in ('2024.04.13', '2024.07.21', '2024.09.08'):
        check('nftables', 'redirect', version=release)
    nodes, china, relays, *_ = generate('nftables', 'redirect', extra_acl='alternate')
    assert len(relays) == 4, relays
    assert china['a'][1] != china['alternate'][1]
    alternate = local_listener(china['alternate'][1])
    assert [nodes['node_a'], '198.18.0.53:6353', alternate] in relays
    for address in ('127.0.0.1#53', '::1#53', '192.168.10.53#5353', 'fd00::53#5353', '198.19.20.53#53'):
        _, china, relays, state, bridges, _, _ = generate('iptables', 'tproxy', upstream=address)
        assert not relays and set(state[3].split()) == {address}, (address, relays, state)
        for _, trust in china.values():
            assert '?' not in trust
            port = local_listener(trust).split(':')[1]
            args = bridges[port]
            assert args[args.index('-t') + 1] == 'tcp://' + address and args[args.index('-b') + 1] == '127.0.0.1'
    for filtering in ('0', '1'):
        nodes, china, relays, _, bridges, dnsmasq, _ = generate('nftables', 'redirect', shunt='dnsmasq', filter_ipv6=filtering)
        assert not china and len(relays) == 3
        for rule, node in [('default', 'global_node'), ('a', 'node_a'), ('b', 'node_b'), ('repeat', 'node_a')]:
            tun, china_front = dnsmasq[rule]
            assert china_front == '0'
            if rule == 'default':
                args = bridges[tun.split('#')[1]]
                assert ('-N' in args) == (filtering == '1')
                tun = args[args.index('-t') + 1].removeprefix('tcp://')
            assert [nodes[node], '198.18.0.53:5353', local_listener(tun)] in relays, (rule, tun, relays)
    print('PASS: native TCP DNS uses independent global and ACL SOCKS exits, preserving direct and bootstrap DNS')
