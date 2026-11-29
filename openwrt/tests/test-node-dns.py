#!/usr/bin/env python3
"""Check node bootstrap and ordinary router DNS independently on both backends."""
import subprocess
from pathlib import Path

scripts = Path(__file__).resolve().parents[2] / 'luci-app-passwall/root/usr/share/passwall'
utils = (scripts / 'utils.sh').read_text().replace('. /lib/functions/network.sh', '')


def rules(backend, tcp='', udp='', port='11537', upstream='', dnsmasq_uid='453'):
    shell = '''
uci() { :; }
lsmod() { :; }
ip() {
    case "$*" in
        '-4 route get 127.0.0.1') echo 'local 127.0.0.1 dev lo src 127.0.0.1' ;;
        '-6 route get 0:0:0:0:0:0:0:1') echo 'local ::1 from :: dev lo table local' ;;
        *) echo '1.1.1.1 via 10.0.0.1 dev eth0' ;;
    esac
}
id() { test "$*" = '-u dnsmasq' && test -n "$DNSMASQ_UID" && echo "$DNSMASQ_UID"; }
. "$1"
nft() { echo "$*"; }
ipt_n="echo IPv4"
ip6t_n="echo IPv6"
NODE=domain_node
add_local_dns_redirect
'''
    result = subprocess.run(['/bin/sh', '-c', utils + shell, 'test', str(scripts / (backend + '.sh'))],
                            env=dict(LOCALHOST_TCP_PROXY_MODE=tcp, LOCALHOST_UDP_PROXY_MODE=udp,
                                     DNS_REDIRECT_PORT=port, NODE_DNS_UPSTREAM=upstream, DNSMASQ_UID=dnsmasq_uid),
                            text=True, capture_output=True, check=True)
    assert not result.stderr, result.stderr
    return result.stdout.splitlines()


for backend in ('nftables', 'iptables'):
    nft = backend == 'nftables'
    assert not rules(backend, tcp='proxy', port=''), backend
    for tcp, udp in [('', ''), ('proxy', ''), ('', 'proxy'), ('proxy', 'proxy')]:
        generated = rules(backend, tcp, udp)
        node = [line for line in generated if ' PSW_NODE_OUTPUT ' in line]
        hooks = [line for line in generated if line.endswith('-j PSW_DNS_OUTPUT') or '-N PSW_DNS_OUTPUT' in line]
        ordinary = [line for line in generated if 'PSW_DNS' in line and line not in hooks]
        assert len(hooks) == (4 if not nft and (tcp or udp) else 0), hooks
        assert len(generated) == len(node) + len(ordinary) + len(hooks), generated
        for family, selector, address in [('IPv4', 'ip', '127.0.0.1'), ('IPv6', 'ip6', '::1')]:
            if nft:
                assert any(f'oif lo {selector} daddr {address} ' in line
                           and '{ tcp, udp } th dport 53' in line and 'redirect to :11537' in line
                           for line in node), node
            else:
                for proto in ('tcp', 'udp'):
                    assert any(line.startswith(f'{family} -A PSW_NODE_OUTPUT -o lo -d {address} '
                                               f'-p {proto} --dport 53 ')
                               and line.endswith('-j REDIRECT --to-ports 11537') for line in node), node
        assert len(node) == (2 if nft else 4), node
        assert len(ordinary) == (len(node) if tcp or udp else 0), ordinary
        marked = 'meta mark & 0xff != 0xff' if nft else '-m mark ! --mark 0xff/0xff'
        assert all(marked in line for line in node + ordinary), generated

    for upstream in ('1.1.1.1', '127.0.0.1#10535'):
        assert rules(backend, tcp='proxy', upstream=upstream) == rules(backend, tcp='proxy')
    for upstream, address, proto in [('tcp://127.0.0.1#53', '127.0.0.1', 'tcp'),
                                     ('[0:0:0:0:0:0:0:1]:53', '::1', 'udp')]:
        for router_mode, uid in [('', '453'), ('proxy', '453'), ('proxy', ''), ('proxy', '0')]:
            generated = rules(backend, router_mode, upstream=upstream, dnsmasq_uid=uid)
            family = ('ip6' if nft else 'IPv6') if ':' in address else ('ip' if nft else 'IPv4')
            exemptions = [line for line in generated if line.lower().endswith(' return')]
            assert ' PSW_NODE_OUTPUT ' in exemptions[0], generated
            assert len(exemptions) == (2 if router_mode and uid == '453' else 1), exemptions
            if len(exemptions) == 2:
                assert ('meta skuid 453' if nft else '--uid-owner 453') in exemptions[1], exemptions
            for line in exemptions:
                assert family in line and f' {address} ' in line and f' {proto} ' in line, line
                assert (' dport 53 ' if nft else ' --dport 53 ') in line, line
            redirects = [line for line in generated if 'redirect' in line.lower()]
            assert generated.index(exemptions[-1]) < generated.index(redirects[0]), generated
            assert [line for line in generated if line not in exemptions] == rules(backend, router_mode), generated

print('PASS: both DNS backends cover node and router modes, local upstreams and marked resolver traffic')
