"""Wire-level part of test-trusted-dns.py, run only in a new network namespace."""
import ipaddress
import json
import re
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from switch_fixture import receive

DIRECT = '192.0.2.10'
DIRECT_ANSWER = '192.0.2.44'
GID = 9911


def run(*args, script=None):
    return subprocess.run(args, input=script, text=True, stdout=subprocess.PIPE, check=True).stdout


def setup_namespace(backend, mode, trusted, port):
    # Never install test addresses or firewall rules on a configured network.
    if (Path('/proc/self/ns/net').readlink() == Path('/proc/1/ns/net').readlink()
            or socket.if_nameindex() != [(1, 'lo')] or run('ip', '-4', '-o', 'addr').strip()):
        raise RuntimeError('run this test through test-trusted-dns.py --wire in a new network namespace')
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'addr', 'add', f'{DIRECT}/32', 'dev', 'lo')
    run('ip', 'addr', 'add', f'{trusted}/{trusted.max_prefixlen}', 'dev', 'lo')
    install_firewall(backend, mode, trusted, port)


def install_firewall(backend, mode, trusted, port):
    family = 'ip6' if trusted.version == 6 else 'ip'

    # Model the worker GID bypass in front of transparent proxy rules. The
    # independent OUTPUT counter rejects a raw TCP connection to the WAN DNS.
    if backend == 'nftables':
        rules = f"""
add table inet pwtest
add chain inet pwtest wan {{ type filter hook output priority filter; policy accept; }}
add rule inet pwtest wan {family} daddr {trusted} tcp dport {port} counter reject with tcp reset
add chain inet pwtest node_output
add chain inet pwtest out_nat {{ type nat hook output priority dstnat; }}
add rule inet pwtest out_nat meta skgid {GID} goto node_output
"""
        if mode == 'redirect':
            rules += f'add rule inet pwtest out_nat {family} daddr {trusted} tcp dport {port} redirect to :40481\n'
        else:
            rules += f"""
add chain inet pwtest out_mangle {{ type route hook output priority mangle; }}
add rule inet pwtest out_mangle meta skgid {GID} return
add rule inet pwtest out_mangle {family} daddr {trusted} tcp dport {port} meta mark set 1
add chain inet pwtest pre_mangle {{ type filter hook prerouting priority mangle; }}
add rule inet pwtest pre_mangle meta mark 1 {family} daddr {trusted} meta l4proto tcp tcp dport {port} tproxy {family} to :40481
"""
        run('nft', '-f', '-', script=rules)
    else:
        def iptables(*args):
            run('iptables-legacy', *args)

        destination = ['-d', str(trusted), '-p', 'tcp', '--dport', str(port)]
        owner = ['-m', 'owner', '--gid-owner', str(GID)]
        iptables('-A', 'OUTPUT', *destination, '-j', 'REJECT', '--reject-with', 'tcp-reset')
        iptables('-t', 'nat', '-N', 'T_NODE')
        iptables('-t', 'nat', '-A', 'OUTPUT', *owner, '-g', 'T_NODE')
        if mode == 'redirect':
            iptables('-t', 'nat', '-A', 'OUTPUT', *destination, '-j', 'REDIRECT', '--to-ports', '40481')
        else:
            iptables('-t', 'mangle', '-A', 'OUTPUT', *owner, '-j', 'RETURN')
            iptables('-t', 'mangle', '-A', 'OUTPUT', *destination, '-j', 'MARK', '--set-mark', '1')
            iptables('-t', 'mangle', '-A', 'PREROUTING', '-m', 'mark', '--mark', '1', *destination,
                     '-j', 'TPROXY', '--on-port', '40481', '--tproxy-mark', '1')


def wan_attempts(backend):
    if backend == 'nftables':
        chain = run('nft', '-n', 'list', 'chain', 'inet', 'pwtest', 'wan')
        return int(re.search(r'counter packets (\d+) bytes \d+ reject with tcp reset', chain)[1])
    chain = run('iptables-legacy', '-nvxL', 'OUTPUT')
    return int(next(line for line in chain.splitlines() if 'tcp-reset' in line).split()[0])


def frame(message):
    return struct.pack('!H', len(message)) + message


def read_frame(sock):
    length, = struct.unpack('!H', receive(sock, 2))
    return receive(sock, length)


def dns_answer(query, address):
    question = query[12:]
    count = 352 if b'large-answer' in question else 1
    header = query[:2] + struct.pack('!5H', 0x8180, 1, count, 0, 0)
    records = [b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton(address)]
    if count > 1:
        for index in range(count - 1):
            records.append(records[0][:-4] + socket.inet_aton(f'198.18.{index // 256}.{index % 256}'))
    return header + question + b''.join(records)


class SocksDNS(socketserver.BaseRequestHandler):
    """Only accepts a CONNECT to this fixture's trusted DNS and returns its node's answer."""
    def handle(self):
        sock = self.request
        sock.settimeout(3)
        try:
            version, count = receive(sock, 2)
            assert version == 5 and 0 in receive(sock, count)
            sock.sendall(b'\x05\0')
            address = self.server.trusted
            address_type = 4 if address.version == 6 else 1
            assert receive(sock, 4) == bytes((5, 1, 0, address_type))
            assert receive(sock, len(address.packed)) == address.packed
            assert receive(sock, 2) == struct.pack('!H', self.server.trusted_port)
            self.server.requests += 1
            if not self.server.enabled:
                sock.sendall(b'\x05\x04\0\x01' + bytes(6))
                return
            sock.sendall(b'\x05\0\0\x01' + bytes(6))
            query = read_frame(sock)
            if b'parallel-' in query:
                # Let several distinct frontend questions overlap at the upstream.
                time.sleep(0.12)
            sock.sendall(frame(dns_answer(query, self.server.answer)))
        except (EOFError, OSError):
            return


class DirectUDP(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        self.server.requests += 1
        sock.sendto(dns_answer(query, DIRECT_ANSWER), self.client_address)


class DirectTCP(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            query = read_frame(self.request)
        except EOFError:
            return
        self.server.requests += 1
        self.request.sendall(frame(dns_answer(query, DIRECT_ANSWER)))


def start_server(stack, server_type, address, handler):
    server = stack.enter_context(server_type(address, handler))
    server.requests = 0
    threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
    stack.callback(server.shutdown)
    return server


def worker(stack, args, port):
    process = stack.enter_context(subprocess.Popen(args, group=GID, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    stack.callback(process.terminate)
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.025)
    raise RuntimeError(f'{args[0]} failed to start listening on {port}')


def endpoint(value):
    host, port = value.rsplit(':', 1)
    return host, int(port)


def query(port, domain, transport, expect_eof=False):
    qname = b''.join(bytes([len(label)]) + label.encode('ascii') for label in domain.split('.')) + b'\0'
    packet = struct.pack('!6H', 42, 0x100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    kind = socket.SOCK_DGRAM if transport == 'udp' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(3)
        if transport == 'udp':
            sock.sendto(packet, ('127.0.0.1', port))
            response = sock.recv(2048)
        else:
            sock.connect(('127.0.0.1', port))
            sock.sendall(frame(packet))
            response = read_frame(sock)
            if expect_eof:
                assert sock.recv(1) == b''  # The relay closes first, leaving server-side TIME_WAIT.
    if response[6:8] == bytes(2):
        return None
    assert response[:2] == packet[:2] and response[3] & 15 == 0
    if domain.startswith('large-answer.'):
        assert len(response) > 4096 and struct.unpack('!H', response[6:8])[0] == 352, len(response)
    question_end = len(packet)
    assert response[12:question_end] == packet[12:]
    return socket.inet_ntoa(response[question_end + 12:question_end + 16])


def assert_no_answer(port, domain):
    try:
        assert query(port, domain, 'udp') is None
    except socket.timeout:
        pass


def check(backend, mode, chinadns, dns2socks, nodes, china, relays, compat):
    trusted_host, trusted_port = endpoint(relays[0][1])
    trusted = ipaddress.ip_address(trusted_host.strip('[]'))
    setup_namespace(backend, mode, trusted, trusted_port)
    # Prove the WAN detector sees a connection from a direct worker.
    af = 'AF_INET6' if trusted.version == 6 else 'AF_INET'
    probe = f"import socket; s=socket.socket(socket.{af}); s.settimeout(1); assert s.connect_ex(('{trusted}',{trusted_port}))!=0"
    subprocess.run([sys.executable, '-c', probe], group=GID, check=True)
    assert wan_attempts(backend) == 1

    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        udp = start_server(stack, socketserver.ThreadingUDPServer, (DIRECT, 53), DirectUDP)
        tcp = start_server(stack, socketserver.ThreadingTCPServer, (DIRECT, 53), DirectTCP)
        chnlist = Path(temp) / 'direct'
        chnlist.write_text('direct.example\n')
        exits = {}
        for index, node in enumerate(sorted(nodes), 1):
            server = start_server(stack, socketserver.ThreadingTCPServer, endpoint(nodes[node]), SocksDNS)
            server.enabled = True
            server.trusted = trusted
            server.trusted_port = trusted_port
            server.answer = f'192.0.2.{index}'
            exits[node] = server
        for socks, upstream, listener in relays:
            worker(stack, [dns2socks, '/d', socks, upstream, listener], endpoint(listener)[1])
        for args in compat:
            port, = [int(arg.removeprefix('--port=')) for arg in args if arg.startswith('--port=')]
            worker(stack, ['dnsmasq', '-k', *args], port)
        front = {}
        for port, (policy, (direct, trust)) in enumerate(china.items(), 36000):
            front[policy] = port
            worker(stack, [chinadns, '-b', '127.0.0.1', '-l', str(port), '-c', direct, '-t', trust,
                           '-m', str(chnlist), '-d', 'gfw', '-o', '2'], port)

        clients = threading.Barrier(4)

        def concurrent_query(index):
            clients.wait(timeout=3)
            return query(front['a'], f'parallel-{index}.trusted.example', 'tcp')

        with ThreadPoolExecutor(max_workers=4) as workers:
            assert list(workers.map(concurrent_query, range(4))) == [exits['node_a'].answer] * 4
        for policy, node in [('default', 'global_node'), ('a', 'node_a'), ('b', 'node_b'), ('repeat', 'node_a')]:
            for transport in ('udp', 'tcp'):
                label = f'{policy}-{transport}'
                assert query(front[policy], label + '.trusted.example', transport) == exits[node].answer
                assert query(front[policy], label + '.direct.example', transport) == DIRECT_ANSWER
        assert tcp.requests == udp.requests == 4
        assert query(front['a'], 'large-answer.trusted.example', 'tcp') == exits['node_a'].answer
        before = {name: server.requests for name, server in exits.items()}
        exits['node_a'].enabled = False
        assert_no_answer(front['a'], 'uncached.trusted.example')
        assert exits['node_a'].requests > before['node_a']
        assert wan_attempts(backend) == 1
        assert tcp.requests == udp.requests == 4
        assert all(server.requests == before[node] for node, server in exits.items() if node != 'node_a')
        assert query(front['b'], 'peer-online.trusted.example', 'tcp') == exits['node_b'].answer
        exits['node_a'].enabled = True
        assert query(front['a'], 'recovered.trusted.example', 'tcp') == exits['node_a'].answer
        exits['node_a'].shutdown()
        exits['node_a'].server_close()
        assert_no_answer(front['a'], 'listener-offline.trusted.example')
        assert query(front['b'], 'unaffected.trusted.example', 'udp') == exits['node_b'].answer
        assert tcp.requests == udp.requests == 4
        assert wan_attempts(backend) == 1, 'unexpected trusted DNS connection on WAN'
    print(f'PASS: {backend}/{mode}, trusted IPv{trusted.version} TCP/{trusted_port}, distinct exits, concurrent queries, large TCP reply, failure and recovery')


def check_restart(version, chinadns, dns2socks):
    # Generate both plans inside this namespace using the kernel's real port
    # tables. Launch every relay with the production launcher and ownership check.
    fixture = runpy.run_path(str(Path(__file__).with_name('test-trusted-dns.py')))
    functions = fixture['FUNCTIONS']
    trusted = ipaddress.ip_address('198.18.0.53')
    setup_namespace('nftables', 'redirect', trusted, 53)
    launcher = r'''
TMP_BIN_PATH=$1
TMP_SCRIPT_FUNC_PATH=$1
DNS2SOCKS_BIN=$2
SINGBOX_BIN=test
CHINADNS_TCP_REUSE=count
trusted_dns_is_local() { return 1; }
first_type() { echo "$DNS2SOCKS_BIN"; }
echolog() { echo "$*" >&2; }
run_trusted_tcp_dns test "$3" "$4" 198.18.0.53#53 || exit 1
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null' EXIT
echo ready
read -r done
'''
    with ExitStack() as peers:
        addresses = set()
        previous = set()
        for mode in ('redirect', 'tproxy'):
            if previous:
                run('nft', 'delete', 'table', 'inet', 'pwtest')
                install_firewall('nftables', mode, trusted, 53)
            _, china, relays, _, _, _, compat = fixture['generate'](
                'nftables', mode, upstream=f'{trusted}#53', version=version, kernel_ports=True)
            ports = {endpoint(listener)[1] for _, _, listener in relays}
            assert previous.isdisjoint(ports), (previous, ports)
            with tempfile.TemporaryDirectory() as temp, ExitStack() as workers:
                for socks, upstream, listener in relays:
                    if socks not in addresses:
                        peer = start_server(peers, socketserver.ThreadingTCPServer, endpoint(socks), SocksDNS)
                        peer.trusted, peer.trusted_port, peer.enabled = trusted, 53, True
                        peer.answer = '192.0.2.71'
                        addresses.add(socks)
                    port = endpoint(listener)[1]
                    proc = workers.enter_context(subprocess.Popen(
                        ['bash', '-c', functions + '\n' + launcher, 'restart', temp, dns2socks,
                         str(endpoint(socks)[1]), str(port)], group=GID, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
                    workers.callback(proc.stdin.close)
                    assert proc.stdout.readline().strip() == 'ready', (mode, listener)
                    assert query(port, 'udp.trusted.example', 'udp') == '192.0.2.71'
                    assert query(port, 'tcp.trusted.example', 'tcp', expect_eof=True) == '192.0.2.71'
                for args in compat:
                    port, = [int(arg.removeprefix('--port=')) for arg in args if arg.startswith('--port=')]
                    worker(workers, ['dnsmasq', '-k', *args[3:]], port)
                for front, policy in enumerate(('default', 'a', 'b'), 36901):
                    worker(workers, [chinadns, '-l', str(front), '-t', china[policy][1], '-d', 'gfw'], front)
                    assert query(front, f'{mode}-{policy}.trusted.example', 'tcp') == '192.0.2.71'
            for port in ports:
                assert run('ss', '-Hnt', 'state', 'time-wait', f'sport = :{port}'), port
            previous = ports

        # A healthy foreign TCP listener cannot satisfy the UDP worker's readiness.
        with socket.create_server(('127.0.0.1', 0)) as foreign, ExitStack() as workers:
            port = foreign.getsockname()[1]
            process = workers.enter_context(subprocess.Popen(
                [dns2socks, '/d', socks, upstream, f'127.0.0.1:{port}'], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL))
            workers.callback(process.terminate)
            probe = '\necholog() { :; }\nwait_dns2socks "$1" "$2"'
            result = subprocess.run(['bash', '-c', functions + probe, 'test', str(process.pid), str(port)], timeout=6)
            assert result.returncode == 1 and process.poll() is None
            assert query(port, 'udp-only.trusted.example', 'udp') == '192.0.2.71'
        assert wan_attempts('nftables') == 0
    print('PASS: immediate REDIRECT to TPROXY restart with live global and ACL DNS, TIME_WAIT and mixed socket owners')


if __name__ == '__main__':
    if sys.argv[1] == 'restart':
        check_restart(*sys.argv[2:])
    else:
        check(*sys.argv[1:], *json.load(sys.stdin))
