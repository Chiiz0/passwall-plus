#!/usr/bin/env python3
"""Verify the packaged resolver retries one pending query after a transient close."""

import socket
import struct
import subprocess
import sys
import time


HOST = "127.0.0.1"
QUESTION = b"\x08recovery\x04test\0" + struct.pack("!HH", 1, 1)
ADDRESS = socket.inet_aton("192.0.2.42")


def receive_bytes(connection, size):
    result = bytearray()
    while len(result) < size:
        part = connection.recv(size - len(result))
        if not part:
            raise EOFError("upstream TCP connection closed before the full DNS message")
        result.extend(part)
    return bytes(result)


def receive_query(connection):
    connection.settimeout(8)
    size, = struct.unpack("!H", receive_bytes(connection, 2))
    query = receive_bytes(connection, size)
    assert query[12:] == QUESTION, "unexpected DNS question"
    return query


def wait_for_listener(process, port):
    deadline = time.monotonic() + 8
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.025)
    raise RuntimeError("ChinaDNS-NG listener did not start")


def check(executable):
    with socket.socket() as upstream, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        upstream.bind((HOST, 0))
        upstream.listen()
        upstream.settimeout(8)
        with socket.socket() as reserve:
            reserve.bind((HOST, 0))
            port = reserve.getsockname()[1]
        peer = f"tcp://{HOST}#{upstream.getsockname()[1]}"
        with subprocess.Popen(
            [executable, "-b", HOST, "-l", str(port), "-d", "chn", "-c", peer, "-o", "10"],
            stdout=subprocess.DEVNULL,
        ) as process:
            try:
                wait_for_listener(process, port)
                client.settimeout(8)
                client.sendto(struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + QUESTION, (HOST, port))
                first, _ = upstream.accept()
                with first:
                    receive_query(first)
                    closed_at = time.monotonic()
                second, _ = upstream.accept()
                with second:
                    waited = time.monotonic() - closed_at
                    query = receive_query(second)
                    answer = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + QUESTION
                    answer += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(ADDRESS)) + ADDRESS
                    second.sendall(struct.pack("!H", len(answer)) + answer)
                    response = client.recv(512)
                assert waited >= 0.9, f"resolver immediately reconnected after {waited:.3f}s"
                assert response[:2] == b"\x00\x2a" and response[-4:] == ADDRESS
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
    print("ChinaDNS-NG returned the pending DNS answer after a delayed TCP reconnect")


if __name__ == "__main__":
    check(sys.argv[1])
