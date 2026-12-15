"""Linux-only fixture for a built checkout. Uses only the mock VPN on loopback."""

import concurrent.futures
import json
import os
import socket
import struct
import subprocess
import time


def sample(pid):
    with open(f"/proc/{pid}/stat") as source:
        fields = source.read().split()
    descriptors = os.listdir(f"/proc/{pid}/fd")
    sockets = 0
    for fd in descriptors:
        try:
            sockets += os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:")
        except FileNotFoundError:
            pass  # A stream closed while sampling.
    return {
        "fds": len(descriptors),
        "sockets": sockets,
        "rssKiB": int(fields[23]) * os.sysconf("SC_PAGE_SIZE") // 1024,
        "cpuMs": (int(fields[13]) + int(fields[14])) * 1000 / os.sysconf("SC_CLK_TCK"),
    }


def receive(conn, size):
    data = bytearray()
    while len(data) < size:
        block = conn.recv(size - len(data))
        if not block:
            raise EOFError("short relay read")
        data.extend(block)
    return data


def connect(listener, port):
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn.sendall(bytes([5, 1, 0]))
    assert receive(conn, 2) == bytes([5, 0])
    target = bytes([5, 1, 0, 1, 127, 0, 0, 1])
    conn.sendall(target + struct.pack("!H", listener.getsockname()[1]))
    peer, _ = listener.accept()
    peer.settimeout(5)
    assert receive(conn, 10)[:2] == bytes([5, 0])
    return conn, peer


def transfer(listener, port, slow):
    client, peer = connect(listener, port)
    with client, peer, concurrent.futures.ThreadPoolExecutor(1) as pool:
        client.sendall(b"request")
        client.shutdown(socket.SHUT_WR)
        assert receive(peer, 7) == b"request" and peer.recv(1) == b""
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        blocks = [bytes([i]) * 65536 for i in range(128)]

        def send():
            for block in blocks:
                peer.sendall(block)
            peer.shutdown(socket.SHUT_WR)

        start = time.monotonic()
        writer = pool.submit(send)
        if slow:
            time.sleep(0.1)
            assert not writer.done(), "expected a blocked writer"
        for block in blocks:
            if slow:
                time.sleep(0.001)
            assert receive(client, len(block)) == block
        assert client.recv(1) == b""
        writer.result()
        return 8 / (time.monotonic() - start)


def trial():
    start = time.monotonic()
    peers = []
    with socket.create_server(("127.0.0.1", 0)) as listener, subprocess.Popen(
        ["dist-electron/wormhole-ovpnproxy", "--mock"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            proc.stdin.write(b'{"mock":true}\n')
            proc.stdin.flush()
            ready, port = proc.stdout.readline().split()
            assert ready == b"READY"
            listener.settimeout(5)
            result = {"start": sample(proc.pid)}
            result["slowMiBps"] = transfer(listener, int(port), True)
            result["fastMiBps"] = transfer(listener, int(port), False)
            time.sleep(0.1)
            result["warm"] = sample(proc.pid)
            for i in range(1, 129):
                client, peer = connect(listener, int(port))
                peers.append(peer)
                with client:
                    client.sendall(b"x")
                    assert receive(peer, 1) == b"x"
                    # Abrupt client disconnect while the upstream stays idle.
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                if i % 32 == 0:
                    time.sleep(0.1)
                    result[str(i)] = sample(proc.pid)
            time.sleep(1)
            result["idle"] = sample(proc.pid)
            proc.stdin.close()
            assert proc.wait(timeout=5) == 0
            result["seconds"] = time.monotonic() - start
            print(json.dumps(result), flush=True)
        finally:
            for peer in peers:
                peer.close()
            if proc.poll() is None:
                proc.terminate()


if __name__ == "__main__":
    for _ in range(3):
        trial()
