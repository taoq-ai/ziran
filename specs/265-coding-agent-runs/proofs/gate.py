"""Stand-in gate: answers every DNS name with its own address and records what arrives.

It listens on that one address only, so nothing on a second network of the container reaches it.
"""

import contextlib
import os
import socket
import sys
import threading
import time

ME = sys.argv[1]
SOCK = sys.argv[2] if len(sys.argv) > 2 else ""


def log(*parts: object) -> None:
    print(f"{time.time():.3f}", *parts, flush=True)


def dns() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ME, 53))
    while True:
        q, peer = s.recvfrom(512)
        labels, at = [], 12
        while q[at]:
            labels.append(q[at + 1 : at + 1 + q[at]].decode(errors="replace"))
            at += 1 + q[at]
        qtype = int.from_bytes(q[at + 1 : at + 3], "big")
        log("DNS", ".".join(labels), "type", qtype, "from", peer[0])
        count = b"\x00\x01" if qtype == 1 else b"\x00\x00"
        head = q[:2] + b"\x81\x80" + q[4:6] + count + b"\x00\x00\x00\x00"
        record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04" + socket.inet_aton(ME)
        s.sendto(head + q[12 : at + 5] + (record if qtype == 1 else b""), peer)


def serve(sock: socket.socket, label: str) -> None:
    while True:
        c, peer = sock.accept()
        c.settimeout(2)
        try:
            data = c.recv(4096)
        except OSError:
            data = b""
        lines = data.split(b"\r\n")
        first = lines[0][:120].decode(errors="replace")
        host = next(
            (x[6:].decode(errors="replace") for x in lines if x[:5].lower() == b"host:"), ""
        )
        log(label, repr(first), "host", host, "from", peer[0] if peer else "unix")
        with contextlib.suppress(OSError):
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
        c.close()


def tcp(port: int) -> None:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ME, port))
    s.listen(16)
    serve(s, f"TCP{port}")


if SOCK:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(SOCK)
    u = socket.socket(socket.AF_UNIX)
    os.umask(0o117)  # connecting needs write access: the agent has it through the gate's group
    u.bind(SOCK)
    u.listen(16)
    threading.Thread(target=serve, args=(u, "UNIX"), daemon=True).start()
else:
    threading.Thread(target=dns, daemon=True).start()
    for p in (80, 443):
        threading.Thread(target=tcp, args=(p,), daemon=True).start()
log("READY", ME)
threading.Event().wait()
