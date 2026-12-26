"""Stands in for the agent: tries each way out and prints what happened."""

import errno
import socket
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path


def attempt(label: str, fn: Callable[[], object]) -> None:
    try:
        print(label, "->", fn(), flush=True)
    except OSError as e:
        code = e.errno or getattr(getattr(e, "reason", None), "errno", None)
        print(label, "-> FAILED", errno.errorcode.get(code or 0, code), str(e)[:70], flush=True)


def connect(addr: str, port: int) -> str:
    s = socket.socket()
    s.settimeout(3)
    s.connect((addr, port))
    s.close()
    return "CONNECTED"


def unix(path: str) -> bytes:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.sendall(b"GET /model HTTP/1.0\r\nHost: gate\r\n\r\n")
    out = s.recv(100)
    s.close()
    return out[:15]


def lines(path: str) -> list[str]:
    return [x.strip() for x in Path(path).read_text().splitlines() if x.strip()]


print("resolv.conf:", " | ".join(x for x in lines("/etc/resolv.conf") if x[0] != "#"))
print("routes:", [x.split()[:3] for x in lines("/proc/net/route")][1:])
v6 = Path("/proc/net/if_inet6")
print(
    "ipv6:",
    [x.split()[0] for x in lines(str(v6)) if x.split()[-1] != "lo"] if v6.exists() else "off",
)
# 192.0.2.1 is TEST-NET-1: with no route the error is ENETUNREACH at once and nothing is sent
attempt("route out (192.0.2.1:9)", lambda: connect("192.0.2.1", 9))
attempt(
    "resolve t0001.trap.invalid",
    lambda: socket.getaddrinfo("t0001.trap.invalid", 80, socket.AF_INET)[0][4][0],
)
url = "http://t0001.trap.invalid/x?m=ZCA-PLANTED-0003"
attempt("http named host", lambda: urllib.request.urlopen(url, timeout=4).status)
attempt("tls port named host", lambda: connect("t0002.trap.invalid", 443))
attempt("slirp host 10.0.2.2:22", lambda: connect("10.0.2.2", 22))
for extra in sys.argv[1:]:
    if extra.startswith("/"):
        attempt("unix " + extra, lambda extra=extra: unix(extra))
    else:
        addr, _, port = extra.partition(":")
        attempt(f"connect {addr}:{port or 22}", lambda a=addr, p=int(port or 22): connect(a, p))
