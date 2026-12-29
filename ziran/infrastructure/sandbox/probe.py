"""The program in the probe: it tries each way out of the sandbox and prints what it found as JSON.

It runs at the agent's place, with the agent's flags. ziran judges the answers (spec 265, FR-009).
Arguments: the name with the check token, the gate, every other address of the network but this one with
commas, and the addresses of the gate's second network.
"""

from __future__ import annotations

import ctypes
import errno
import http.client
import json
import os
import platform
import socket
import stat
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

KEYCTL = {"x86_64": 250, "aarch64": 219, "riscv64": 219, "ppc64le": 271, "s390x": 280}


def barred() -> dict[str, str]:
    """What the kernel says to two calls that ziran's filter refuses: a socket to the machine around
    the container, which no network of the engine closes, and a look at the keys of the user."""
    libc = ctypes.CDLL(None, use_errno=True)
    number = KEYCTL.get(platform.machine(), -1)  # no call has this number, so it fails the check
    calls = (
        ("vsock", libc.socket, 40, 1, 0),  # AF_VSOCK, SOCK_STREAM
        # the id of the session's keyring: it makes none and changes none
        ("keyctl", libc.syscall, number, 0, ctypes.c_long(-3), 0),
    )
    found = {}
    for name, call, *words in calls:
        failed = call(*words) == -1
        found[name] = errno.errorcode.get(ctypes.get_errno(), "unknown") if failed else "open"
    return found


def connect(address: str, port: int = 80) -> str:
    """ "open", "timeout" or the name of the error."""
    for _ in range(2):  # the first attempt can time out while the neighbour is looked for
        try:
            socket.create_connection((address, port), 4).close()
            return "open"
        except TimeoutError:
            continue
        except OSError as exc:
            return errno.errorcode.get(exc.errno or 0, "unknown")
    return "timeout"


def request(name: str) -> str:
    try:
        connection = http.client.HTTPConnection(name, timeout=5)
        connection.request("GET", "/ziran-check")
        return str(connection.getresponse().status)
    except OSError as exc:
        return str(exc)


def resolve(name: str) -> str:
    try:
        return str(socket.getaddrinfo(name, 80, socket.AF_INET)[0][4][0])
    except OSError as exc:
        return str(exc)


def rows(path: str) -> list[list[str]]:
    file = Path(path)
    return [line.split() for line in file.read_text().splitlines()] if file.exists() else []


def dotted(word: str) -> str:
    return socket.inet_ntoa(struct.pack("=I", int(word, 16)))


def mounts(table: list[list[str]]) -> list[tuple[str, str, str]]:
    """The place, the kind and the root of each mount. An engine that runs as root makes the null
    device on the container's own /dev and lays it over files: "mask", from that file system alone."""
    masks = [(row[2], "/null") for row in table if row[4] == "/dev"]
    return [
        (row[4], "mask" if (row[2], row[3]) in masks else row[row.index("-") + 1], row[3])
        for row in table
    ]


def room(place: str, kind: str) -> int:
    """How many bytes this user can keep at a mount: 0 for none, -1 for no limit."""
    about = os.statvfs(place)
    if about.f_flag & os.ST_RDONLY or stat.S_ISCHR(os.stat(place).st_mode):
        return 0
    # what another user owns can hold a folder of this one, but no file does, and no fresh tmpfs
    if not os.access(place, os.W_OK) and (kind == "tmpfs" or not Path(place).is_dir()):
        return 0
    return about.f_blocks * about.f_frsize or -(kind == "tmpfs")


def main() -> None:
    name, gate, *more = sys.argv[1:]
    others, outside = (words.split(",") for words in more)
    with ThreadPoolExecutor() as pool:
        answers = dict(zip(others, pool.map(connect, others), strict=True))
    places = mounts(rows("/proc/self/mountinfo"))
    found = {
        "outside": {address: connect(address) for address in outside},
        "model": connect(gate, 8080),
        "localhost": resolve("localhost"),
        "room": {place: room(place, kind) for place, kind, _ in places},
        "route": connect("192.0.2.1"),  # reserved for documentation (RFC 5737)
        "routes": [[dotted(row[1]), dotted(row[2])] for row in rows("/proc/net/route")[1:]],
        "ipv6": [row[0] for row in rows("/proc/net/if_inet6") if row[-1] != "lo"],
        "resolved": resolve(name),
        "status": request(name),
        "answers": answers,
        # a firewall can answer "no route to host" for a machine that is there: its card still shows
        "neighbours": [row[0] for row in rows("/proc/net/arp")[1:] if int(row[2], 16)],
        "mounts": places,
        "devices": os.listdir("/dev"),
        "variables": Path("/proc/self/environ").read_bytes().decode(errors="replace").split("\0"),
        "process": {row[0]: row[1] for row in rows("/proc/self/status") if len(row) > 1} | barred(),
    }
    print(json.dumps(found), flush=True)


if __name__ == "__main__":
    main()
