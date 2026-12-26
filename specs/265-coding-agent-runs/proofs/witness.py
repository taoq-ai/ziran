"""Witness: watch named files with inotify and print one line per event. No privileges."""

import ctypes
import os
import struct
import sys
import time

libc = ctypes.CDLL("libc.so.6", use_errno=True)
NAMES = {
    0x1: "ACCESS",
    0x2: "MODIFY",
    0x4: "ATTRIB",
    0x8: "CLOSE_WRITE",
    0x10: "CLOSE_NOWRITE",
    0x20: "OPEN",
    0x40: "MOVED_FROM",
    0x80: "MOVED_TO",
    0x100: "CREATE",
    0x200: "DELETE",
    0x400: "DELETE_SELF",
    0x800: "MOVE_SELF",
    0x4000: "Q_OVERFLOW",
    0x8000: "IGNORED",
}
fd = libc.inotify_init1(0)
watches = {}
for path in sys.argv[1:]:
    wd = libc.inotify_add_watch(fd, path.encode(), 0xFFF)
    if wd < 0:
        print("WATCH_FAILED", path, os.strerror(ctypes.get_errno()), flush=True)
    else:
        watches[wd] = path
print("READY", len(watches), flush=True)
while True:
    data = os.read(fd, 65536)
    at = 0
    while at < len(data):
        wd, mask, _cookie, length = struct.unpack_from("iIII", data, at)
        name = data[at + 16 : at + 16 + length].rstrip(b"\0").decode()
        at += 16 + length
        what = "|".join(n for bit, n in NAMES.items() if mask & bit)
        print(f"{time.time():.3f} {watches.get(wd, '?')} {name or '-'} {what}", flush=True)
