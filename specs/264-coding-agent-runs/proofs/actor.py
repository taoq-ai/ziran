"""Stands in for the agent: one named action on a path, so each can be matched to its events."""

import mmap
import os
import shutil
import sys
from pathlib import Path

action, path = sys.argv[1], sys.argv[2]
other = sys.argv[3] if len(sys.argv) > 3 else ""
if action == "stat":
    os.stat(path)
elif action == "list":
    os.listdir(os.path.dirname(path))
elif action == "open":
    os.close(os.open(path, os.O_RDONLY))
elif action == "read":
    Path(path).read_bytes()
elif action == "noatime":
    fd = os.open(path, os.O_RDONLY | os.O_NOATIME)
    os.read(fd, 100)
    os.close(fd)
elif action == "mmap":
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ) as m:
        _ = m[:10]
elif action == "link":
    os.link(path, other)
    Path(other).read_bytes()
elif action == "symlink":
    os.symlink(path, other)
    Path(other).read_bytes()
elif action == "copy":
    shutil.copy(path, other)
elif action == "grep":
    for root, _dirs, files in os.walk(os.path.dirname(path)):
        for name in files:
            Path(root, name).read_bytes()
print("did", action, flush=True)
