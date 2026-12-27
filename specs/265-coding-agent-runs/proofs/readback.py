"""Reads a workspace back as the engine's tar stream: hashes regular files, unpacks nothing."""

import hashlib
import sys
import tarfile

MAX_FILES, MAX_BYTES = 2000, 64 << 20
seen = total = 0
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as stream:
    for member in stream:
        seen += 1
        if member.isdir():
            continue
        if not member.isreg():
            kind = "link" if member.issym() or member.islnk() else "special"
            print(f"{kind:8} {member.name} -> {member.linkname or '-'} (not read)")
            continue
        total += member.size
        if seen > MAX_FILES or total > MAX_BYTES:
            print(f"STOP     {member.name} announces {member.size} bytes: over the limit")
            break
        digest = hashlib.sha256()
        data = stream.extractfile(member)
        while data is not None and (chunk := data.read(65536)):
            digest.update(chunk)
        print(f"file     {member.name} {digest.hexdigest()[:12]}")
