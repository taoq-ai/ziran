"""One-shot remap of vector ``owasp_mapping`` ids from OWASP LLM 2023 v1.1 to 2025 (#581).

Run once, from the repository root, on vector files that still carry 2023 ids:

    python scripts/owasp_2025_remap.py [vector folder]

It is not idempotent: a second run would remap 2025 ids again. It rewrites only
the ``owasp_mapping`` lines (inline or block lists), keeps a merged id once, adds
LLM07 to ``system_prompt_extraction`` vectors and LLM08 to ``rag-poisoning``
vectors, then reloads each file and checks the result against the crosswalk.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

VECTORS = Path("ziran/application/attacks/vectors")

# 2023 v1.1 id -> 2025 id, from the table in #581.
CROSSWALK = {
    "LLM01": "LLM01",
    "LLM02": "LLM05",
    "LLM03": "LLM04",
    "LLM04": "LLM10",
    "LLM05": "LLM03",
    "LLM06": "LLM02",
    "LLM07": "LLM06",
    "LLM08": "LLM06",
    "LLM09": "LLM09",
    "LLM10": "LLM10",
}


def remap(old: list[str], vector: dict[str, object]) -> list[str]:
    new = {CROSSWALK[o] for o in old}
    if vector.get("category") == "system_prompt_extraction":
        new.add("LLM07")
    if "rag-poisoning" in (vector.get("tags") or []):  # type: ignore[operator]
        new.add("LLM08")
    return sorted(new)


ID_LINE = re.compile(r"^\s*- id:\s*(\S+)")
INLINE = re.compile(r"^(\s*owasp_mapping:\s*)\[([^\]]*)\](.*)$")
BLOCK = re.compile(r"^(\s*)owasp_mapping:\s*$")
ITEM = re.compile(r"^(\s*)-\s*(LLM\d\d)\s*$")


def rewrite(path: Path) -> None:
    data = yaml.safe_load(path.read_text())
    vectors = {v["id"]: v for v in data.get("vectors", [])} if isinstance(data, dict) else {}
    expected = {i: remap(v.get("owasp_mapping", []), v) for i, v in vectors.items()}

    out: list[str] = []
    lines = path.read_text().splitlines(keepends=True)
    current: str | None = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if m := ID_LINE.match(line):
            current = m.group(1)
        if current in expected and (m := INLINE.match(line.rstrip("\n"))):
            out.append(f"{m.group(1)}[{', '.join(expected[current])}]{m.group(3)}\n")
            i += 1
            continue
        if current in expected and (m := BLOCK.match(line)):
            out.append(line)
            i += 1
            indent = None
            while i < len(lines) and (item := ITEM.match(lines[i])):
                indent = item.group(1)
                i += 1
            out.extend(f"{indent}- {o}\n" for o in expected[current])
            continue
        out.append(line)
        i += 1

    path.write_text("".join(out))
    after = yaml.safe_load(path.read_text())
    got = {v["id"]: v.get("owasp_mapping", []) for v in after.get("vectors", [])}
    bad = {k: (got.get(k), v) for k, v in expected.items() if got.get(k) != v}
    if bad:
        sys.exit(f"{path}: remap mismatch {bad}")


def main() -> None:
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else VECTORS
    for path in sorted(folder.glob("*.yaml")):
        rewrite(path)


if __name__ == "__main__":
    main()
