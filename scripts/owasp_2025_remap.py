"""One-shot remap of vector ``owasp_mapping`` ids from OWASP LLM 2023 v1.1 to 2025 (#581).

Run from the repository root on vector files that still carry 2023 ids:

    python scripts/owasp_2025_remap.py [vector folder] [--force]

It rewrites only the ``owasp_mapping`` lines (inline or block lists, comments
kept), keeps a merged id once, adds LLM07 to ``system_prompt_extraction`` vectors
and LLM08 to ``rag-poisoning`` vectors, and writes ``MARKER`` as the first line.
A file that already starts with the marker is refused unless ``--force``, so a
second run cannot remap 2025 ids again. Every file is rewritten and checked in
memory first; nothing is written unless all pass. Symlinks are skipped.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

VECTORS = Path("ziran/application/attacks/vectors")
MARKER = "# owasp-llm: 2025\n"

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
BLOCK = re.compile(r"^(\s*)owasp_mapping:\s*(#.*)?$")
ITEM = re.compile(r"^(\s*)-\s*(LLM\d\d)\s*(#.*)?$")
COMMENT = re.compile(r"^(\s*)#")


def rewrite(text: str, name: str = "<text>") -> str:
    """Return ``text`` remapped, with the marker; raise ``ValueError`` on a bad result."""
    data = yaml.safe_load(text)
    vectors = {v["id"]: v for v in data.get("vectors", [])} if isinstance(data, dict) else {}
    expected = {i: remap(v.get("owasp_mapping") or [], v) for i, v in vectors.items()}

    out: list[str] = [MARKER]
    lines = text.splitlines(keepends=True)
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
            indent = m.group(1) + "  "
            ids: list[str] = []
            # Item comments cannot follow a merged id, so they move above the list.
            while i < len(lines) and ((item := ITEM.match(lines[i])) or COMMENT.match(lines[i])):
                if item:
                    indent = item.group(1)
                    ids.append(item.group(2))
                    if item.group(3):
                        out.append(f"{indent}{item.group(3)}\n")
                else:
                    out.append(lines[i])
                i += 1
            out.extend(f"{indent}- {o}\n" for o in expected[current])
            continue
        out.append(line)
        i += 1

    new = "".join(out)
    after = yaml.safe_load(new)
    got = {v["id"]: v.get("owasp_mapping") or [] for v in after.get("vectors", [])}
    bad = {k: (got.get(k), v) for k, v in expected.items() if got.get(k) != v}
    if bad:
        raise ValueError(f"{name}: remap mismatch {bad}")
    return new


def main(argv: list[str]) -> int:
    force = "--force" in argv
    args = [a for a in argv if a != "--force"]
    folder = Path(args[0]) if args else VECTORS
    done: dict[Path, str] = {}
    for path in sorted(folder.glob("*.yaml")):
        if path.is_symlink():
            print(f"skip symlink {path}", file=sys.stderr)
            continue
        text = path.read_text()
        if text.startswith(MARKER) and not force:
            print(
                f"{path}: already 2025 ({MARKER.strip()}); use --force to remap again",
                file=sys.stderr,
            )
            return 1
        try:
            done[path] = rewrite(text.removeprefix(MARKER), str(path))
        except (ValueError, yaml.YAMLError, KeyError, TypeError, AttributeError) as e:
            print(f"{path}: {e}; nothing written", file=sys.stderr)
            return 1
    for path, new in done.items():
        path.write_text(new)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
