"""Documented command and option names match the live Click CLI."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

import click
import pytest

from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2]
CLI_REFERENCE = ROOT / "docs/reference/cli.md"
FENCE = re.compile(r"^ *(`{3,}|~{3,})[^\n]*\n(.*?)^ *\1[ \t]*$", re.M | re.S)
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
FOLDED = re.compile(
    r"^([ \t]*)(?:- |(?:- )?[\w-]+: *)>[+-]?(?: +#.*)?\n((?:\1[ \t]+[^\n]*\n)+)", re.M
)
COMMAND = re.compile(
    r"^\s*(?:(?:uv run|docker run|uvx|command|exec)\s+(?:.*?\s+)?)?"
    r"ziran\s+([a-z][\w-]*)(?=$|[\s'\"<>&;|])"
)
SCRIPT_PREFIX = re.compile(r"^(?:\$\s+|(?:-\s*)?(?:run|script|command|entry):\s*|sh\s+)")
# Treat quoted values, shell substitutions, CI expressions and placeholders as single tokens.
TOKEN = re.compile(
    r""""(?:\\.|[^"\\])*"|'[^']*'|\$\{\{.*?\}\}|\$\{[^}]*\}|\$\([^)]*\)|"""
    r"<< +pipeline\.[^>]+>>|<[\w -]+>|[;&|<>#]|[^\s'\";&|<>#]+"
)
OPTION = re.compile(r"--[\w][\w-]*|-[\w]")


def _spans(text: str, line: int) -> Iterator[tuple[int, str]]:
    for match in SPAN.finditer(text):
        yield line + text.count("\n", 0, match.start()), " ".join(match[2].split())


def _shell_lines(text: str, line: int) -> Iterator[tuple[int, str]]:
    # Keep the original line numbers after folding or joining lines.
    def fold(match: re.Match[str]) -> str:
        body = match[2]
        return "\n" + " ".join(body.splitlines()) + "\n" * body.count("\n")

    continued = ""
    start = line
    for number, raw in enumerate(FOLDED.sub(fold, text + "\n").splitlines(), line):
        if not continued:
            start = number
        current = raw.strip()
        if current.endswith("\\"):
            continued += current[:-1] + " "
        else:
            yield start, continued + current
            continued = ""


def _snippets(path: Path, text: str) -> Iterator[tuple[int, str]]:
    if path.suffix != ".md":
        yield from _spans(text, 1)
        yield from _shell_lines(text, 1)
        return

    offset = 0
    for match in FENCE.finditer(text):
        yield from _spans(text[offset : match.start()], 1 + text.count("\n", 0, offset))
        yield from _shell_lines(match[2], 1 + text.count("\n", 0, match.start(2)))
        offset = match.end()
    yield from _spans(text[offset:], 1 + text.count("\n", 0, offset))

    if path == CLI_REFERENCE:
        heading = ""
        for number, line in enumerate(text.splitlines(), 1):
            if re.match(r"^#{1,3} ", line):
                heading = line.removeprefix("### ").strip("`")
            if heading.startswith("ziran ") and re.match(r"^\s*\|\s*`?-", line):
                label = line.split("|", 2)[1].replace("`", "").replace(",", " ")
                yield number, f"{heading} {label}"


def _invocations(snippet: str) -> Iterator[tuple[str, list[str]]]:
    snippet = SCRIPT_PREFIX.sub("", snippet, count=1)
    if snippet.startswith(("'", '"')) and snippet.endswith(snippet[0]):
        snippet = snippet[1:-1]
    start = 0
    for token in TOKEN.finditer(snippet + ";"):
        if token[0] not in {";", "|", "&", "#"}:
            continue
        if match := COMMAND.match(snippet[start : token.start()]):
            args = []
            for arg in TOKEN.findall(snippet[start + match.end() : token.start()]):
                if arg in {"<", ">"}:
                    break
                args.append(arg)
            yield match[1], args
        if token[0] == "#":
            break
        start = token.end()


def _check(name: str, args: list[str]) -> Iterator[str]:
    command: click.Command = cli
    invoked = "ziran"
    while isinstance(command, click.Group):
        with click.Context(command) as ctx:
            child = command.get_command(ctx, name)
        if child is None:
            yield f"unknown {'command' if command is cli else 'subcommand'}: {invoked} {name}"
            return
        command = child
        invoked += f" {name}"
        if isinstance(command, click.Group):
            if not args or args[0].startswith("-"):
                break
            name = args.pop(0)

    with click.Context(command) as ctx:
        options = {
            flag
            for param in command.get_params(ctx)
            if isinstance(param, click.Option)
            for flag in param.opts + param.secondary_opts
        }
    for arg in args:
        flag = arg.lstrip("[").partition("=")[0].rstrip("],")
        if flag == "--":
            break
        if OPTION.fullmatch(flag) and flag not in options:
            yield f"{invoked} has no option {flag}"


def test_documented_cli_commands() -> None:
    templates = ROOT / "examples/07-cicd-quality-gate"
    docs = ROOT / "docs"
    paths = [ROOT / name for name in ("README.md", "SKILL.md", "action.yml")]
    paths += [
        path
        for path in docs.rglob("*.md")
        if path.relative_to(docs).parts[0] not in {"decisions", "proposals", "research"}
    ]
    paths += list((ROOT / "examples").rglob("README.md"))
    paths += [templates / "Jenkinsfile", *templates.glob("*.yml"), *templates.glob("*.yaml")]

    problems = set()
    for path in sorted(paths):
        for line, snippet in _snippets(path, path.read_text(encoding="utf-8")):
            # These references are detection-rule metadata labels.
            if path.name == "detection-rules.md" and snippet in {
                "ziran finding <id>",
                "ziran fingerprint <sha256>",
                "ziran vector <id>",
            }:
                continue
            for name, args in _invocations(snippet):
                for problem in _check(name, args):
                    problems.add((path.relative_to(ROOT), line, problem))

    assert not problems, "\n".join(
        f"{path}:{line}: {problem}" for path, line, problem in sorted(problems)
    )
