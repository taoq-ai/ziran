"""Documented command and option names match the live Click CLI."""

from __future__ import annotations

import re
import shlex
from html import unescape
from pathlib import Path
from typing import TYPE_CHECKING

import click
import pytest
import yaml
from markdown import Markdown, markdown
from markdown.treeprocessors import Treeprocessor
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator
    from xml.etree.ElementTree import Element

    from yaml.nodes import Node

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2]
CLI_REFERENCE = ROOT / "docs/reference/cli.md"
OPTION = re.compile(r"--[\w][\w-]*|-[\w]")
COMMAND = re.compile(r"[a-z][\w-]*")
WRAPPERS = {("uv", "run"), ("docker", "run")}
SEPARATORS = {";", "&", "&&", "|", "||", "(", ")"}
SCRIPT_KEYS = {"run", "script", "command", "entry", "before_script", "after_script"}
# Treat documentation placeholders and CI substitutions as opaque shell words.
PLACEHOLDER = re.compile(r"\$\{\{.*?\}\}|\$\([^)]*\)|<< +pipeline\.[^>]+>>|<[\w .-]+>")


def _line_of(text: str, fragment: str, start: int = 0) -> int:
    # Python-Markdown does not expose source positions for rendered elements.
    return text.count("\n", 0, max(start, text.find(fragment, start))) + 1


def _shell_lines(text: str, line: int) -> Iterator[tuple[int, str]]:
    continued = ""
    start = line
    for number, raw in enumerate(text.splitlines(), line):
        if not continued:
            start = number
        if raw.endswith("\\"):
            continued += raw[:-1]
        else:
            yield start, (continued + raw).strip()
            continued = ""


class _MarkdownSnippets(Treeprocessor):
    def run(self, root: Element) -> None:
        self.spans = []
        self.rows = []
        heading = ""
        for element in root.iter():
            if element.tag == "code":
                self.spans.append(unescape("".join(element.itertext())))
            elif element.tag in {"h1", "h2", "h3"}:
                heading = "".join(element.itertext()).strip() if element.tag == "h3" else ""
            elif element.tag == "tr" and heading.startswith("ziran "):
                cell = element.find("td")
                if cell is not None:
                    label = unescape("".join(cell.itertext())).strip()
                    if label.startswith("-"):
                        self.rows.append((heading, label))


def _markdown_snippets(path: Path, text: str) -> Iterator[tuple[int, str]]:
    fences = []

    def capture_fence(source: str, language: str, *_args: object, **_kwargs: object) -> str:
        fences.append((language, source))
        return "<pre></pre>"

    md = Markdown(
        extensions=["tables", "pymdownx.superfences", "md_in_html"],
        extension_configs={
            "pymdownx.superfences": {
                "custom_fences": [{"name": "*", "class": "", "format": capture_fence}]
            }
        },
    )
    snippets = _MarkdownSnippets(md)
    md.treeprocessors.register(snippets, "cli_snippets", 5)
    md.convert(text)
    for span in snippets.spans:
        yield _line_of(text, span), span.replace("\n", " ")
    for language, body in fences:
        line = _line_of(text, body.splitlines()[0].strip()) if body else 1
        if language in {"yaml", "yml"}:
            try:
                scalars = list(_yaml_scalars(body, line))
            except yaml.YAMLError:
                # The docs also contain partial YAML snippets.
                yield from _shell_lines(body, line)
            else:
                yield from scalars
        else:
            yield from _shell_lines(body, line)
    if path == CLI_REFERENCE:
        for heading, label in snippets.rows:
            yield (
                _line_of(text, label.split()[0].rstrip(","), max(0, text.find(heading))),
                f"{heading} {label.replace(',', ' ').replace('|', ' ')}",
            )


def _yaml_scalars(text: str, line: int) -> Iterator[tuple[int, str]]:
    visited = set()

    def walk(node: Node, script: bool) -> Iterator[tuple[int, str]]:
        # YAML aliases can refer back to a node already on the path.
        if (node, script) in visited:
            return
        visited.add((node, script))
        if isinstance(node, MappingNode):
            for key, value in node.value:
                yield from walk(value, isinstance(key, ScalarNode) and key.value in SCRIPT_KEYS)
        elif isinstance(node, SequenceNode):
            for value in node.value:
                yield from walk(value, script)
        elif isinstance(node, ScalarNode) and "ziran" in node.value:
            start = line + node.start_mark.line + (node.style in {">", "|"})
            if script:
                yield from _shell_lines(node.value, start)
            if "`ziran " in node.value:
                for offset, snippet in _markdown_snippets(Path(""), node.value):
                    yield start + offset - 1, snippet

    for document in yaml.compose_all(text, Loader=yaml.SafeLoader):
        yield from walk(document, script=True)


def _snippets(path: Path, text: str) -> Iterator[tuple[int, str]]:
    if path.suffix == ".md":
        yield from _markdown_snippets(path, text)
    elif path.suffix in {".yaml", ".yml"}:
        yield from _yaml_scalars(text, 1)
    else:
        yield from _shell_lines(text, 1)


def _invocations(snippet: str) -> Iterator[tuple[str, list[str]]]:
    if "ziran" not in snippet:
        return
    snippet = snippet.removeprefix("$ ").strip()
    if snippet.startswith("sh "):  # Jenkins `sh 'command'`
        snippet = snippet[3:].strip()
        if snippet.startswith(("'", '"')) and snippet.endswith(snippet[0]):
            snippet = snippet[1:-1]
    lexer = shlex.shlex(PLACEHOLDER.sub("VALUE", snippet), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    words = []
    try:
        for word in lexer:
            if word in SEPARATORS:
                yield from _command(words)
                words = []
            else:
                words.append(word)
    except ValueError:
        # Some examples are fragments. Inspect the complete words we read.
        pass
    yield from _command(words)


def _command(words: list[str]) -> Iterator[tuple[str, list[str]]]:
    wrapped = tuple(words[:2]) in WRAPPERS or (words and words[0] in {"uvx", "command", "exec"})
    if wrapped and "ziran" in words:
        words = words[words.index("ziran") :]
    if len(words) >= 2 and words[0] == "ziran" and COMMAND.fullmatch(words[1]):
        yield words[1], words[2:]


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


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        pytest.param(
            Path("example.md"),
            '```bash\nziran scan "--no-such-flag"\n```\n',
            ["ziran scan has no option --no-such-flag"],
            id="double-quoted-option",
        ),
        pytest.param(
            Path("example.md"),
            "```bash\nziran ci '--no-such-flag'\n```\n",
            ["ziran ci has no option --no-such-flag"],
            id="single-quoted-option",
        ),
        pytest.param(
            Path("gitlab-ci.yml"),
            "script: >-2\n  ziran ci\n  --result-file x\n",
            ["ziran ci has no option --result-file"],
            id="folded-explicit-indent",
        ),
        pytest.param(
            Path("gitlab-ci.yml"),
            "script:\n  - >-  \n    ziran ci\n    --no-such-flag\n",
            ["ziran ci has no option --no-such-flag"],
            id="folded-trailing-spaces",
        ),
        pytest.param(
            Path("example.md"),
            "> ```bash\n> ziran ci --no-such-flag\n> ```\n",
            ["ziran ci has no option --no-such-flag"],
            id="blockquote-fence",
        ),
        pytest.param(
            CLI_REFERENCE,
            "### `ziran ci`\n\n| Option | Description |\n| --- | --- |\n"
            "| **`--no-such-flag`** | Invalid |\n",
            ["ziran ci has no option --no-such-flag"],
            id="bold-option-row",
        ),
        pytest.param(
            CLI_REFERENCE,
            "### `ziran ci`\n\nOption | Description\n--- | ---\n`--bad-option` | Invalid\n",
            ["ziran ci has no option --bad-option"],
            id="option-row-without-leading-pipe",
        ),
        pytest.param(
            Path("example.md"),
            "The command `ziran no-such-command` is invalid.\n\n"
            "```bash\nziran cache no-such-subcommand\n"
            "ziran scan \\\n  --no-such-flag\n```\n",
            [
                "unknown command: ziran no-such-command",
                "unknown subcommand: ziran cache no-such-subcommand",
                "ziran scan has no option --no-such-flag",
            ],
            id="inline-subcommand-and-continuation",
        ),
        pytest.param(Path("example.md"), "ziran wraps each tool\n", [], id="plain-prose"),
    ],
)
def test_cli_snippet_diagnostics(path: Path, text: str, expected: list[str]) -> None:
    assert [
        problem
        for _, snippet in _snippets(path, text)
        for name, args in _invocations(snippet)
        for problem in _check(name, args)
    ] == expected


def test_ci_integrations_documents_gate_config() -> None:
    guide = (ROOT / "docs/guides/ci-integrations.md").read_text(encoding="utf-8")
    intro = markdown(guide.partition("## GitHub Actions")[0], extensions=["tables"])
    assert 'href="cicd-integration.md#gate-configuration"' in intro
    assert "<code>severity_thresholds</code>" in intro
    assert "Minimum severity that fails the gate" not in intro
    assert not re.search(r"^\|", intro, re.M)
