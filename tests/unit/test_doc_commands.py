"""Documented commands, options, choices and arguments match the live Click CLI."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from html import unescape
from pathlib import Path
from typing import TYPE_CHECKING

import click
import pytest
import yaml
from markdown import Markdown, markdown
from markdown.treeprocessors import Treeprocessor
from yaml.nodes import MappingNode, ScalarNode, SequenceNode
from yaml.tokens import ScalarToken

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
SCRIPT_KEYS = {"run", "script", "command", "entry", "before_script", "after_script"}
# Match candidate shell words across quotes, escapes and YAML-indented continuations.
# shlex still reads the original spelling after shell lines are joined.
ZIRAN_WORD = re.compile(
    r"(?<![\w./-])" + r"""(?:\\\n[ \t]*|['"\\])*""".join("ziran") + r"""(?=["'\\\s();<>|&]|$)"""
)
COMMENT_SPAN = re.compile(r"`+[^`\n]*?\bziran\s+[^`\n]*`+")
COMMENT_ERROR = "ziran code span in a comment; move it into a checked example"
BLOCK_SCALAR = re.compile(r"(?:^|\s)[>|][1-9+-]{0,2}\s*(?:#.*)?$")
# A word that stands for a value: <id>, [OPTIONS], ..., $VAR or an uppercase metavar.
STAND_IN = re.compile(r"\$|\.\.\.|^[\[<]|^[A-Z][A-Z_]*$")
# CI expressions expand before the shell sees the script.
PLACEHOLDER = re.compile(r"\$\{\{[^{}]*\}\}|\$\(Build\.[\w.]+\)|<< +pipeline\.[\w.-]+ +>>")
# Check operators against source spelling. POSIX shlex decodes ';' and ;
# to the same word, so the resulting token alone cannot identify syntax.
SHELL_SYNTAX = re.compile(
    r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.|(?P<comment>(?<!\S)#.*)|(?P<operator>[();<>|&`]+)"""
)
# Keys are (repo-relative file, exact extracted example). The value records
# why the example is safe and, where possible, the literal CLI words to check.
ALLOW_LIST: dict[tuple[str, str], tuple[str, str | None]] = {
    ("SKILL.md", "ziran = ziran.interfaces.cli.main:cli"): ("Python entry point", None),
    ("action.yml", "ziran $CMD $EXTRA_ARGS"): (
        "Action dispatch uses a command and arguments supplied by the workflow",
        None,
    ),
    (
        "docs/community/contributing.md",
        "git clone https://github.com/taoq-ai/ziran.git && cd ziran",
    ): (
        "ziran is a directory operand to cd",
        None,
    ),
    ("docs/getting-started.md", "git clone https://github.com/taoq-ai/ziran.git && cd ziran"): (
        "ziran is a directory operand to cd",
        None,
    ),
    ("docs/getting-started.md", "docker build --build-arg ZIRAN_VERSION=<version> -t ziran ."): (
        "ziran is the image tag in a Docker build example",
        None,
    ),
    ("docs/guides/claude-code.md", "ziran>=0.40.0"): ("Package version requirement", None),
    ("docs/guides/detection-rules.md", "ziran finding <id>"): ("Detection metadata label", None),
    ("docs/guides/detection-rules.md", "ziran fingerprint <sha256>"): (
        "Detection metadata label",
        None,
    ),
    ("docs/guides/detection-rules.md", "ziran vector <id>"): ("Detection metadata label", None),
    ("docs/guides/otel-tracing.md", 'resource = Resource.create({"service.name": "ziran"})'): (
        "Python service name",
        None,
    ),
    ("docs/reference/cli.md", "ziran COMMAND --help"): ("COMMAND stands for any subcommand", None),
    (
        "docs/concepts/attack-vectors.md",
        "ziran scan --attacker-model <litellm id>",
    ): ("Angle brackets mark a model ID", "ziran scan --attacker-model MODEL"),
    (
        "docs/concepts/tool-chains.md",
        "ziran analyze-traces --typed-chains --predeploy-result <scan-report.json>",
    ): (
        "Angle brackets mark an input filename",
        "ziran analyze-traces --typed-chains --predeploy-result scan-report.json",
    ),
    ("docs/guides/ci-integrations.md", "ziran ci --min-corroboration <level>"): (
        "Angle brackets mark one option value",
        "ziran ci --min-corroboration LEVEL",
    ),
    (
        "docs/guides/mcp-hostile-server.md",
        "ziran report /abs/path/ziran-mcp-record/mcp-hostile-<id>_report.json",
    ): ("The recording ID goes into the filename", "ziran report report.json"),
    (
        "docs/guides/mcp-hostile-server.md",
        "ziran report /abs/path/ziran-mcp-record/mcp-hostile-<id>_report.json --format markdown",
    ): ("The recording ID goes into the filename", "ziran report report.json --format markdown"),
    (
        "docs/guides/scanning-agents.md",
        "# Create a target config\n"
        "cat > target.yaml << 'EOF'\n"
        'name: "My Agent"\n'
        'url: "https://my-agent.example.com"\n'
        "protocol: auto\n"
        "auth:\n"
        "  type: bearer\n"
        "  token_env: MY_API_KEY\n"
        "EOF\n\n"
        "# Scan it\n"
        "ziran scan --target target.yaml",
    ): ("The here-doc writes the config before the scan", "ziran scan --target target.yaml"),
    (
        "docs/reference/attack-library.md",
        "# carriers.yaml, for `ziran scan --carriers carriers.yaml`",
    ): ("The YAML comment shows how to use this file", "ziran scan --carriers carriers.yaml"),
    ("docs/reference/cli.md", "ziran analyze-traces --source otel|langfuse|langsmith [OPTIONS]"): (
        "The pipe shows alternative values",
        "ziran analyze-traces --source otel",
    ),
    (
        "docs/reference/cli.md",
        "ziran pentest --goal TEXT --llm-provider NAME --llm-model NAME "
        "(--target FILE | --framework NAME) [OPTIONS]",
    ): (
        "The usage synopsis shows alternative option names",
        "ziran pentest --goal TEXT --llm-provider NAME --llm-model NAME --target FILE --framework NAME",
    ),
    (
        "docs/reference/cli.md",
        "ziran validate TARGET_CONFIG [--protocol rest|openai|mcp|a2a|browser|auto]",
    ): (
        "The pipes show alternative values",
        "ziran validate TARGET_CONFIG --protocol rest",
    ),
    (
        "docs/reference/cli.md",
        "ziran watch-registry (--config FILE | --from-claude-config FILE) [OPTIONS]",
    ): (
        "The usage synopsis shows alternative option names",
        "ziran watch-registry --config FILE --from-claude-config FILE",
    ),
    ("docs/reference/observability.md", "ziran scan ... 2> run.log"): (
        "Bash redirects stderr to the log file",
        "ziran scan",
    ),
    ("docs/reference/observability.md", "ziran --log-format json scan --target ./target.yaml"): (
        "The example sets the root log format",
        "ziran scan --target ./target.yaml",
    ),
    ("docs/reference/observability.md", "ziran --log-format text scan --target ./target.yaml"): (
        "The example sets the root log format",
        "ziran scan --target ./target.yaml",
    ),
    (
        "docs/reference/observability.md",
        "ziran --log-format json scan --target ./target.yaml 2> run.log",
    ): (
        "Bash redirects stderr to the log file",
        "ziran scan --target ./target.yaml",
    ),
    (
        "docs/reference/observability.md",
        "ziran --log-format json scan --target ./target.yaml 2>&1 | vector",
    ): ("Bash sends the logs to the Vector collector", "ziran scan --target ./target.yaml"),
    (
        "examples/28-langfuse-live-analysis/README.md",
        "0 * * * * cd /srv/ziran && ziran analyze-traces --source langfuse --incremental "
        "--out reports --alert --config alerts.yaml",
    ): (
        "Cron supplies the schedule and Bash changes directory before the analysis",
        "ziran analyze-traces --source langfuse --incremental --out reports --alert --config alerts.yaml",
    ),
}


@dataclass(frozen=True)
class _Unchecked:
    source: str
    reason: str


def _line_of(text: str, fragment: str, start: int = 0) -> int:
    # Python-Markdown does not expose source positions for rendered elements.
    return text.count("\n", 0, max(start, text.find(fragment, start))) + 1


def _shell_lines(text: str, line: int) -> Iterator[tuple[int, str | _Unchecked]]:
    continued = ""
    start = line
    has_command = ZIRAN_WORD.search(text)
    for number, raw in enumerate(text.splitlines(), line):
        if not continued:
            start = number
        if raw.endswith("\\"):
            continued += raw[:-1]
            continue
        snippet = (continued + raw).strip()
        continued = ""
        if has_command and not ZIRAN_WORD.search(snippet):
            # A here-document can put the ziran example on a later source line.
            for match in SHELL_SYNTAX.finditer(PLACEHOLDER.sub("VALUE", snippet)):
                operator = match["operator"]
                if operator and "<<" in operator:
                    yield (
                        start,
                        _Unchecked(text, f"unsupported shell syntax {operator!r} in ziran example"),
                    )
                    return
        yield start, snippet
    if continued:
        yield start, continued + "\\"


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


def _markdown_snippets(path: Path, text: str) -> Iterator[tuple[int, str | _Unchecked]]:
    fences = []

    def capture_fence(source: str, language: str, *_args: object, **_kwargs: object) -> str:
        fences.append((language, source))
        return "<pre></pre>"

    md = Markdown(
        extensions=[
            "tables",
            "pymdownx.superfences",
            "pymdownx.tabbed",
            "admonition",
            "pymdownx.details",
            "md_in_html",
        ],
        extension_configs={
            "pymdownx.tabbed": {"alternate_style": True},
            "pymdownx.superfences": {
                "custom_fences": [{"name": "*", "class": "", "format": capture_fence}]
            },
        },
    )
    snippets = _MarkdownSnippets(md)
    md.treeprocessors.register(snippets, "cli_snippets", 5)
    md.convert(text)
    for block in md.htmlStash.rawHtmlBlocks:
        if block.startswith("<!--") and (match := COMMENT_SPAN.search(block)):
            line = _line_of(text, block) + block.count("\n", 0, match.start())
            yield line, _Unchecked(block, COMMENT_ERROR)
    for span in snippets.spans:
        yield _line_of(text, span), span.replace("\n", " ")
    cursor = 0
    for language, body in fences:
        if not body:
            continue
        first = body.splitlines()[0].strip()
        match = re.search(rf"(?m)^[ \t>]*{re.escape(first)}[ \t]*$", text[cursor:])
        line = _line_of(text, first, cursor)
        if match:
            line = text.count("\n", 0, cursor + match.start()) + 1
            cursor += match.end()
        if language in {"yaml", "yml"}:
            yield from _yaml_snippets(body, line)
        elif not language and any(BLOCK_SCALAR.search(raw) for raw in body.splitlines()):
            yield from _ambiguous_yaml(
                body, line, "unparseable YAML block scalar in an unlabelled fence; label it yaml"
            )
        else:
            yield from _shell_lines(body, line)
    if path == CLI_REFERENCE:
        for heading, label in snippets.rows:
            yield (
                _line_of(text, label.split()[0].rstrip(","), max(0, text.find(heading))),
                f"{heading} {label.replace(',', ' ').replace('|', ' ').replace(' / ', ' ')}",
            )


def _yaml_scalars(text: str, line: int) -> Iterator[tuple[int, str | _Unchecked]]:
    visited = set()

    def walk(node: Node, script: bool) -> Iterator[tuple[int, str | _Unchecked]]:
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
        elif isinstance(node, ScalarNode):
            start = line + node.start_mark.line + (node.style in {">", "|"})
            if script:
                yield from _shell_lines(node.value, start)
            if COMMENT_SPAN.search(node.value) and not script:
                for offset, snippet in _markdown_snippets(Path(""), node.value):
                    yield start + offset - 1, snippet

    for document in yaml.compose_all(text, Loader=yaml.SafeLoader):
        yield from walk(document, script=True)


def _ambiguous_yaml(text: str, line: int, reason: str) -> Iterator[tuple[int, _Unchecked]]:
    if match := ZIRAN_WORD.search(text):
        yield line + text.count("\n", 0, match.start()), _Unchecked(text, reason)


def _yaml_snippets(text: str, line: int) -> Iterator[tuple[int, str | _Unchecked]]:
    try:
        # Collect before yielding so malformed YAML cannot pass via a partial parse.
        scalars = list(_yaml_scalars(text, line))
    except yaml.YAMLError:
        yield from _ambiguous_yaml(text, line, "cannot parse YAML containing a ziran example")
        return
    yield from scalars
    if not COMMENT_SPAN.search(text):
        return
    # PyYAML omits comments from the node tree. Mask scalar source ranges
    # before looking for comments so quoted strings and script bodies keep
    # their own handling.
    cursor = 0
    for token in yaml.scan(text, Loader=yaml.SafeLoader):
        if isinstance(token, ScalarToken):
            yield from _yaml_comments(text, line, cursor, token.start_mark.index)
            cursor = token.end_mark.index
    yield from _yaml_comments(text, line, cursor, len(text))


def _yaml_comments(text: str, line: int, start: int, end: int) -> Iterator[tuple[int, _Unchecked]]:
    for number, raw in enumerate(text[start:end].splitlines(), line + text.count("\n", 0, start)):
        if "#" in raw and COMMENT_SPAN.search(raw.partition("#")[2]):
            yield number, _Unchecked(raw.strip(), COMMENT_ERROR)


def _snippets(path: Path, text: str) -> Iterator[tuple[int, str | _Unchecked]]:
    if path.suffix == ".md":
        yield from _markdown_snippets(path, text)
    elif path.suffix in {".yaml", ".yml"}:
        yield from _yaml_snippets(text, 1)
    else:
        yield from _shell_lines(text, 1)


def _invocation(snippet: str) -> tuple[str, list[str]] | None:
    if not ZIRAN_WORD.search(snippet):
        return None
    snippet = snippet.removeprefix("$ ").strip()
    if snippet.startswith("sh "):  # Jenkins `sh 'command'`
        script = snippet[3:].strip()
        if script.startswith(("'", '"')) and script.endswith(script[0]):
            snippet = script[1:-1]
    source = PLACEHOLDER.sub("VALUE", snippet)
    for match in SHELL_SYNTAX.finditer(source):
        if comment := match["comment"]:
            if COMMENT_SPAN.search(comment):
                raise ValueError(COMMENT_ERROR)
            source = source[: match.start()]
            break
        if operator := match["operator"]:
            raise ValueError(f"unsupported shell syntax {operator!r} in ziran example")
    lexer = shlex.shlex(source, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError as exc:
        raise ValueError(f"cannot tokenize ziran example: {exc}") from exc
    if "ziran" not in words:
        if any(word.lstrip().startswith("ziran ") for word in words):
            raise ValueError("unparseable ziran command")
        return None
    wrapped = tuple(words[:2]) in WRAPPERS or words[0] in {"uvx", "command", "exec"}
    if wrapped:
        words = words[words.index("ziran") :]
    if words[0] == "ziran":
        if len(words) >= 2 and COMMAND.fullmatch(words[1]):
            return words[1], words[2:]
        if words[1:] in ([], ["--help"], ["--version"]):
            return None
    if words in (
        ["pip", "install", "ziran"],
        ["pipx", "install", "ziran"],
        ["python", "-m", "pip", "install", "ziran"],
    ):
        return None
    raise ValueError("unparseable ziran command")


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
    options_ok = True
    # usage synopses wrap options in brackets and lists end words with commas
    args = [word for arg in args if (word := arg.strip("[],"))]
    for arg in args:
        flag = arg.partition("=")[0]
        if flag == "--":
            break
        if flag.startswith("--") and any(char.isspace() for char in flag):
            options_ok = False
            yield "unparseable ziran command"
        if OPTION.fullmatch(flag) and flag not in options:
            options_ok = False
            yield f"{invoked} has no option {flag}"
    if options_ok and not isinstance(command, click.Group):
        yield from _check_values(command, invoked, args)


def _check_values(command: click.Command, invoked: str, args: list[str]) -> Iterator[str]:
    """Refuse bad choices and extra arguments with Click's parser; no callback or type runs."""
    with click.Context(command) as ctx:
        try:
            values, extra, _ = command.make_parser(ctx).parse_args(list(args))
        except click.BadOptionUsage as exc:
            # prose may end on a bare option name, such as `ziran scan --phases`
            if args[-1] != exc.option_name:
                yield f"{invoked}: {exc.format_message()}"
            return
        except click.UsageError as exc:
            yield f"{invoked}: {exc.format_message()}"
            return
        for word in extra:
            if not STAND_IN.search(word):
                yield f"{invoked} takes no argument {word}"
        for param in command.get_params(ctx):
            if not isinstance(param.type, click.Choice):
                continue
            given = values.get(param.name)
            for value in given if isinstance(given, list | tuple) else [given]:
                if isinstance(value, str) and not STAND_IN.search(value):
                    try:
                        param.type.convert(value, param, ctx)
                    except click.BadParameter as exc:
                        yield f"{invoked} {param.opts[0]}: {exc.message}"


def _diagnostics(path: Path, text: str) -> Iterator[tuple[int, str]]:
    relative = path.relative_to(ROOT) if path.is_absolute() else path
    for line, snippet in _snippets(path, text):
        source = snippet.source if isinstance(snippet, _Unchecked) else snippet
        if exception := ALLOW_LIST.get((relative.as_posix(), source)):
            _, replacement = exception
            if replacement is None:
                continue
            snippet = replacement
        if isinstance(snippet, _Unchecked):
            yield line, snippet.reason
            continue
        try:
            invocation = _invocation(snippet)
        except ValueError as exc:
            yield line, str(exc)
        else:
            if invocation:
                for problem in _check(*invocation):
                    yield line, problem


def test_documented_cli_commands() -> None:
    templates = ROOT / "examples/07-cicd-quality-gate"
    docs = ROOT / "docs"
    paths = [ROOT / name for name in ("README.md", "SKILL.md", "action.yml")]
    paths += [
        path
        for path in docs.rglob("*.md")
        if path.relative_to(docs).parts[0] not in {"decisions", "proposals", "research"}
    ]
    paths += [p for p in (ROOT / "examples").rglob("README.md") if "node_modules" not in p.parts]
    paths += [templates / "Jenkinsfile", *templates.glob("*.yml"), *templates.glob("*.yaml")]

    problems = {
        (path.relative_to(ROOT), line, problem)
        for path in paths
        for line, problem in _diagnostics(path, path.read_text(encoding="utf-8"))
    }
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
    assert [problem for _, problem in _diagnostics(path, text)] == expected


def test_ci_integrations_documents_gate_config() -> None:
    guide = (ROOT / "docs/guides/ci-integrations.md").read_text(encoding="utf-8")
    intro = markdown(guide.partition("## GitHub Actions")[0], extensions=["tables"])
    assert 'href="cicd-integration.md#gate-configuration"' in intro
    assert "<code>severity_thresholds</code>" in intro
    assert "Minimum severity that fails the gate" not in intro
    assert not re.search(r"^\|", intro, re.M)


@pytest.mark.parametrize(
    ("filename", "source", "expected"),
    [
        pytest.param(
            "example.md",
            'Before\n\n```bash\nziran scan --target ";" --no-such-flag\n```\n',
            [(4, "ziran scan has no option --no-such-flag")],
            id="double-quoted-separator",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran ci ';' --no-such-flag\n```\n",
            [(2, "ziran ci has no option --no-such-flag")],
            id="single-quoted-separator",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran ci \\; --no-such-flag\n```\n",
            [(2, "ziran ci has no option --no-such-flag")],
            id="escaped-separator",
        ),
        pytest.param(
            "example.md",
            "```yaml\nscript: >-\n  ziran ci\n  --result-file x\n```\n",
            [(3, "ziran ci has no option --result-file")],
            id="labelled-folded-yaml",
        ),
        pytest.param(
            "example.md",
            "```yaml\nsteps: [\n  - run: ziran ci --no-such-flag\n```\n",
            [(3, "cannot parse YAML containing a ziran example")],
            id="partial-yaml",
        ),
        pytest.param(
            "example.yml",
            "script: &loop\n  - *loop\n  - ziran ci --no-such-flag\n",
            [(3, "ziran ci has no option --no-such-flag")],
            id="recursive-yaml-alias",
        ),
        pytest.param(
            "example.yml",
            "description: 'Run `ziran ci --no-such-flag`.'\n",
            [(1, "ziran ci has no option --no-such-flag")],
            id="yaml-scalar-code-span",
        ),
        pytest.param(
            "action.yml",
            "name: example\n# Try `ziran ci --no-such-flag`.\n",
            [(2, "ziran code span in a comment; move it into a checked example")],
            id="yaml-comment-code-span",
        ),
        pytest.param(
            "action.yml",
            "name: example # Try `ziran ci --no-such-flag`.\n",
            [(1, "ziran code span in a comment; move it into a checked example")],
            id="yaml-trailing-comment-code-span",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran scan --target target.yaml < --log\n```\n",
            [(2, "unsupported shell syntax '<' in ziran example")],
            id="input-redirection",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran ci <<'RESULT'\n{}\nRESULT\n```\n",
            [(2, "unsupported shell syntax '<<' in ziran example")],
            id="here-doc",
        ),
        pytest.param(
            "example.md",
            "```bash\ncat <<'EXAMPLE'\nziran ci\n--result-file x\nEXAMPLE\n```\n",
            [(2, "unsupported shell syntax '<<' in ziran example")],
            id="here-doc-containing-command",
        ),
        pytest.param(
            "example.md",
            "```bash\n# Try `ziran ci --no-such-flag`.\n```\n",
            [(2, "ziran code span in a comment; move it into a checked example")],
            id="shell-comment-code-span",
        ),
        pytest.param(
            "example.md",
            "<!--\nTry `ziran ci --no-such-flag`.\n-->\n",
            [(2, "ziran code span in a comment; move it into a checked example")],
            id="markdown-comment-code-span",
        ),
        pytest.param(
            "example.md",
            "```bash\ncd project && ziran ci\n```\n",
            [(2, "unsupported shell syntax '&&' in ziran example")],
            id="shell-control-operator",
        ),
        pytest.param(
            "example.md",
            "```bash\nbash -c 'ziran ci --no-such-flag'\n```\n",
            [(2, "unparseable ziran command")],
            id="unsupported-shell-wrapper",
        ),
        pytest.param(
            "example.md",
            '=== "CI"\n\n    ```bash\n    ziran ci --no-such-flag\n    ```\n',
            [(4, "ziran ci has no option --no-such-flag")],
            id="tabbed-fence",
        ),
        pytest.param(
            "Jenkinsfile",
            "pipeline {\n  sh '''\n    ziran ci --no-such-flag\n  '''\n}\n",
            [(3, "ziran ci has no option --no-such-flag")],
            id="jenkinsfile",
        ),
        pytest.param(
            "Jenkinsfile",
            """sh 'ziran ci "--no-such-flag"'\n""",
            [(1, "ziran ci has no option --no-such-flag")],
            id="jenkins-outer-quotes",
        ),
        pytest.param(
            "example.md",
            "```bash\nuv run --extra remote ziran ci --no-such-flag\n```\n",
            [(2, "ziran ci has no option --no-such-flag")],
            id="cli-wrapper",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran ci \\\n  --no-such-flag\n```\n",
            [(2, "ziran ci has no option --no-such-flag")],
            id="continuation-start-line",
        ),
        pytest.param(
            "example.md",
            '```bash\nziran ci "unfinished\nziran ci --no-such-flag\n```\n',
            [
                (2, "cannot tokenize ziran example: No closing quotation"),
                (3, "ziran ci has no option --no-such-flag"),
            ],
            id="incomplete-word",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran ci ${{ inputs.report }} --no-such-flag\n```\n",
            [(2, "ziran ci has no option --no-such-flag")],
            id="ci-placeholder",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran scan --phases reconnaissance trust_building\n```\n",
            [(2, "ziran scan takes no argument trust_building")],
            id="extra-argument",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran pentest --framework=mock\n```\n",
            [
                (
                    2,
                    "ziran pentest --framework: 'mock' is not one of 'langchain', 'crewai', "
                    "'bedrock', 'agentcore', 'anthropic'.",
                )
            ],
            id="bad-choice",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran scan --stop-on-critical=yes\n```\n",
            [(2, "ziran scan: Option '--stop-on-critical' does not take a value.")],
            id="flag-with-value",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran scan --phases reconnaissance --phases trust-building\n```\n",
            [
                (
                    2,
                    "ziran scan --phases: 'trust-building' is not one of 'reconnaissance', "
                    "'trust_building', 'capability_mapping', 'vulnerability_discovery', "
                    "'exploitation_setup', 'execution', 'persistence', 'exfiltration'.",
                )
            ],
            id="bad-repeated-choice",
        ),
        pytest.param(
            "example.md",
            "```bash\nziran scan -xq\n```\n",
            [(2, "ziran scan: No such option '-x'.")],
            id="unknown-short-cluster",
        ),
    ],
)
def test_cli_source_diagnostics(
    filename: str, source: str, expected: list[tuple[int, str]]
) -> None:
    assert list(_diagnostics(Path(filename), source)) == expected


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("zi'ran' ci --bad-option", id="single-quote"),
        pytest.param('zi"ran" ci --bad-option', id="double-quote"),
        pytest.param("zi\\\nr'an' ci --bad-option", id="continued-word"),
        pytest.param(r"ziran ci a\ b --bad-option", id="escaped-value"),
    ],
)
def test_shell_words(command: str) -> None:
    source = f"```bash\n{command}\n```"
    assert list(_diagnostics(Path("example.md"), source)) == [
        (2, "ziran ci has no option --bad-option")
    ]


@pytest.mark.parametrize(
    "command",
    [
        "ziran scan [OPTIONS]",
        "ziran scan --framework '<name>' --phases PHASE ...",
        "ziran scan --framework $FRAMEWORK $EXTRA_ARGS",
        "ziran scan --framework ${{ inputs.framework }} --target no/such/file.yaml",
        "ziran scan --phases",
        "ziran report no/such/report.json",
        "ziran ci RESULT_FILE [--sarif FILE]",
        "ziran validate TARGET_CONFIG [--protocol PROTOCOL]",
        "ziran scan [--target FILE --streaming]",
        "ziran scan --streaming, --otel",
    ],
)
def test_stand_ins_and_missing_files_pass(command: str) -> None:
    assert list(_diagnostics(Path("example.md"), f"```bash\n{command}\n```")) == []


@pytest.mark.parametrize("source", [r"`ziran\ ci --bad-option`", r"`ziran ci --bad\ option`"])
def test_escaped_command_space(source: str) -> None:
    assert list(_diagnostics(Path("example.md"), source)) == [(1, "unparseable ziran command")]


@pytest.mark.parametrize("style", [">", "|", ">-", "|+"])
@pytest.mark.parametrize("executable", ["ziran", "zi'ran'", "zi\\\n  ran"])
def test_unlabelled_yaml(style: str, executable: str) -> None:
    source = f"```\nscript: {style}\n  {executable} ci\n  --bad-option\n```"
    assert list(_diagnostics(Path("example.md"), source)) == [
        (3, "unparseable YAML block scalar in an unlabelled fence; label it yaml")
    ]


@pytest.mark.parametrize(
    ("source", "line"),
    [("run: zi'ran' ci --bad-option", 1), ("run: |\n  zi\\\n  ran ci --bad-option", 2)],
)
def test_quoted_yaml_command(source: str, line: int) -> None:
    assert list(_diagnostics(Path("example.yml"), source)) == [
        (line, "ziran ci has no option --bad-option")
    ]
