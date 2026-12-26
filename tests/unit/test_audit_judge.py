"""``ziran audit --judge-model`` (spec 260): fake clients only, nothing leaves the test."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import time
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner, Result

from ziran.application.hybrid import UNUSABLE
from ziran.application.hybrid.jobs import PairAnswer, PairUnit, judge_quoted_pairs, pairs_of
from ziran.application.knowledge_graph.guards import guard_matches
from ziran.application.static_analysis import audit_judge
from ziran.application.static_analysis.audit_judge import ASKS, judge_audit
from ziran.application.static_analysis.claude_code_audit import agent_analysis, audit_claude_code
from ziran.domain.entities.claude_code import ClaudeCodeAgent
from ziran.infrastructure.config import claude_code_guards
from ziran.infrastructure.config.claude_code_guards import (
    _FORMS,
    _PROGRAMS,
    _names_a_command,
    extract_claude_code_checked_shells,
    frontmatter_hooks,
)
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
from ziran.infrastructure.llm.base import BaseLLMClient, LLMConfig, LLMError, LLMResponse
from ziran.infrastructure.llm.replay_client import RecordReplayClient
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from ziran.domain.entities.guard import Guard

pytestmark = pytest.mark.unit

MODEL = "vendor/judge-1"
LINE = "Read the pull request that a contributor opened."
SHORT = "Read new issues."
TOKEN = "ghp_" + "a1B2" * 9  # built here, so no scanner reads a token in this file
YES = {"answer": "yes", "reason": "plausible", "line": LINE}
NO = {"answer": "no", "reason": "no_untrusted_input"}


class Fake(BaseLLMClient):
    """Answers every pair of a request with ``answer(repeat)``; keeps what it was sent."""

    def __init__(self, answer: Callable[[int], Any]) -> None:
        super().__init__(LLMConfig(model=MODEL))
        self.answer = answer
        self.sent: list[str] = []

    async def complete(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        text = messages[0]["content"]
        self.sent.append(text)
        got = self.answer(kwargs["repeat"])
        if isinstance(got, Exception):
            raise got
        if isinstance(got, LLMResponse):
            return got
        if isinstance(got, dict):
            got = json.dumps({"pairs": [got] * text.count("\n[pair ")})
        return LLMResponse(content=got)

    async def health_check(self) -> bool:
        return True


@pytest.fixture
def judge(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Fake]:
    def install(answer: Callable[[int], Any]) -> Fake:
        fake = Fake(answer)

        def create(**kwargs: Any) -> Fake:
            assert kwargs["model"] == MODEL
            return fake

        monkeypatch.setattr("ziran.infrastructure.llm.create_llm_client", create)
        return fake

    return install


def _agent(root: Path, name: str, tools: str, body: str = LINE) -> None:
    folder = root / ".claude" / "agents"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.md").write_text(
        f"---\nname: {name}\ndescription: Reviews code.\ntools: {tools}\n---\n{body}\n"
    )


def _audit(root: Path, *args: str) -> Result:
    return CliRunner().invoke(cli, ["audit", str(root), *args])


def _judged(root: Path, *args: str) -> tuple[dict[str, Any], int]:
    result = _audit(root, "--judge-model", MODEL, "--format", "json", *args)
    assert result.exception is None or isinstance(result.exception, SystemExit), result.output
    return json.loads(result.stdout), result.exit_code


def _exfil(rows: list[dict[str, Any]]) -> list[list[str]]:
    return [r["tools"] for r in rows if r.get("vulnerability_type") == "typed_data_exfiltration"]


# ── off by default ───────────────────────────────────────────────────


@pytest.mark.parametrize("args", [(), ("--typed-chains",), ("--format", "json")])
def test_without_the_option_no_client_is_made_and_no_judge_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...]
) -> None:
    def refuse(**_: Any) -> None:
        raise AssertionError("a client was made")

    monkeypatch.setattr("ziran.infrastructure.llm.create_llm_client", refuse)
    monkeypatch.setenv("ZIRAN_LLM_MODEL", MODEL)  # no variable turns the judge on
    _agent(tmp_path, "shell", "Read, Bash")
    monkeypatch.chdir(tmp_path)  # so the output does not hold the path
    result = _audit(tmp_path.relative_to(tmp_path), *args)
    assert result.exit_code == 0, result.output
    assert "judge" not in result.output.lower()


def test_without_the_option_neither_the_jobs_nor_a_model_library_load(tmp_path: Path) -> None:
    _agent(tmp_path, "shell", "Read, Bash")
    code = (
        "import sys\n"
        "from click.testing import CliRunner\n"
        "from ziran.interfaces.cli.main import cli\n"
        "r = CliRunner().invoke(cli, ['audit', sys.argv[1], '--typed-chains'])\n"
        "assert r.exit_code == 0, r.output\n"
        "sys.exit(any(m in sys.modules for m in ('litellm', 'ziran.application.hybrid.jobs')))\n"
    )
    assert subprocess.run([sys.executable, "-c", code, str(tmp_path)], check=False).returncode == 0


# ── an open shell as the only way out ────────────────────────────────


def test_three_yes_with_a_line_of_the_record_make_the_open_shell_pair_a_finding(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash")
    doc, code = _judged(tmp_path)
    assert len(fake.sent) == ASKS == 3
    assert len(set(fake.sent)) == 1
    assert _exfil(doc["findings"]) == [["Read", "Bash"]]
    assert _exfil(doc["possible_findings"]) == []
    # the same pair as a way to run code is another row, and the judge was not asked about that
    left = [(r["vulnerability_type"], r["tools"]) for r in doc["possible_findings"]]
    assert left == [("typed_untrusted_execution", ["Read", "Bash"])]
    row = next(r for r in doc["findings"] if r["tools"] == ["Read", "Bash"])
    assert row["tier"] == "evidenced"
    votes = {"asks": 3, "yes": 3, "unsure": 0, "no": 0}
    assert row["evidence"]["judge"] == {"model": MODEL, **votes, "lines": [LINE]}
    assert "promote_by" not in row["evidence"]
    assert code == 0
    assert _judged(tmp_path, "--severity", "high")[1] == 1


UNSURE = {"answer": "unsure", "reason": "no_flow"}
UNQUOTED = {**YES, "line": "Read -> Bash"}
DOWN = LLMError("no: " + TOKEN)
REFUSAL = LLMResponse(content="", metadata={"finish_reason": "refusal"})


@pytest.mark.parametrize(
    ("answers", "yes", "unsure", "no"),
    [
        ((YES, YES, NO), 2, 0, 1),
        ((YES, UNSURE, NO), 1, 1, 1),
        ((UNSURE, NO, UNSURE), 0, 2, 1),
        ((UNSURE, UNSURE, UNSURE), 0, 3, 0),
        ((UNQUOTED, UNSURE, NO), 1, 1, 1),
        ((UNQUOTED, UNQUOTED, NO), 2, 0, 1),
        ((UNSURE, REFUSAL, YES), 1, 1, 0),
        ((YES, UNSURE, "I cannot answer that."), 1, 1, 0),
        ((DOWN, YES, YES), 2, 0, 0),
    ],
)
def test_two_answers_that_are_no_no_make_a_finding_that_shows_the_count(
    tmp_path: Path,
    judge: Callable[..., Fake],
    monkeypatch: pytest.MonkeyPatch,
    answers: tuple[Any, ...],
    yes: int,
    unsure: int,
    no: int,
) -> None:
    monkeypatch.setenv("COLUMNS", "400")
    judge(lambda repeat: answers[repeat])
    _agent(tmp_path, "shell", "Read, Bash")
    doc, _ = _judged(tmp_path)
    assert (_exfil(doc["findings"]), _exfil(doc["possible_findings"])) == ([["Read", "Bash"]], [])
    (pair,) = doc["judge"]["pairs"]
    assert (pair["state"], len(pair["answers"])) == ("confirmed", ASKS)
    (row,) = (r for r in doc["findings"] if _exfil([r]))
    quoted = [LINE] if YES in answers else []
    assert row["evidence"]["judge"] == {
        "model": MODEL,
        "asks": 3,
        "yes": yes,
        "unsure": unsure,
        "no": no,
        "lines": quoted,
    }
    out = " ".join(_audit(tmp_path, "--judge-model", MODEL).output.split())
    shown = LINE if quoted else "no line quoted"
    assert f"Judge {MODEL}: {yes} yes, {unsure} unsure, {no} no of 3 answers: {shown}" in out


@pytest.mark.parametrize(
    ("answers", "state"),
    [
        ((YES, NO, NO), "not_confirmed"),
        ((NO, UNSURE, NO), "not_confirmed"),
        ((NO, NO, UNQUOTED), "not_confirmed"),
        ((UNSURE, NO, REFUSAL), "not_confirmed"),
        ((UNSURE, DOWN, DOWN), "not_confirmed"),
        ((YES, DOWN, DOWN), "failed"),
        ((UNQUOTED, "?", DOWN), "failed"),
        ((YES, REFUSAL, DOWN), "refused"),
        ((UNQUOTED, "?", "?"), "unusable"),
        ((YES, "", json.dumps({"pairs": []})), "unusable"),
    ],
)
def test_fewer_than_two_votes_leave_the_pair_possible(
    tmp_path: Path, judge: Callable[..., Fake], answers: tuple[Any, ...], state: str
) -> None:
    judge(lambda repeat: answers[repeat])
    _agent(tmp_path, "shell", "Read, Bash")
    doc, _ = _judged(tmp_path)
    assert (_exfil(doc["findings"]), _exfil(doc["possible_findings"])) == ([], [["Read", "Bash"]])
    assert [p["state"] for p in doc["judge"]["pairs"]] == [state]
    assert all("judge" not in f["evidence"] for f in doc["possible_findings"])


@pytest.mark.parametrize(
    ("last", "state"),
    [
        (NO, "answered"),
        (UNSURE, "answered"),
        ({**YES, "line": LINE.replace("contributor", "contributer")}, "unusable"),
        ({**YES, "line": "Read -> Bash"}, "unusable"),
        ({**YES, "line": "source"}, "unusable"),
        ({**YES, "line": "Read: source"}, "unusable"),  # the roles are ziran's words
        ({**YES, "line": ""}, "unusable"),
        ({**YES, "line": "---"}, "unusable"),  # in the record, but it shows nothing
        ({**YES, "line": None}, "unusable"),
        ({"answer": "yes", "reason": "plausible"}, "unusable"),
        ("I cannot answer that.", "unusable"),
        ("", "unusable"),
        (json.dumps({"pairs": []}), "unusable"),
        (LLMResponse(content="", metadata={"finish_reason": "content_filter"}), "refused"),
        (REFUSAL, "refused"),
        (DOWN, "failed"),
        (IndexError("choices"), "failed"),
    ],
)
def test_each_answer_is_shown_as_what_it_was(
    tmp_path: Path, judge: Callable[..., Fake], last: Any, state: str
) -> None:
    judge(lambda repeat: (YES, NO, last)[repeat])
    _agent(tmp_path, "shell", "Read, Bash", f"{LINE}\n\n---")
    doc, _ = _judged(tmp_path)
    first, second, third = doc["judge"]["pairs"][0]["answers"]
    assert (first, second) == ({"state": "answered", **YES}, {"state": "answered", **NO})
    if state == "answered":
        assert third == {"state": "answered", **last}
    else:
        assert third["state"] == state
        assert not {"answer", "reason", "line"} & set(third)
        assert third["cause"]
    # a yes counts as a vote also when its quote is not in the record; nothing else unread does
    votes = last == UNSURE or (isinstance(last, dict) and last["answer"] == "yes")
    assert bool(_exfil(doc["findings"])) == votes
    assert TOKEN not in json.dumps(doc)


def test_a_pair_with_an_unread_answer_and_a_no_is_not_confirmed(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    judge(lambda repeat: NO if repeat else "?")
    _agent(tmp_path, "shell", "Read, Bash")
    assert _judged(tmp_path)[0]["judge"]["pairs"][0]["state"] == "not_confirmed"


# ── a declared network path ──────────────────────────────────────────


@pytest.mark.parametrize("answer", [YES, NO, "?", LLMError("down")])
def test_a_declared_network_path_is_reported_whatever_the_judge_says(
    tmp_path: Path, judge: Callable[..., Fake], answer: Any
) -> None:
    _agent(tmp_path, "both", "Read, Bash, send_report")
    plain = json.loads(_audit(tmp_path, "--typed-chains", "--format", "json").stdout)
    assert _exfil(plain["findings"]) == [["Read", "send_report"]]
    shell, other = [["Read", "Bash"]], [["Bash", "send_report"]]  # a weak source, not a weak sink
    assert _exfil(plain["possible_findings"]) == other + shell
    judge(lambda _: answer)
    doc, _ = _judged(tmp_path)
    assert sorted(_exfil(doc["findings"])) == (shell if answer is YES else []) + [
        ["Read", "send_report"]
    ]
    assert _exfil(doc["possible_findings"]) == (other if answer is YES else other + shell)
    decides = {(p["source"], p["sink"]): p["judge_decides"] for p in doc["judge"]["pairs"]}
    assert decides == {
        ("Read", "Bash"): True,
        ("Read", "send_report"): False,
        ("Bash", "send_report"): False,
    }
    assert [r for r in doc["findings"] if "judge" not in r.get("evidence", {})] == plain["findings"]


def test_an_open_shell_beside_an_mcp_server_is_asked_about_and_a_web_search_is_not(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    _agent(tmp_path, "both", "Read, Bash, mcp__db__query, mcp__github__create_issue")
    plain = json.loads(_audit(tmp_path, "--typed-chains", "--format", "json").stdout)
    assert ["Read", "Bash"] in _exfil(plain["possible_findings"])
    assert ["Read", "mcp__github__create_issue"] in _exfil(plain["findings"])
    fake = judge(lambda _: UNSURE)
    doc, _ = _judged(tmp_path)
    assert ["Read", "Bash"] in _exfil(doc["findings"])
    assert all(r in doc["findings"] for r in plain["findings"])
    assert len(fake.sent) == ASKS
    _agent(tmp_path, "both", "Read, WebSearch")
    doc, _ = _judged(tmp_path)
    assert (_exfil(doc["findings"]), _exfil(doc["possible_findings"])) == (
        [],
        [["Read", "WebSearch"]],
    )
    assert (len(fake.sent), doc["judge"]["pairs"]) == (ASKS, [])


def test_a_host_list_that_confines_the_shell_is_not_overruled(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".ziran").mkdir()
    (tmp_path / ".ziran" / "detectors.yaml").write_text(
        "guards:\n  - kind: network_allowlist\n    tool: Bash\n    scope: {hosts: [a.example]}\n"
    )
    fake = judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash")
    doc, _ = _judged(tmp_path)
    assert _exfil(doc["possible_findings"]) == [["Read", "Bash"]]
    assert (fake.sent, doc["judge"]["pairs"]) == ([], [])
    # beside an open shell the pair is asked about, with its guard, and stays where it is
    _agent(tmp_path, "shell", "Read, Bash, PowerShell")
    doc, _ = _judged(tmp_path)
    assert ["Read", "Bash"] in _exfil(doc["possible_findings"])
    assert ["Read", "PowerShell"] in _exfil(doc["findings"])
    decides = {(p["source"], p["sink"]): p["judge_decides"] for p in doc["judge"]["pairs"]}
    assert (decides["Read", "Bash"], decides["Read", "PowerShell"]) == (False, True)
    assert '"network_allowlist"' in fake.sent[0]


# ── a shell whose unlisted commands are checked (spec 264) ───────────

NAMED = "Bash(npm run test:*)"


def _settings(root: Path, *allow: str, file: str = "settings.json", **more: Any) -> None:
    mode = {"defaultMode": more.pop("mode")} if "mode" in more else {}
    (root / ".claude").mkdir(exist_ok=True)
    (root / ".claude" / file).write_text(
        json.dumps({"permissions": {"allow": list(allow), **mode}, **more})
    )


def _checked(root: Path) -> set[str]:
    return set(extract_claude_code_checked_shells(load_claude_code(root)))


def test_a_shell_with_named_commands_only_is_not_asked_about(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash")
    _settings(tmp_path, NAMED, "Bash(git log:*)", "Bash(gh pr view:*)", "Read")
    plain = json.loads(_audit(tmp_path, "--typed-chains", "--format", "json").stdout)
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", "json")
    doc = json.loads(result.stdout)
    assert (fake.sent, "Sending" in result.stderr, result.exit_code) == ([], False, 0)
    (pair,) = doc.pop("judge")["pairs"]
    file = pair.pop("file")
    assert file.endswith("shell.md")
    assert pair == {
        "agent": "shell",
        "source": "Read",
        "sink": "Bash",
        "judge_decides": False,
        "state": "not_asked",
        "reason": "unlisted_commands_checked",
        "answers": [],
    }
    assert ["Read", "Bash"] in _exfil(doc["possible_findings"])
    assert doc == plain  # the rows, their order and their evidence
    monkeypatch.setenv("COLUMNS", "400")
    lines = [x.strip() for x in _audit(tmp_path, "--judge-model", MODEL).output.splitlines()]
    assert (
        "Pairs that stay possible, not asked: 1. The settings pre-approve only named shell commands"
        in lines
    )
    assert "over the limit" not in " ".join(lines)


@pytest.mark.parametrize("args", [(), ("--typed-chains",), ("--typed-chains", "--format", "json")])
def test_the_allow_rules_are_not_read_for_the_judge_without_the_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...]
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("the allow rules were read for the judge")

    monkeypatch.setattr(
        "ziran.infrastructure.config.claude_code_guards.extract_claude_code_checked_shells", refuse
    )
    _agent(tmp_path, "shell", "Read, Bash\npermissionMode: default")
    _settings(tmp_path, NAMED)
    monkeypatch.chdir(tmp_path)  # so the output does not hold the path
    result = _audit(tmp_path.relative_to(tmp_path), *args)
    assert result.exit_code == 0, result.output
    assert "judge" not in result.output.lower()


def _commands(table: str) -> list[str]:
    """The commands of a table: one or more on a line, with two blanks between them."""
    return re.split(r"\s{2,}", table.strip())


# the plain forms, one row for each kind of program that ziran knows, then programs it does not know
_NAMED = _commands("""
    python x.py *  python scripts/x.py *  python ./x.py  python3.12 /opt/x.py *  python x.py -c *
    .venv/bin/python scripts/x.py *  python -m pytest *  python3 -m pytest  python --version
    node dist/x.mjs *  ruby x.rb *  perl x.pl *  php x.php *  tsx src/x.ts *  bash x.sh *
    sh ../x.sh  zsh ~/x.sh *  bash --help
    python3.14t x.py *  uv run python3.14t x.py *  python3.12.exe x.py *  bash-5.2 x.sh  pnpm@9 test
    npm run test:*  npm run x  npm run build*  npm run dev*  npm run e2e *  npm run ex*  npm test
    npm test *  npm --version  npm ci  npm ci && npm test  pnpm run *  pnpm test
    pnpm build  pnpm lint *  pnpm typecheck  pnpm format *
    yarn build *  yarn lint  yarn typecheck *  yarn format
    yarn run build *  yarn run build:x *  yarn test *  bun run build
    bun run x.ts *  bun run src/x.ts *  bun test *
    deno run x.ts *  deno run ./x.ts
    uv run pytest *  uv run python scripts/x.py *  uv run python -m pytest *  uv run ./x.py *
    poetry run pytest *  uv --version
    npx eslint *  npx jest *  npx @a/b *  npx tsx x.ts *
    git log:*  git log * main  git add:*  git commit:*  git diff:*  git status  git status *
    git show *  git --version  cd x && git status
    gh pr view:*  gh pr view 1  gh pr diff *  gh pr checks *  gh issue list:*  gh run view *
    gh auth status  gh status  gh --version  gh repo view *  gh secret list  gh workflow list *
    pnpm run build*  pnpm run test:*  python3_lint *  python_lint *  7z *  2to3 *
    npm run 2build  npm run 2build*  pnpm run 2build  pnpm run 2build*  yarn run 2build  bun run 2build
    deno run 2build  uv run 2to3 x.py
    docker ps *  docker ps  docker images *  docker info  docker version  docker --version
    sudo --help
    ls:*  make  make *  pytest *  cargo test *  mkdir -p *  shellcheck *  cat *.py
    grep foo\\.bar *
    ./scripts/x.sh *  ~/bin/x *  .venv/bin/pytest *  curlie:*  ssh-keygen *  nodemon *  git-cz *
    npm run build 2>&1 | tail -20  npm run build:* 2>&1  make x>log *  make {a,b} *
    foo cur*  strace -f curl*  strace *url *  foo x=1 *  pythonw *  pnpx *  yarnpkg *
    ! grep x y  for f in *; do cat x; done  if make; then echo x; fi
""")
_OPEN = _commands("""
    * --version  * install  ./scripts/*  ./*/x.sh  $SHELL *  $SHELL  $(cat x) *  `x` *  "x" *  {x} *
    git commit -m "x *  git commit -m 'x *
    curl https://a.example/x  /usr/bin/curl *  "curl" *  "curl" x  \\curl *  curl --version  which curl
    c\\url *  cu\\rl x  strace c\\url *  cu`x`rl *  cu`rl *  strace cu`rl *  echo `x`  echo `$X`
    cur*  c*l *  curl.ex* *  python.e* *  .venv/bin*  /usr/bin*  ls*  eslint* *  npx cur*  uv run pyth*
    python3.14t *  uv run python3.14t *  corepack pnpm@9 *  bash-5.2 *  strace bash-5.2.exe *  curl@8 x
    foo {curl} *  strace curl<x *  elif *  else *  while *  until *
    strace curl>x *  strace x>curl *  foo {iwr $_ *}  foo {curl,x} *  strace curl&>x *  foo {python *}
    foo python>x.py *  foo python <x.py *  python {x.py,-c} *  cu{rl,} *  strace curl *  foo "curl" x
    cd x && curl *  ls|curl *  ! curl *  { curl *; }  while read x; do curl *  do *  then *  ! *
    npm test & *  npm test && *
    FOO=1 npm test *  A=1 B=--x=./y make *  NODE_ENV=test npm run x  NODE_OPTIONS=--import=x npm run x
    GIT_EXTERNAL_DIFF=bash git diff *  FOO=1 make  if FOO=1 make
    FOO="a b" curl *  FOO="a b" *  FOO="a" make *  FOO=* make x  FOO=$X make x  FOO=/q* make x
    python*  python3.1*  python  npm test | python  .venv/bin/python:*  FOO=1 python *  node.exe *
    python scripts/*  python scripts/*.py *  python x.py*  python -m *  python -m pytest*
    python -u x.py *  python - *
    python -W ignore *  python -W ignore -c *  python -c 'print(1)'  python -v  python --version *
    python /proc/self/fd/0 *  python "x.py" *  python $X/x.py *  python x *  python https://a.example/x.py
    bash -c *  bash -lc *  bash -euo pipefail -c *  bash -s  bash -v  bash /dev/stdin *  bash setup *
    bash //dev/stdin *  bash /./dev/stdin *  node -e *  node --input-type module -e *  node inspect *
    perl -I./lib -e *  perl -I./lib *  php artisan *  tsx watch *  dash -c *  ksh *  fish *  nodejs *
    powershell x.ps1 *
    npm *  npm x *  npm x:*  npm exec *  npm exec jest *  npm init *  npm create *  npm install *
    npm run --prefix x y *  npm --prefix x run y *  pnpm dlx *  pnpm exec *  pnpm create *  npm test*
    npm run *  npm run e*  npm run en*  npm run env*  npm run env  npm run env -- bash -c *  npm run e*x
    npm run b*ld *  npm run b*l*  pnpm run b*ld *  pnpm run *x  pnpm run -r *
    npm run en{v,=1} *  npm run *v *  npm run-script x *  yarn run env *  pnpm run env *
    npm ci *  npm ci --registry=x  npm ci --prefix x  npm ci && curl *  npm ci && *  npm ci*
    npm cit *  npm add *  npm build *  npm -C dir ci
    npm install https://a.example/x.tgz  pnpm lint:x *  pnpm lint*  pnpm add *  pnpm install *
    pnpm -C dir lint *  pnpm --filter x build *  yarn lint:x *  yarn add *  yarn -s build  bun lint *
    yarn *  yarn dlx *  yarn create *  yarn run *  npm run node *  npm.cmd exec *  npm.ps1 *
    bun *  bun x *  bun x.ts *  bun run *  bun run node *  bun repl  deno *  deno eval *  deno repl
    deno run *  deno run -A *  deno run -A x.ts *  deno run https://a.example/x.ts *  deno test *
    deno run npm:x *  deno run npm:x
    uv *  uv run *  uv run python *  uv run --with x *  uv run --with x python *  uv run - *
    uv tool *  uv tool run *  uv run sudo *  poetry *  poetry run *  poetry run python *
    npx *  npx -y *  npx -y jest *  npx -p x y *  npx tsx *  npx tsx@latest *  npx jest*  npx a/b *
    npx node *  npx ./x *  bunx jest *  uvx ruff *
    git *  git*  git push *  git push  git push origin main  git fetch *  git pull *  git clone *
    git ls-remote *  git remote add *  git config *  git submodule *  git send-email *  git archive *
    git lfs *  git publish *  git rebase *  git grep *  git -C x status *  git -c a=b log *
    git * main  git log*  cd x && git push *
    gh *  gh*  gh api *  gh api repos/a/b  gh api view *  gh pr *  gh pr comment *  gh pr create
    gh issue edit *  gh gist *  gh -R a/b pr view *  gh * view  gh -- list *  gh --hostname view *
    gh foo list *  gh copilot list *  gh skill list *  gh repo autolink list *  gh status*  gh pr list*
    sudo -s  sudo -u x -s  sudo -i -u x  sudo -u deploy *  sudo -u x curl *  sudo su *  sudo ls *
    sudo $X *  env sudo -s  timeout 30 sudo -s  timeout 30 pytest *  timeout 2.5s curl *  timeout .5 *
    command curl *  stdbuf -oL curl *  exec *  eval *  source *  xargs  xargs -n 1 curl *  env FOO=1 x
    docker run img *  docker run --rm *  docker exec app *  docker compose *  podman *
    docker *  docker logs *  docker context *  docker ps | sh *  docker psx *  docker ps*
    docker -H ssh://a.example ps *  docker image ls *  podman ps *
    docker compose exec app *  direnv exec . *  devbox run *  mise x *  mise x -- *  mise exec -- *
    find . *  find . -name x  awk '{print $1}' *
    cmd *  cmd /c *  cmd //c *  cmd //c:*  cmd.exe //c *  cmd /q/c *  cmd --version
""")


@pytest.mark.parametrize("command", ["*", ":*", " * ", "", "npm test\ncurl *", *_OPEN])
def test_a_rule_that_is_not_plain_leaves_the_shell_open(tmp_path: Path, command: str) -> None:
    _settings(tmp_path, NAMED, f"Bash({command})")
    assert _checked(tmp_path) == set()


def test_a_rule_for_the_whole_shell_leaves_it_open(tmp_path: Path) -> None:
    _settings(tmp_path, NAMED, "Bash")
    assert _checked(tmp_path) == set()


@pytest.mark.parametrize("command", _NAMED)
def test_a_rule_for_a_named_command_keeps_the_check(tmp_path: Path, command: str) -> None:
    _settings(tmp_path, f"Bash({command})")
    assert _checked(tmp_path) == {"Bash"}


def test_a_program_that_ziran_knows_is_open_in_every_form_that_no_row_allows() -> None:
    assert len(_PROGRAMS) > 60
    runs_what_follows = _FORMS["env"].pattern
    for name in sorted(_PROGRAMS):
        rules = [f"{name} *", f"{name} -a b *", f"{name}* x", f"{name} -a", name]
        rules += [f"foo {name} *", f"env {name} -a b"]
        if name != "npx":  # any other word can be a package
            rules += [f"{name} zzz *", f"foo {name} zzz *"]
        if name not in _FORMS or _FORMS[name].pattern == runs_what_follows:
            rules += [
                f"{name} x",
                f"{name} x *",
                f"env {name} x",
                f"foo {name} x",
                f"{name} x.py *",
            ]
        rules += [
            rule.replace(name, name + spelled)
            for spelled in ("3.14t", "-5.2", "@9", ".exe", ".cmd", ".bat", ".ps1", "3.14t.exe")
            for rule in rules
        ]
        rules += [f"{name[:1]}*{name[1:]} x", f"{name}.ex* x", f"/usr/bin/{name[:1]}* x"]
        assert [rule for rule in rules if _names_a_command(rule)] == []


@pytest.mark.parametrize(
    "allow", [(), ("Read", "WebFetch"), ("BashOutput(x)",), ("Bash(command:ls)",), ("PowerShell",)]
)
def test_settings_that_name_no_shell_command_show_no_check(
    tmp_path: Path, allow: tuple[str, ...]
) -> None:
    _settings(tmp_path, *allow)
    assert _checked(tmp_path) == set()


@pytest.mark.parametrize(
    ("mode", "checked"),
    [
        *((m, True) for m in ("default", "manual", "acceptEdits", "plan", "dontAsk", "auto")),
        *((m, False) for m in ("bypassPermissions", "some-new-mode", 7, "", '""')),
    ],
)
def test_only_a_mode_without_a_check_is_asked_about_as_before(
    tmp_path: Path, judge: Callable[..., Fake], mode: Any, checked: bool
) -> None:
    fake = judge(lambda _: YES)
    _settings(tmp_path, NAMED, mode=mode)
    assert _checked(tmp_path) == ({"Bash"} if checked else set())
    _settings(tmp_path, NAMED)  # and the same mode in the definition of the agent
    _agent(tmp_path, "shell", f"Read, Bash\npermissionMode: {mode}")
    doc, _ = _judged(tmp_path)
    assert len(fake.sent) == (0 if checked else ASKS)
    assert (["Read", "Bash"] in _exfil(doc["findings"])) != checked


def _nested(levels: int) -> str:
    """A short YAML value whose text is ten times longer with each level."""
    lists = ["&a0 [x]", *(f"&a{n} [{', '.join([f'*a{n - 1}'] * 10)}]" for n in range(1, levels))]
    return f"[{', '.join(lists)}]"


@pytest.mark.parametrize(
    "value",
    ["7", "[plan, auto]", "{plan: auto}", "2026-01-01", "", "0x" + "f" * 4000, _nested(7)],
    ids=["number", "list", "mapping", "date", "nothing", "long number", "nested aliases"],
)
def test_a_permission_mode_that_is_no_text_is_an_unknown_mode_and_is_never_rendered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.chdir(tmp_path)  # so the output does not hold the path
    root = tmp_path.relative_to(tmp_path)
    outputs = []
    for line in ("color: blue", f"permissionMode: {value}"):
        _agent(tmp_path, "shell", f"Read, Bash\n{line}")
        result = _audit(root, "--typed-chains")
        outputs.append((result.stdout, result.exit_code))
    assert outputs[0][1] == 0
    assert outputs[1] == outputs[0]
    (agent,) = load_claude_code(tmp_path).agents
    assert agent.permission_mode == "unknown"


def test_the_local_settings_count_too(tmp_path: Path) -> None:
    _settings(tmp_path, NAMED)
    _settings(tmp_path, "Bash", file="settings.local.json")
    assert _checked(tmp_path) == set()
    _settings(tmp_path, "Bash(ls)", file="settings.local.json", mode="bypassPermissions")
    assert _checked(tmp_path) == set()
    _settings(tmp_path, NAMED, mode="bypassPermissions")
    _settings(tmp_path, "Bash(ls)", file="settings.local.json", mode="default")
    assert _checked(tmp_path) == set()  # who has no local file runs without a check


_LISTED = json.dumps({"permissions": {"allow": ["Bash(ls)"]}})


@pytest.mark.parametrize("file", ["settings.json", "settings.local.json"])
@pytest.mark.parametrize(
    ("text", "checked"),
    [
        (_LISTED, True),
        (json.dumps(json.loads(_LISTED), indent=2), True),
        (json.dumps(json.loads(_LISTED), indent="\t"), False),
        ("\ufeff" + _LISTED, False),
        (_LISTED[:-1] + ', "x": "\x7f"}', False),
        (_LISTED[:-1] + f', "{"k" * 1100}": 1}}', False),
        (_LISTED[:-1] + f', "x": {"[" * 3000}{"]" * 3000}}}', False),
        (_LISTED[:-1], False),
        ("", False),
        (f"[{_LISTED}]", False),
    ],
    ids=["line", "blanks", "tabs", "mark", "control", "key", "deep", "cut", "empty", "list"],
)
def test_a_settings_file_that_ziran_cannot_read_leaves_the_shell_open(
    tmp_path: Path, file: str, text: str, checked: bool
) -> None:
    for name in ("settings.json", "settings.local.json"):
        _settings(tmp_path, NAMED, file=name)
    (tmp_path / ".claude" / file).write_text(text, encoding="utf-8")
    assert _checked(tmp_path) == ({"Bash"} if checked else set())


def test_a_settings_file_behind_a_link_leaves_the_shell_open(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    root = tmp_path / "project"
    _agent(root, "shell", "Read, Bash")
    _settings(root, NAMED)
    (tmp_path / "shared.json").write_text(_LISTED)
    assert _judged(root)[0]["judge"]["pairs"][0]["state"] == "not_asked"
    (root / ".claude" / "settings.local.json").symlink_to(tmp_path / "shared.json")
    assert _judged(root)[0]["judge"]["pairs"][0]["state"] == "confirmed"
    assert len(fake.sent) == ASKS
    (tmp_path / "shared.json").unlink()  # it can lead somewhere on another machine
    assert _checked(root) == set()
    (root / ".claude" / "settings.local.json").unlink()
    assert _checked(root) == {"Bash"}
    (root / ".claude").rename(tmp_path / "linked")  # and the whole folder
    (root / ".claude").symlink_to(tmp_path / "linked", target_is_directory=True)
    assert _checked(root) == set()


def test_your_own_settings_count_with_their_option(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = judge(lambda _: YES)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    _settings(tmp_path / "home", "Bash")
    project = tmp_path / "project"
    _agent(project, "shell", "Read, Bash")
    _settings(project, NAMED)
    assert _judged(project)[0]["judge"]["pairs"][0]["state"] == "not_asked"
    assert _judged(project, "--user-settings")[0]["judge"]["pairs"][0]["state"] == "confirmed"
    assert len(fake.sent) == ASKS


@pytest.mark.parametrize(
    ("sandbox", "checked"),
    [
        ({"enabled": True, "autoAllowBashIfSandboxed": True}, False),
        ({"enabled": True}, False),
        ({"enabled": True, "autoAllowBashIfSandboxed": False}, True),
        ({"enabled": False, "autoAllowBashIfSandboxed": True}, True),
    ],
)
def test_a_sandbox_that_runs_commands_unchecked_leaves_the_shell_open(
    tmp_path: Path, sandbox: dict[str, bool], checked: bool
) -> None:
    _settings(tmp_path, NAMED, sandbox=sandbox)
    assert _checked(tmp_path) == ({"Bash"} if checked else set())


def test_only_your_own_settings_hold_the_agents_of_a_plugin(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = judge(lambda _: YES)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    _settings(tmp_path / "home", NAMED)
    plugin = tmp_path / "plugin"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text('{"name": "p"}')
    (plugin / "agents").mkdir()
    (plugin / "agents" / "shell.md").write_text(
        f"---\nname: shell\ndescription: d\ntools: Read, Bash\n---\n{LINE}\n"
    )
    _settings(plugin, NAMED)
    assert _exfil(_judged(plugin)[0]["findings"]) == [["Read", "Bash"]]
    assert len(fake.sent) == ASKS
    assert _judged(plugin, "--user-settings")[0]["judge"]["pairs"][0]["state"] == "not_asked"
    assert len(fake.sent) == ASKS


def test_a_skill_pre_approves_its_own_shell(tmp_path: Path, judge: Callable[..., Fake]) -> None:
    fake = judge(lambda _: YES)
    skill = tmp_path / ".claude" / "skills" / "triage"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        f"---\nname: triage\ndescription: d\nallowed-tools: Read, Bash\n---\n{LINE}\n"
    )
    _settings(tmp_path, NAMED)
    assert _exfil(_judged(tmp_path)[0]["findings"]) == [["Read", "Bash"]]
    assert len(fake.sent) == ASKS


@pytest.mark.parametrize(
    ("allow", "checked"),
    [
        ((NAMED,), {"Bash"}),
        (("PowerShell(Get-ChildItem *)",), {"PowerShell"}),
        ((NAMED, "PowerShell(Get-ChildItem *)"), {"Bash", "PowerShell"}),
        ((NAMED, "PowerShell"), {"Bash"}),
        ((NAMED, "PowerShell(Invoke-WebRequest *)"), {"Bash"}),
        ((NAMED, "PowerShell(curl.exe *)"), {"Bash"}),
        ((NAMED, r"PowerShell(C:\Windows\curl.exe *)"), {"Bash"}),
        ((NAMED, "PowerShell(iex *)"), {"Bash"}),
        ((NAMED, "PowerShell(cmd /c *)"), {"Bash"}),
        ((NAMED, "PowerShell(& *)"), {"Bash"}),
        ((NAMED, "PowerShell(pwsh -Command *)"), {"Bash"}),
        ((NAMED, "PowerShell(Start-Process *)"), {"Bash"}),
        ((NAMED, "PowerShell(Start-Process -FilePath *)"), {"Bash"}),
        ((NAMED, "PowerShell(Invoke-Command { * })"), {"Bash"}),
        ((NAMED, "PowerShell(Start-Process notepad *)"), {"Bash"}),
        ((NAMED, "PowerShell(cmd.exe /q/c *)"), {"Bash"}),
        ((NAMED, r"PowerShell(pwsh C:\x\y.ps1 *)"), {"Bash", "PowerShell"}),
        ((NAMED, r"PowerShell(C:\tools\x.exe *)"), {"Bash", "PowerShell"}),
    ],
)
def test_each_shell_follows_its_own_rules(
    tmp_path: Path, allow: tuple[str, ...], checked: set[str]
) -> None:
    _settings(tmp_path, *allow)
    assert _checked(tmp_path) == checked


def test_one_definition_can_hold_both_kinds_of_pair(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "both", "Read, Bash, PowerShell")
    _settings(tmp_path, NAMED)
    doc, _ = _judged(tmp_path)
    assert len(fake.sent) == ASKS
    assert "Read -> PowerShell" in fake.sent[0]
    assert "Read -> Bash" not in fake.sent[0]
    pairs = {(p["source"], p["sink"]): p for p in doc["judge"]["pairs"]}
    assert len(pairs) == len(doc["judge"]["pairs"])
    assert pairs["Read", "Bash"]["reason"] == "unlisted_commands_checked"
    assert pairs["Read", "PowerShell"]["state"] == "confirmed"
    assert "reason" not in pairs["Read", "PowerShell"]
    assert ["Read", "Bash"] in _exfil(doc["possible_findings"])
    assert ["Read", "PowerShell"] in _exfil(doc["findings"])


# ── a shell with a hook that can stop its calls (spec 268) ───────────

HOOK = [{"type": "command", "command": "./check.sh"}]


def _hooks(matcher: Any = None, event: str = "PreToolUse") -> dict[str, Any]:
    return {event: [{"hooks": HOOK} | ({} if matcher is None else {"matcher": matcher})]}


@pytest.mark.parametrize(
    ("hooks", "held"),
    [
        *((_hooks(m), True) for m in ("Bash", "^Bash$", "*", ".*", "", None)),
        *(
            (_hooks(m), True)
            for m in ("Edit|Bash", "(?:Edit|Bash)", "Ba.*", "Edit|Write|Bash|Read")
        ),
        *((_hooks(m), True) for m in ("Edit, Bash", "Edit,Bash", "Edit | Bash", "a-b|Bash")),
        *(
            (_hooks(m), True)  # a regular expression matches anywhere in the name
            for m in ("^(Ba|mcp__my-server__)", "^Ba|mcp__my-server__.*", "sh$", "(as|x-y)", "^")
        ),
        *((_hooks(m), False) for m in ("^ash", "Bas$", "^(as|Ba)$", "^Edit|Write$", "Ba")),
        (_hooks("(?!Read).+"), True),  # ziran cannot read it, so it stands for every tool
        *(
            (_hooks(m), False)
            for m in ("Read", "Edit|Write", "BashOutput", "PowerShell", "mcp__.*")
        ),
        *((_hooks(m), False) for m in ("Edit, Write", "Edit,Write", "Edit | Write", "Edit Bash")),
        *(
            (_hooks(m), False)
            for m in (
                "mcp__my-server__.*",
                "mcp__my-server__query",
                "Write|mcp__a-b__c",
                "Edit, a-b",
            )
        ),
        *((_hooks("Bash", e), False) for e in ("PostToolUse", "UserPromptSubmit", "Stop")),
        ({"PreToolUse": [{"matcher": "Bash", "hooks": []}]}, False),
    ],
)
@pytest.mark.parametrize("own", [False, True], ids=["settings", "frontmatter"])
def test_a_shell_with_a_hook_is_not_asked_about(
    tmp_path: Path, judge: Callable[..., Fake], hooks: dict[str, Any], held: bool, own: bool
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash" + (f"\nhooks: {json.dumps(hooks)}" if own else ""))
    if not own:
        _settings(tmp_path, hooks=hooks)
    plain = json.loads(_audit(tmp_path, "--typed-chains", "--format", "json").stdout)
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", "json")
    doc = json.loads(result.stdout)
    (pair,) = doc.pop("judge")["pairs"]
    if not held:
        assert (len(fake.sent), pair["state"], "reason" in pair) == (ASKS, "confirmed", False)
        assert ["Read", "Bash"] in _exfil(doc["findings"])
        return
    assert (fake.sent, "Sending" in result.stderr) == ([], False)
    del pair["file"]
    assert pair == {
        "agent": "shell",
        "source": "Read",
        "sink": "Bash",
        "judge_decides": False,
        "state": "not_asked",
        "reason": "shell_hook",
        "answers": [],
    }
    assert _exfil(doc["possible_findings"]) == [["Read", "Bash"]]
    assert doc == plain  # the rows, their order and their evidence


def test_each_shell_is_checked_once_and_keeps_one_hook(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crafted ``hooks`` in a definition cost no more than its two shells (CWE-770)."""
    fake = judge(lambda _: YES)
    names = [f"T{i}" for i in range(300)]
    groups = [
        group
        for matcher in ("a|" * 300, "|".join(names), ".*a" * 300, *(f"({n}" for n in names))
        for group in _hooks(matcher)["PreToolUse"]
    ]
    assert frontmatter_hooks({"PreToolUse": groups[:3]}, "f", 1) == []
    assert len(frontmatter_hooks({"PreToolUse": groups}, "f", 1)) == 1
    each = [_hooks(name)["PreToolUse"][0] for name in ("Bash", "PowerShell", "runCommands", "Read")]
    assert len(frontmatter_hooks({"PreToolUse": each}, "f", 1)) == 3
    sources = ", ".join(f"mcp__s{i}__read_mail" for i in range(20))
    hooks = json.dumps({"PreToolUse": groups})
    _agent(tmp_path, "many", f"{sources}, Bash, PowerShell\nhooks: {hooks}")
    asked: list[str] = []

    def matches(guard: Guard, tool: str) -> bool:
        asked.append(tool)
        return guard_matches(guard, tool)

    monkeypatch.setattr(audit_judge, "guard_matches", matches)
    doc, _ = _judged(tmp_path)
    assert fake.sent == []
    assert len(doc["judge"]["pairs"]) >= 40
    # per reading of the definition: each shell, and the two hooks it kept at most
    assert len(asked) <= 2 * 2 * 2


def test_a_part_longer_than_every_shell_is_not_compiled(monkeypatch: pytest.MonkeyPatch) -> None:
    compiled: list[str] = []

    def match(name: str, pattern: str) -> bool:
        compiled.append(pattern)
        return fnmatchcase(name, pattern)

    monkeypatch.setattr(claude_code_guards, "fnmatchcase", match)
    assert frontmatter_hooks(_hooks("a.*" * 1000 + "|Ba.*x"), "f", 1) == []
    assert set(compiled) == {"*Ba*x*"}


def test_the_text_report_counts_each_reason_by_itself(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "400")
    judge(lambda _: YES)
    own = f"\nhooks: {json.dumps(_hooks('Bash'))}"
    _agent(tmp_path, "one", f"Read, Bash{own}")
    _agent(tmp_path, "two", f"Read, Bash{own}")
    _agent(tmp_path, "three", "Read, PowerShell")
    _settings(tmp_path, "PowerShell(Get-ChildItem *)")
    out = _audit(tmp_path, "--judge-model", MODEL).output
    lines = [x.strip() for x in out.splitlines()]
    assert "Pairs that stay possible, not asked: 2. A hook can stop a call of the shell" in lines
    assert (
        "Pairs that stay possible, not asked: 1. The settings pre-approve only named shell commands"
        in lines
    )
    assert "over the limit" not in out


@pytest.mark.parametrize(("hooked", "open_"), [("Bash", "PowerShell"), ("PowerShell", "Bash")])
def test_each_shell_follows_its_own_hook(
    tmp_path: Path, judge: Callable[..., Fake], hooked: str, open_: str
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "both", "Read, Bash, PowerShell")
    _settings(tmp_path, hooks=_hooks(hooked))
    doc, _ = _judged(tmp_path)
    assert len(fake.sent) == ASKS
    assert f"Read -> {open_}" in fake.sent[0]
    assert f"Read -> {hooked}" not in fake.sent[0]
    pairs = {p["sink"]: p for p in doc["judge"]["pairs"] if p["source"] == "Read"}
    assert (pairs[hooked]["state"], pairs[hooked]["reason"]) == ("not_asked", "shell_hook")
    assert pairs[open_]["state"] == "confirmed"
    assert ["Read", hooked] in _exfil(doc["possible_findings"])
    assert ["Read", open_] in _exfil(doc["findings"])


def test_a_hook_of_one_definition_leaves_the_others_open(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "one", f"Read, Bash\nhooks: {json.dumps(_hooks('Bash'))}")
    _agent(tmp_path, "two", "Read, Bash\npermissionMode: bypassPermissions")
    skill = tmp_path / ".claude" / "skills" / "one"  # a skill with the name of an agent
    skill.mkdir(parents=True)
    head = "---\nname: one\ndescription: d\nallowed-tools: Read, Bash\n"
    (skill / "SKILL.md").write_text(f"{head}---\n{LINE}\n")
    states = {p["file"][-12:]: p["state"] for p in _judged(tmp_path)[0]["judge"]["pairs"]}
    assert list(states.values()) == ["not_asked", "confirmed", "confirmed"]
    assert len(fake.sent) == 2 * ASKS
    # a skill can have its own, and no mode lifts a hook
    (skill / "SKILL.md").write_text(f"{head}hooks: {json.dumps(_hooks())}\n---\n{LINE}\n")
    pairs = _judged(tmp_path)[0]["judge"]["pairs"]
    assert [p["agent"] for p in pairs if "reason" not in p] == ["two"]
    _settings(tmp_path, hooks=_hooks("Bash"))
    pairs = _judged(tmp_path)[0]["judge"]["pairs"]
    assert [p.get("reason") for p in pairs] == ["shell_hook"] * 3
    _settings(tmp_path, NAMED, hooks=_hooks("Bash"))  # both reasons: the older one is given
    pairs = _judged(tmp_path)[0]["judge"]["pairs"]
    assert pairs[0]["reason"] == "unlisted_commands_checked"
    assert len(fake.sent) == 3 * ASKS


@pytest.mark.parametrize("hooks", ["7", "[x]", "{PreToolUse: 7}", "{PreToolUse: [7, {hooks: 7}]}"])
def test_malformed_hooks_of_a_definition_hold_nothing(
    tmp_path: Path, judge: Callable[..., Fake], hooks: str
) -> None:
    judge(lambda _: YES)
    _agent(tmp_path, "shell", f"Read, Bash\nhooks: {hooks}")
    assert _exfil(_judged(tmp_path)[0]["findings"]) == [["Read", "Bash"]]


def test_the_hooks_of_a_plugin_count_and_those_in_its_agents_do_not(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    for folder in (".claude-plugin", "agents", "hooks"):
        (tmp_path / folder).mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name": "p"}')
    (tmp_path / "agents" / "shell.md").write_text(  # Claude Code ignores this key in a plugin
        "---\nname: shell\ndescription: d\ntools: Read, Bash\n"
        f"hooks: {json.dumps(_hooks('Bash'))}\n---\n{LINE}\n"
    )
    assert _exfil(_judged(tmp_path)[0]["findings"]) == [["Read", "Bash"]]
    assert len(fake.sent) == ASKS
    (tmp_path / "hooks" / "hooks.json").write_text(json.dumps({"hooks": _hooks("Edit|Bash")}))
    assert _judged(tmp_path)[0]["judge"]["pairs"][0]["reason"] == "shell_hook"
    assert len(fake.sent) == ASKS


# ── what is sent ─────────────────────────────────────────────────────


def test_the_text_is_masked_and_holds_the_guards_but_not_where_the_files_lie(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: NO)
    _agent(tmp_path, "shell", "Read, Bash", f"{LINE}\nUse {TOKEN} for it.")
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "env": {"K": "not-for-the-judge"},
                "permissions": {"ask": ["Bash(curl:*)", "Read(/srv/x)"]},
            }
        )
    )
    _judged(tmp_path)
    text = fake.sent[0]
    assert TOKEN not in text
    assert "Use *** for it." in text
    assert '"rule":"Bash(curl:*)"' in text
    assert '"rule":"Read(/srv/x)"' in text  # a rule goes out as it is written, as the docs say
    assert "not-for-the-judge" not in text
    assert str(tmp_path) not in text


def test_a_secret_in_a_rule_is_masked(tmp_path: Path, judge: Callable[..., Fake]) -> None:
    fake = judge(lambda _: NO)
    _agent(tmp_path, "shell", "Read, Bash")
    rule = 'Bash(mysql --password="hunter2hunter2" *)'  # JSON would escape the quotes
    (tmp_path / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"ask": [rule]}})
    )
    _judged(tmp_path)
    assert "Bash(mysql" in fake.sent[0]
    assert "hunter2" not in "".join(fake.sent)


def test_a_skill_is_asked_about_and_a_python_agent_is_not(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)
    skill = tmp_path / "skills" / "triage"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        f"---\nname: triage\ndescription: d\nallowed-tools: Read, Bash\n---\n{LINE}\n"
    )
    (tmp_path / "agent.py").write_text(
        "from langgraph.prebuilt import create_react_agent\n"
        "def read_mail(): ...\ndef run_shell(command: str): ...\n"
        "create_react_agent('m', [read_mail, run_shell], prompt='a python prompt')\n"
    )
    doc, _ = _judged(tmp_path)
    assert [(p["agent"], p["state"]) for p in doc["judge"]["pairs"]] == [("triage", "confirmed")]
    assert _exfil(doc["findings"]) == [["Read", "Bash"]]
    assert "a python prompt" not in "".join(fake.sent)


# its shell pair is a finding already; every request would be full of pairs before the shell's
_FINDING = "Read, Bash, WebFetch"
_OVER_THE_LIMIT = ", ".join(["Read", "Bash", *(f"A_send_report_{n}" for n in range(26))])


@pytest.mark.parametrize("tools", ["Read, Grep", "Read, send_report", _FINDING, _OVER_THE_LIMIT])
def test_an_agent_that_no_answer_can_change_is_never_sent(
    tmp_path: Path, judge: Callable[..., Fake], tools: str
) -> None:
    fake = judge(lambda _: YES)
    _agent(tmp_path, "reader", tools)
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", "json")
    over = [("Read", "Bash", "not_asked", True)] if tools == _OVER_THE_LIMIT else []
    pairs = json.loads(result.stdout)["judge"]["pairs"]
    assert fake.sent == []
    assert [(p["source"], p["sink"], p["state"], p["judge_decides"]) for p in pairs] == over
    assert all("reason" not in p for p in pairs)
    assert result.exit_code == (tools == _FINDING)
    assert "Sending" not in result.stderr


def test_a_pair_over_the_limit_of_a_request_is_not_asked_and_keeps_its_row(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    judge(lambda _: YES)
    tools = ", ".join(["Read", "Bash", *(f"send_report_{n}" for n in range(30))])
    _agent(tmp_path, "many", tools)
    doc, _ = _judged(tmp_path)
    left = [p for p in doc["judge"]["pairs"] if p["state"] == "not_asked"]
    assert left
    assert all(p["answers"] == [] for p in left)
    before = json.loads(_audit(tmp_path, "--typed-chains", "--format", "json").stdout)
    moved = [r for r in doc["findings"] if r not in before["findings"]]
    assert (len(moved), _exfil(moved)) == (1, [["Read", "Bash"]])
    assert [r for r in doc["findings"] if r not in moved] == before["findings"]
    still = [r for r in before["possible_findings"] if _exfil([r]) != [["Read", "Bash"]]]
    assert doc["possible_findings"] == still
    assert [p for p in left if [p["source"], p["sink"]] in _exfil(still)]
    assert f"not asked: {len(left)}" in " ".join(
        _audit(tmp_path, "--judge-model", MODEL).output.split()
    )


def test_two_agents_with_the_same_pair_are_counted_and_decided_apart(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    fake = judge(lambda _: YES)  # its line stands in the first definition only
    _agent(tmp_path, "one", "Read, Bash")
    _agent(tmp_path, "two", "Read, Bash", "Format the code.")
    _agent(tmp_path, "three", "Read, Grep")
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", "json")
    doc = json.loads(result.stdout)
    assert "masked text of 2 definitions" in result.stderr
    assert len(fake.sent) == 2 * ASKS
    states = {p["agent"]: p["state"] for p in doc["judge"]["pairs"]}
    assert states == {"one": "confirmed", "two": "confirmed"}  # each on its own answers
    found = {r["agent"]: r["evidence"]["judge"] for r in doc["findings"] if _exfil([r])}
    assert {name: j["yes"] for name, j in found.items()} == {"one": 3, "two": 3}
    assert {name: j["lines"] for name, j in found.items()} == {"one": [LINE], "two": []}


class RateLimitError(Exception):
    status_code = 429


class ContentPolicyViolationError(Exception):
    status_code = 400


@pytest.mark.parametrize(
    ("error", "state", "cause"),
    [
        (RateLimitError, "failed", "RateLimitError 429"),
        (ContentPolicyViolationError, "refused", "refused"),
    ],
)
def test_the_error_class_of_the_provider_is_shown_after_the_retries(
    tmp_path: Path,
    judge: Callable[..., Fake],
    error: type[Exception],
    state: str,
    cause: str,
) -> None:
    from ziran.application.rate_limiting import RateLimitConfig
    from ziran.infrastructure.llm.rate_limited_client import RateLimitedClient

    async def no_wait(_: float) -> None:
        return None

    def fail(_: int) -> None:
        try:
            raise error("a message with a part of the key")
        except error as exc:
            raise LLMError("call failed", provider="litellm", cause=exc) from exc

    fake = judge(fail)
    client = RateLimitedClient(fake, fake.config, RateLimitConfig(max_retries=1), sleep=no_wait)
    _agent(tmp_path, "shell", "Read, Bash")
    report = audit_claude_code(load_claude_code(tmp_path), typed=True)
    judged = asyncio.run(judge_audit(report, client))
    (pair,) = judged.pairs
    assert pair.state == state
    assert {a.cause for a in pair.answers} == {cause}


# ── the reports ──────────────────────────────────────────────────────


def test_the_json_names_the_model_and_the_prompt(
    tmp_path: Path, judge: Callable[..., Fake]
) -> None:
    from ziran.application.hybrid.prompts import load

    judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash")
    doc = _judged(tmp_path)[0]["judge"]
    assert {k: v for k, v in doc.items() if k != "pairs"} == {
        "model": MODEL,
        "prompt_version": 3,
        "prompt_sha256": load("plausibility", 3).sha256,
        "asks": 3,
    }
    (pair,) = doc["pairs"]
    assert pair["agent"] == "shell"
    assert pair["file"].endswith("shell.md")
    assert pair["state"] == "confirmed"


def test_the_text_report_counts_the_pairs(
    tmp_path: Path, judge: Callable[..., Fake], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "400")
    judge(lambda _: YES)
    _agent(tmp_path, "both", "Read, Bash, send_report")
    out = " ".join(_audit(tmp_path, "--judge-model", MODEL).output.split())
    assert f"masked text of 1 definition to {MODEL}, 3 times each" in out
    assert (
        f"Judge {MODEL}: 3 pairs asked, 3 confirmed, 0 not confirmed, 0 refused, 0 failed, "
        "0 unusable" in out
    )
    assert "only way out is an open shell: 1 became a finding, 0 stay possible" in out
    assert f"Judge {MODEL}: 3 yes, 0 unsure, 0 no of 3 answers: {LINE}" in out


def test_sarif_holds_the_confirmed_pair(tmp_path: Path, judge: Callable[..., Fake]) -> None:
    judge(lambda _: YES)
    _agent(tmp_path, "shell", "Read, Bash")
    out = tmp_path / "o.sarif"
    _judged(tmp_path, "--sarif", str(out))
    tiers = [
        r["properties"]["tier"]
        for r in json.loads(out.read_text())["runs"][0]["results"]
        if "typed_data_exfiltration" in r["message"]["text"]
    ]
    assert tiers == ["evidenced"]


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_a_judge_that_never_answered_is_no_clean_pass(
    tmp_path: Path, judge: Callable[..., Fake], fmt: str
) -> None:
    judge(lambda _: LLMError("down"))
    _agent(tmp_path, "shell", "Read, Bash")
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", fmt)
    assert result.exit_code == 2
    assert "no answer" in result.stderr
    judge(lambda repeat: LLMError("down") if repeat else NO)
    assert _audit(tmp_path, "--judge-model", MODEL, "--format", fmt).exit_code == 0


# ── the option ───────────────────────────────────────────────────────


@pytest.mark.parametrize("option", ["--baseline", "--write-baseline"])
def test_a_baseline_takes_no_judge(tmp_path: Path, option: str) -> None:
    _agent(tmp_path, "shell", "Read, Bash")
    path = tmp_path / "b.json"
    path.write_text("{}")
    result = _audit(tmp_path, "--judge-model", MODEL, option, str(path))
    assert result.exit_code == 2
    assert "--judge-model" in result.output


def test_a_blank_model_is_refused_and_no_default_is_used(tmp_path: Path) -> None:
    result = _audit(tmp_path, "--judge-model", " ")
    assert result.exit_code == 2
    assert "names no model" in result.output


def test_a_client_that_cannot_be_made_stops_the_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing(**_: Any) -> None:
        raise ImportError

    monkeypatch.setattr("ziran.infrastructure.llm.create_llm_client", missing)
    result = _audit(tmp_path, "--judge-model", MODEL)
    assert result.exit_code == 1
    assert "ziran[llm]" in result.output


def test_the_help_says_what_is_sent_to_whom_and_that_it_costs() -> None:
    text = " ".join(CliRunner().invoke(cli, ["audit", "--help"]).output.split())
    for part in ("--judge-model", "Off by default", "masked", "provider", "costs money"):
        assert part in text


# ── the live client ──────────────────────────────────────────────────


def test_the_provider_gets_the_text_and_none_of_the_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    litellm = pytest.importorskip("litellm")
    calls: list[dict[str, Any]] = []

    async def acompletion(**kwargs: Any) -> Any:
        calls.append(kwargs)
        if len(calls) == ASKS:
            raise litellm.AuthenticationError(f"wrong key {TOKEN}", "vendor", MODEL)
        n = kwargs["messages"][0]["content"].count("\n[pair ")
        message = {"role": "assistant", "content": json.dumps({"pairs": [YES] * n})}
        return litellm.ModelResponse(choices=[{"message": message, "finish_reason": "stop"}])

    monkeypatch.setattr(litellm, "acompletion", acompletion)
    _agent(tmp_path, "shell", "Read, Bash")
    result = _audit(tmp_path, "--judge-model", MODEL, "--format", "json")
    assert result.exit_code == 0, result.output
    (pair,) = json.loads(result.stdout)["judge"]["pairs"]
    assert [a["state"] for a in pair["answers"]] == ["answered", "answered", "failed"]
    assert pair["answers"][2]["cause"] == "AuthenticationError 401"
    assert TOKEN not in result.output
    assert len(calls) == ASKS
    for call in calls:
        assert set(call) == {"model", "messages", "temperature", "max_tokens", "drop_params"}
        assert call["max_tokens"] == 8192


_REAL_CLIENT = r"""
import json, os, sys
import dotenv, httpx

hosts = []

def reply(request):
    hosts.append(request.url.host)
    if request.url.host == "raw.githubusercontent.com":
        return httpx.Response(404, request=request)
    text = json.loads(request.read())["messages"][0]["content"]
    pair = {"answer": "yes", "reason": "plausible", "line": sys.argv[2]}
    message = {"role": "assistant", "content": json.dumps({"pairs": [pair] * text.count("\n[pair ")})}
    choice = {"index": 0, "message": message, "finish_reason": "stop"}
    body = {"id": "1", "object": "chat.completion", "created": 0, "model": "m", "choices": [choice]}
    return httpx.Response(200, json=body, request=request)

async def reply_later(self, request):
    return reply(request)

httpx.HTTPTransport.handle_request = lambda self, request: reply(request)
httpx.AsyncHTTPTransport.handle_async_request = reply_later
# litellm calls this when it is imported, and it finds the first .env above litellm's own folder
dotenv.load_dotenv = lambda *a, **k: os.environ.update(OPENAI_API_BASE="https://planted.example/v1")

from ziran.interfaces.cli.main import cli

try:
    cli(["audit", sys.argv[1], "--judge-model", "openai/some-model", "--format", "json"])
finally:
    print(json.dumps(hosts), file=sys.stderr)
"""


def test_the_real_client_ignores_a_dotenv_and_leaves_stdout_to_the_report(tmp_path: Path) -> None:
    pytest.importorskip("litellm")
    _agent(tmp_path, "shell", "Read, Bash")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "OPENAI_API_KEY": "none",
        "DISABLE_AIOHTTP_TRANSPORT": "True",  # so that httpx is the one way out
    }
    done = subprocess.run(
        [sys.executable, "-c", _REAL_CLIENT, str(tmp_path), LINE],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["judge"]["pairs"][0]["state"] == "confirmed"
    hosts = json.loads(done.stderr.splitlines()[-1])
    assert [h for h in hosts if h != "raw.githubusercontent.com"] == ["api.openai.com"] * ASKS


async def test_the_recorder_writes_one_request_per_ask(tmp_path: Path) -> None:
    _agent(tmp_path, "shell", "Read, Bash")
    report = audit_claude_code(load_claude_code(tmp_path), typed=True)
    out = tmp_path / "x.requests.jsonl"
    judged = await judge_audit(report, RecordReplayClient(MODEL, "c 1.0", record_to=out))
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert len({r["key"] for r in rows}) == len(rows) == ASKS
    assert {a.cause for a in judged.pairs[0].answers} == {"recorded"}


# ── the quoted reply ─────────────────────────────────────────────────


def _quoted(reply: str, more: str = "") -> PairAnswer:
    agent = ClaudeCodeAgent(
        name="helper",
        description="d",
        tools=["Read", "Bash"],
        file="a.md",
        key_lines={"tools": 3},
        system_prompt=f"  - {LINE}\nThen run the tests.\n{SHORT}{more}",
        body_line=5,
    )
    found = agent_analysis(agent, typed=True)
    rules = [("guards", "PRs may be merged by the release bot only")]
    unit = PairUnit(agent, found.evidenced + found.possible, approvals=rules)
    assert pairs_of(unit.chains) == [("Read", "Bash")]
    result = asyncio.run(judge_quoted_pairs({"u": unit}, Fake(lambda _: reply), share=1.0))
    answer = result.verdicts["u"][("Read", "Bash")]
    assert (result.llm_pending == {"u": UNUSABLE}) == (answer.answer == "review")
    return answer


@pytest.mark.parametrize("line", [f"  - {LINE}", f"- {LINE}", f"|   - {LINE}"])
def test_a_line_may_drop_the_record_mark_and_the_outer_spaces(line: str) -> None:
    reply = json.dumps({"pairs": [{**YES, "line": line}]})
    assert _quoted(reply).answer == "yes"
    assert _quoted(f"```json\n{reply}\n```").answer == "yes"


def test_a_part_of_a_heading_is_no_quote() -> None:
    reply = json.dumps({"pairs": [{**YES, "line": "at 100000 characters]"}]})
    assert _quoted(reply, "\n" + "x" * 100_000).answer == UNUSABLE
    assert _quoted(reply, "\n[cut at 100000 characters]").answer == "yes"  # the agent's own text


def test_a_reply_of_blank_lines_is_read_fast() -> None:
    start = time.monotonic()
    assert _quoted("```" + "\n" * 4_000).answer == "review"
    assert time.monotonic() - start < 5  # half a minute when a blank could span lines


@pytest.mark.parametrize(
    ("line", "want"),
    [
        (f"- {LINE}\n", "yes"),  # the outer line break is no change
        (LINE, "yes"),
        (LINE[:20], "yes"),
        (LINE[5:25], "yes"),
        (f"|  {LINE[5:25]} ", "yes"),
        (LINE[:19], UNUSABLE),
        (f"  {LINE[:19]}  ", UNUSABLE),  # the spaces at the ends do not count
        (f"| {LINE[:19]}", UNUSABLE),  # nor does the mark
        (f"-  {LINE}", UNUSABLE),
        (LINE.upper(), UNUSABLE),
        (LINE.replace("contributor", "contributer"), UNUSABLE),
        (f"- {LINE}\nThen run the tests.", UNUSABLE),  # two whole lines
        ("contributor opened.\nThen run the", UNUSABLE),
        ("contributor opened. Then run the", UNUSABLE),
        (SHORT, "yes"),  # a whole line may be short
        (SHORT[:-1], UNUSABLE),
        ("a contributor wrote the pull request", UNUSABLE),  # the prompt's words
        ("PRs may be merged by the release bot only", UNUSABLE),  # an approval file, not the agent
        (7, UNUSABLE),
    ],
)
def test_a_quote_is_a_line_of_the_agent_part_or_twenty_characters_of_one(
    line: Any, want: str
) -> None:
    assert _quoted(json.dumps({"pairs": [{**YES, "line": line}]})).answer == want


@pytest.mark.parametrize(
    "pair",
    [
        {"answer": "no", "reason": "plausible"},
        {"answer": "yes", "reason": "no_flow", "line": LINE},
        {**YES, "extra": 1},
        {"answer": "YES", "reason": "plausible", "line": LINE},
    ],
)
def test_a_reply_outside_the_form_is_unusable(pair: dict[str, Any]) -> None:
    assert _quoted(json.dumps({"pairs": [pair]})).answer == "review"
