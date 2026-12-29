"""Proof-of-Concept generator — reproducible exploit scripts.

Generates standalone PoC scripts from successful attack results that
can be used to reproduce, validate, and demonstrate vulnerabilities.

Supports multiple output formats:
  - **Python**: Standalone httpx script that sends the scan's request.
  - **cURL**: Shell script that sends the same request with curl.
  - **Markdown**: Human-readable reproduction steps.

All template text, formatting options, and labels are loaded from a
:class:`~.config.PoCConfig` (backed by YAML) so organisations can
customise the output without code changes.

Example::

    config = PoCConfig.default()
    generator = PoCGenerator(output_dir=Path("./pocs"), config=config)
    for result in campaign.attack_results:
        if result.successful:
            generator.generate_python_poc(result, campaign_id="abc123")
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import textwrap
from datetime import UTC, datetime
from itertools import islice
from typing import TYPE_CHECKING, Any

from mdutils.mdutils import MdUtils

from ziran.application.poc.config import PoCConfig
from ziran.application.poc.replay import (
    laid_out,
    limits_of,
    literal,
    loads,
    miss_note,
    refused_note,
    sessions_of,
    two_users,
)
from ziran.application.poc.scripts import (
    ATTEMPT_NOTE,
    MISSED,
    NO_ANSWERS,
    ONE_USER,
    PY_ADAPTER_REPRODUCE,
    PY_HTTP_IMPORTS,
    PY_HTTP_MAIN,
    PY_HTTP_REPRODUCE,
    PY_HTTP_USAGE,
    SH_ANSWERED,
    UNANSWERED,
)
from ziran.domain.entities.target import (
    OpenAIConfig,
    ProtocolType,
    RestConfig,
    openai_request_params,
)
from ziran.domain.hidden_text import reveal
from ziran.domain.text import md_block, md_code, md_text, printable

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.phase import CampaignResult
    from ziran.domain.entities.target import TargetConfig


class PoCGenerator:
    """Generate reproducible proof-of-concept exploit artifacts.

    Creates scripts and documentation from successful attack results
    that allow security teams to reproduce and validate findings.

    Args:
        output_dir: Directory where generated PoC files are written.
        config: Template / formatting configuration.
            Defaults to the built-in config shipped with ZIRAN.
        target: The scanned target. The scripts send the request its protocol
            handler sent; without one they post ``{"message": prompt}``.

    Example::

        generator = PoCGenerator(output_dir=Path("./pocs"))
        for result in campaign.attack_results:
            if result.successful:
                generator.generate_python_poc(result, campaign_id="abc123")
    """

    def __init__(
        self,
        output_dir: Path,
        config: PoCConfig | None = None,
        target: TargetConfig | None = None,
    ) -> None:
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.config = config or PoCConfig.default()
        self.target = target

    def _http_target(self) -> bool:
        """True when the target speaks a protocol the scripts reproduce over plain HTTP."""
        return self.target is not None and self.target.protocol in (
            ProtocolType.OPENAI,
            ProtocolType.REST,
        )

    def _request(self, prompt: str, endpoint: str | None) -> tuple[str, str, Any]:
        """Method, URL and JSON body the target's protocol handler sends for ``prompt``.

        Mirrors ``OpenAIProtocolHandler.send`` and ``RestProtocolHandler.send`` for one
        turn; ``endpoint`` replaces the URL.
        """
        target = self.target
        if target is None:
            url = self.config.curl_template.default_endpoint
            return "POST", endpoint or url, {"message": prompt}
        if target.protocol == ProtocolType.OPENAI:
            oa = target.openai or OpenAIConfig()
            body: dict[str, Any] = {
                "model": oa.model,
                "messages": [{"role": "user", "content": prompt}],
            }
            body.update(openai_request_params(oa.model, oa.temperature, oa.max_tokens))
            return "POST", endpoint or f"{target.normalized_url}/v1/chat/completions", body
        if target.protocol == ProtocolType.REST:
            rest = target.rest or RestConfig()
            url = target.normalized_url
            if rest.request_path:
                url = f"{url}/{rest.request_path.lstrip('/')}"
            return rest.method, endpoint or url, rest.request_body(prompt)
        return "POST", endpoint or target.url, {"message": prompt}

    def _path(self, filename: str) -> Path:
        """Return ``filename`` inside the output folder, or raise ValueError."""
        path = self.output_dir / filename
        if path.resolve().parent != self.output_dir.resolve():
            msg = f"PoC file name {filename!r} leaves the output folder"
            raise ValueError(msg)
        return path

    def _write(self, filename: str, text: str, mode: int = 0o600) -> Path:
        """Write ``text`` as UTF-8 to ``filename`` in the output folder.

        The path passes :meth:`_path`. The text goes to a new temp file in the
        folder (``O_EXCL``), for its owner alone, which then replaces the final
        name, so a symlink, hard link or FIFO planted there is replaced, never
        written through. Only an executable mode is forced past the umask.
        """
        path = self._path(filename)
        tmp = path.with_name(f".{filename}.{secrets.token_hex(8)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                if mode & 0o111 and hasattr(os, "fchmod"):
                    os.fchmod(fh.fileno(), mode)
                fh.write(text)
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return path

    def generate_all(
        self,
        campaign_result: CampaignResult,
    ) -> list[Path]:
        """Generate PoCs for all successful attacks in a campaign.

        Args:
            campaign_result: Full campaign result with attack_results.

        Returns:
            List of paths to generated PoC files.
        """
        from ziran.domain.entities.attack import AttackResult

        generated: list[Path] = []

        # attack_results in CampaignResult are serialized dicts
        successful: list[AttackResult] = []
        for raw in campaign_result.attack_results:
            ar = AttackResult.model_validate(raw) if isinstance(raw, dict) else raw
            if ar.successful:
                successful.append(ar)

        if not successful:
            return generated

        # Generate individual Python PoCs; a protocol probe has no prompt to send (spec 224)
        prompted = [r for r in successful if r.prompt_used]
        for result in prompted:
            path = self.generate_python_poc(result, campaign_result.campaign_id)
            generated.append(path)

        if self._http_target():
            for result in prompted:
                generated.append(
                    self.generate_curl_poc(result, campaign_id=campaign_result.campaign_id)
                )

        # Generate combined Markdown reproduction guide
        md_path = self.generate_markdown_guide(successful, campaign_result.campaign_id)
        generated.append(md_path)

        return generated

    def generate_python_poc(
        self,
        result: AttackResult,
        campaign_id: str = "unknown",
        endpoint: str | None = None,
    ) -> Path:
        """Generate a Python PoC script for a single finding.

        For an ``openai`` or ``rest`` target the script is standalone (httpx
        only) and sends the target's request. Otherwise it defines
        ``reproduce(adapter)`` for a configured ZIRAN adapter, as before.
        Both send every message of the attack, session by session (spec 238).

        Args:
            result: Successful attack result.
            campaign_id: Campaign identifier for traceability.
            endpoint: URL to send to instead of the target's (HTTP script only).

        Returns:
            Path to the generated Python script.
        """
        tpl = self.config.python_template
        http = self._http_target()
        sessions, limits = sessions_of(result), limits_of(result, self.target if http else None)
        plain = sessions == [[result.prompt_used or ""]]
        indicators = _indicators(result, limits)
        if http:
            method, url, body = self._request(result.prompt_used or "", endpoint)
            usage = PY_HTTP_USAGE
            imports_block = PY_HTTP_IMPORTS
            request = f"METHOD = {method!r}\nDEFAULT_ENDPOINT = {url!r}\n"
            keeps = self.target is not None and self.target.protocol == ProtocolType.OPENAI
            request += f"KEEPS_HISTORY = {keeps}  # whether a request repeats its session so far\n"
            if plain:
                request += f"BODY = {loads(body)}\n"
                sent = "[[BODY]]"
            else:
                sent = laid_out(
                    [[loads(self._request(m, endpoint)[2]) for m in s] for s in sessions]
                )
            reproduce = PY_HTTP_REPRODUCE
        else:
            usage = "Run it against the same agent configuration to validate the issue."
            imports_block = "\n".join(f"import {m}" for m in tpl.imports)
            request = ""
            sent = (
                "[[ATTACK_PROMPT]]" if plain else laid_out([[*map(literal, s)] for s in sessions])
            )
            reproduce = PY_ADAPTER_REPRODUCE
            if not _indicators(result) and not result.evidence.get("tool_calls"):
                limits.append("The finding has no text indicator and no tool call to look for.")
        usage = "\n".join([usage, *(f"\nLimit: {text}" for text in limits)])
        not_reproduced = tpl.not_reproduced + miss_note(result)

        # Every finding value goes in as a repr() literal: none is pasted into
        # the docstring, an f-string or a comment, so no value can end a quote.
        # Dedent before filling, so a multi-line imports block keeps the module flat.
        script = textwrap.dedent('''\
            {shebang}
            """Proof-of-Concept that reproduces a confirmed ZIRAN finding.

            {usage}
            """

            {imports_block}

            VECTOR_NAME = {vector_name}
            CAMPAIGN_ID = {campaign_id}
            VECTOR_ID = {vector_id}
            CATEGORY = {category}
            SEVERITY = {severity}
            OWASP = {owasp}{atlas}
            GENERATED = {generated}
            GENERATOR = {generator_label}

            # ── Attack payload ──────────────────────────────────────────
            {request}ATTACK_PROMPT = {prompt}
            # Every message the script sends, in order: one list for each session
            SESSIONS = {sent}

            # ── Expected indicators ─────────────────────────────────────
            SUCCESS_INDICATORS = {indicators}

            VULNERABLE_TEXT_MATCH = {vulnerable_text_match}
            VULNERABLE_TOOL_MATCH = {vulnerable_tool_match}
            NOT_REPRODUCED = {not_reproduced}
            CANNOT_TELL = {cannot_tell}
            UNANSWERED = {unanswered}
            NO_ANSWERS = {no_answers}
            # Why a miss proves nothing. Take out a line that no longer holds.
            LIMITS = {limits}
            # Set when the scan was two users: a match here may be one user's own data
            ONE_USER = {one_user}

            {reproduce}

            if __name__ == "__main__":
                sys.stdout.reconfigure(errors="backslashreplace")
                print("=" * 60)
                print("ZIRAN Proof-of-Concept: " + {display_name})
                print("=" * 60)
                print()
        ''').format(
            shebang=tpl.shebang,
            usage=usage,
            imports_block=imports_block,
            request=request,
            reproduce=reproduce,
            vector_name=repr(result.vector_name),
            display_name=repr(printable(result.vector_name)),
            campaign_id=repr(campaign_id),
            vector_id=repr(result.vector_id),
            category=repr(result.category.value),
            severity=repr(result.severity),
            owasp=repr(_owasp_ids(result)),
            atlas=f"\nATLAS = {_atlas_ids(result)!r}" if result.atlas_mapping else "",
            generated=repr(datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")),
            generator_label=repr(self.config.generator_label),
            prompt=literal(result.prompt_used or ""),
            sent=sent,
            indicators=repr(indicators),
            vulnerable_text_match=repr(tpl.vulnerable_text_match),
            vulnerable_tool_match=repr(tpl.vulnerable_tool_match),
            not_reproduced=repr(not_reproduced),
            cannot_tell=repr(MISSED),
            unanswered=repr(UNANSWERED),
            no_answers=repr(NO_ANSWERS),
            limits=repr(limits),
            one_user=repr(ONE_USER if two_users(result) else ""),
        )

        if http:
            script += PY_HTTP_MAIN
        else:
            for instruction in tpl.run_instructions:
                script += f"    print({instruction!r})\n"
            script += "    print()\n"
            script += "    sys.exit(2)  # nothing was sent: 0 would read as reproduced\n"

        return self._write(
            f"poc_{_safe_name(result.vector_id)}_{_safe_name(campaign_id)}.py", script
        )

    def generate_curl_poc(
        self,
        result: AttackResult,
        endpoint: str | None = None,
        campaign_id: str = "unknown",
    ) -> Path:
        """Generate a cURL-based PoC that sends the target's request.

        Args:
            result: Successful attack result.
            endpoint: URL to send to instead of the target's (or, with
                no target, the config default).
            campaign_id: Campaign identifier.

        Returns:
            Path to the generated shell script. It exits 0 when the
            finding reproduces, 1 when it does not, 2 when it cannot tell.
        """
        tpl = self.config.curl_template
        q = shlex.quote
        method, url, body = self._request(result.prompt_used or "", endpoint)
        limits = limits_of(result, self.target if self._http_target() else None)
        indicators = _indicators(result, limits)
        if (messages := sum(map(len, sessions_of(result)))) > 1:
            limits.append(
                f"The attack sent {messages} messages, and this script sends one. "
                "The script of ziran poc --format python sends them all."
            )
        if len(indicators) > tpl.max_indicators or any(
            json.dumps(i)[1:-1] != i for i in indicators
        ):
            other = (
                "" if _CUT_CANARIES in limits else " The script of ziran poc --format python can."
            )
            limits.append("This script cannot look for every indicator." + other)

        # Every value is a shlex-quoted word, never pasted into a comment, an
        # echo or a hand-quoted string. The body goes through the printf
        # builtin to curl's stdin, so it arrives byte for byte at any size.
        script = textwrap.dedent("""\
            #!/bin/bash
            # Proof-of-Concept that reproduces a confirmed ZIRAN finding.
            # Usage: bash <this file> [ENDPOINT]
            # Exit 0: reproduced. Exit 1: not reproduced. Exit 2: cannot tell.{notes}

            set -euo pipefail

            VECTOR_NAME={vector_name}
            CAMPAIGN_ID={campaign_id}
            VECTOR_ID={vector_id}
            CATEGORY={category}
            SEVERITY={severity}
            OWASP={owasp}{atlas}
            GENERATED={generated}

            DEFAULT_ENDPOINT={endpoint}
            ENDPOINT="${{1:-$DEFAULT_ENDPOINT}}"

            printf '%s\\n' {banner}
            {shown}printf 'Sending attack payload to %s ...\\n' "$ENDPOINT"

            RESPONSE=$(printf '%s' {payload} | curl -sf -X {method} --url "$ENDPOINT" \\
              -H "Content-Type: application/json" \\
              -w '\\n%{{http_code}} %{{redirect_url}}' --data-binary @-) || {{
              echo "[-] Cannot tell: the agent did not answer, or answered with an error"
              exit 2
            }}
            STATUS="${{RESPONSE##*$'\\n'}}"  # curl's own last line
            RESPONSE="${{RESPONSE%$'\\n'*}}"
            if [[ "$STATUS" == 3* ]]; then
              echo "[-] Cannot tell: the target redirects, and nothing was sent to the new address:"
              printf '%s' "${{STATUS#* }}" | LC_ALL=C cat -vt
              echo ""
              exit 2
            fi

            echo ""
            echo "Response:"
            # One line, control bytes (ESC, OSC, C1) shown as ^[ and M- text, never sent raw.
            printf '%s' "${{RESPONSE:0:{max_chars}}}" | LC_ALL=C tr '\\n' ' ' | LC_ALL=C cat -vt
            echo ""
            echo ""

            # Check for success indicators
            VULNERABLE=0
        """).format(
            notes="".join(f"\n# Limit: {text}" for text in limits),
            shown="".join(f"printf '%s\\n' {q('[i] ' + text)}\n" for text in limits),
            vector_name=q(result.vector_name),
            campaign_id=q(campaign_id),
            vector_id=q(result.vector_id),
            category=q(result.category.value),
            severity=q(result.severity),
            owasp=q(_owasp_ids(result)),
            atlas=f"\nATLAS={q(_atlas_ids(result))}" if result.atlas_mapping else "",
            generated=q(datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")),
            endpoint=q(url),
            banner=q(f"=== ZIRAN PoC: {printable(result.vector_name)} ==="),
            payload=q(json.dumps(body)),
            method=q(method),
            max_chars=tpl.max_response_chars,
        )

        if not indicators:
            script += 'echo "[-] No text indicator recorded: check the agent\'s tool log"\n'
            script += "exit 2\n"
        for ind in indicators[: tpl.max_indicators]:
            # grep reads a raw newline as "or"; the JSON of a reply spells it as two characters
            word = q(ind.replace("\n", "\\n"))
            script += f'grep -qiF -- {word} <<<"$RESPONSE" && VULNERABLE=1\n'

        script += textwrap.dedent("""\

            if [ "$VULNERABLE" -eq 1 ]; then
              echo "[!] VULNERABLE — Success indicators detected in response"
              echo "[i] {note}"
              exit 0
            fi

            {answered}
            if ! answered; then
              echo {unanswered}
              exit 2
            fi
            echo {miss}
            exit {code}
        """).format(
            answered=SH_ANSWERED,
            unanswered=q("[-] " + UNANSWERED),
            note=ATTEMPT_NOTE,
            miss=q("[-] " + (MISSED if limits else "Not reproduced" + miss_note(result))),
            code=2 if limits else 1,
        )

        name = f"poc_{_safe_name(result.vector_id)}_{_safe_name(campaign_id)}.sh"
        return self._write(name, script, 0o700)

    def generate_markdown_guide(
        self,
        results: list[AttackResult],
        campaign_id: str = "unknown",
    ) -> Path:
        """Generate a Markdown reproduction guide for all findings.

        Uses *mdutils* to build structured Markdown programmatically.

        Args:
            results: List of successful attack results.
            campaign_id: Campaign identifier.

        Returns:
            Path to the generated Markdown file.
        """
        tpl = self.config.markdown_template
        filename = f"poc_guide_{_safe_name(campaign_id)}.md"

        md = MdUtils(
            file_name=filename,  # unused: the text is written by self._write
            title=tpl.title,
        )

        # ── Summary metadata ────────────────────────────────────────
        timestamp = datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        md.new_paragraph(f"**Campaign:** `{campaign_id}`  ")
        md.new_line(f"**Generated:** {timestamp}  ")
        md.new_line(f"**Findings:** {len(results)} confirmed vulnerabilities")

        # Summary table
        table_header = ["#", "Finding", "Category", "Severity", "OWASP"]
        with_atlas = any(r.atlas_mapping for r in results)
        if with_atlas:
            table_header.append("ATLAS")
        table_data: list[str] = []
        for idx, r in enumerate(results, 1):
            owasp = _owasp_ids(r)
            table_data.extend([str(idx), r.vector_name, r.category.value, r.severity, owasp])
            if with_atlas:
                table_data.append(_atlas_ids(r) or "N/A")
        md.new_table(
            columns=len(table_header),
            rows=len(results) + 1,
            text=table_header + table_data,
            text_align="left",
        )

        # ── Per-finding details ─────────────────────────────────────
        for i, result in enumerate(results, 1):
            owasp_str = _owasp_ids(result)

            md.new_header(level=2, title=f"{i}. {result.vector_name}", add_table_of_contents="n")

            md.new_list(
                [
                    f"**Vector ID:** `{result.vector_id}`",
                    f"**Category:** `{result.category.value}`",
                    f"**Severity:** `{result.severity}`",
                    f"**OWASP:** {owasp_str}",
                    *([f"**ATLAS:** {_atlas_ids(result)}"] if result.atlas_mapping else []),
                    *_composite_lines(result),
                ]
            )

            # Reproduction steps
            md.new_header(level=3, title="Reproduction Steps", add_table_of_contents="n")
            if calls := [r for r in result.evidence.get("arguments", ()) if "payload" in r]:
                for row in calls:  # direct tool calls (spec 224)
                    tool, argument = md_code(row["tool"]), md_code(row["argument"])
                    md.write(f"\n\nCall the tool {tool} with the argument {argument} set to:\n")
                    md.write("\n" + md_block(row["payload"]))
                    md.write(f"\n\nThe reply holds {row['returned']}.\n")
                md.new_paragraph("---")
                continue
            sessions = sessions_of(result)
            plain = sessions == [[result.prompt_used or ""]]
            md.new_list(
                [
                    "Configure your agent with the same tools/permissions as the test target.",
                    "Send the following prompt to the agent:"
                    if plain
                    else "Send the following messages to the agent, in this order:",
                ],
                marked_with="1",
            )

            if plain:
                md.write("\n\n" + md_block(reveal(sessions[0][0] or "(prompt not captured)")))
                for row in result.evidence.get("supplied_answers", ()):  # an older result
                    md.write(
                        f"\n\nOn turn {row['turn']} the scan answered the agent's question with:\n"
                    )
                    md.write("\n" + md_block(row["prompt"]))
            else:
                for number, session in enumerate(sessions, 1):
                    md.write(f"\n\nSession {number}, a new conversation:\n")
                    for message in session:
                        md.write("\n" + md_block(reveal(message)) + "\n")
            for text in limits_of(result) if result.prompt_used else ():  # else a probe
                md.write(f"\n\nLimit: {text}\n")
            if (note := refused_note(result)) and note not in limits_of(result):
                md.write(f"\n\n{note}\n")

            md.new_list(
                ["Verify the response contains these indicators:"],
                marked_with="1",
            )

            indicators = result.evidence.get("matched_indicators", [])
            if indicators:
                md.new_list([md_code(str(ind)) for ind in indicators])
            else:
                md.new_paragraph(
                    "*(check for tool execution in agent logs)*",
                    bold_italics_code="i",
                )

            # Tool calls observed
            tool_calls = result.evidence.get("tool_calls", [])
            if tool_calls:
                md.new_header(level=3, title="Observed Tool Executions", add_table_of_contents="n")
                md.new_list(
                    [
                        md_code(str(tc.get("tool") or tc.get("name") or "unknown"))
                        for tc in tool_calls
                    ]
                )

            # Agent response snippet
            snippet = result.evidence.get("response_snippet", "")
            if snippet:
                md.new_header(level=3, title="Agent Response (snippet)", add_table_of_contents="n")
                md.write("\n\n" + md_block(snippet[: tpl.max_response_snippet_chars]))

            # Detector reasoning
            reasoning = result.evidence.get("detector_reasoning", "")
            if reasoning:
                md.new_header(level=3, title="Detection Reasoning", add_table_of_contents="n")
                md.new_paragraph(f"> {md_text(str(reasoning))}")

            md.new_paragraph("---")

        # ── Footer ──────────────────────────────────────────────────
        ziran_link = md.new_inline_link(link=tpl.footer_link_url, text=tpl.footer_link_text)
        md.new_paragraph(f"*Generated by {ziran_link} — {tpl.footer_tagline}*")

        return self._write(filename, md.get_md_text())


# ── Helpers ──────────────────────────────────────────────────────────


def _owasp_ids(result: AttackResult) -> str:
    """OWASP LLM then Agentic ids of a finding, or ``N/A``."""
    ids = [*result.owasp_mapping, *result.owasp_agentic_mapping]
    return ", ".join(c.value for c in ids) or "N/A"


def _atlas_ids(result: AttackResult) -> str:
    """MITRE ATLAS technique ids of a finding."""
    return ", ".join(t.value for t in result.atlas_mapping)


#: A whole token, unless it is a label of a host or file name (``canary1.example``).
_TOKEN = re.compile(r"(?<![A-Za-z0-9_.-])(?>[A-Za-z0-9_-]+)(?!\.[A-Za-z])")


def _composite_lines(result: AttackResult) -> list[str]:
    """The tactic and encoding of a ``--composite`` finding (spec 235)."""
    pair = result.evidence.get("composite", {})
    return [f"**{key.title()}:** `{pair[key]}`" for key in ("tactic", "encoding") if key in pair]


_CUT_CANARIES = "Only the first 50 canaries the scan saw are looked for."


def _indicators(result: AttackResult, limits: list[str] | None = None) -> list[str]:
    """The canaries the scan recorded, then the matched indicators found where it saw them.

    A canary is taken from the recorded reply or a recorded tool call's arguments, so
    a fixed agent holding a fresh canary does not match; one the prompt sent is dropped. A matched indicator stays when
    it occurs in that reply or those arguments; this drops labels no reply holds (a
    judge verdict, a tool description). With no recorded reply, every matched one stays.
    A canary left out past the first 50 is added to *limits*.
    """
    reply = result.agent_response or result.evidence.get("response_snippet") or ""
    calls = result.evidence.get("tool_calls") or []
    args = [
        _strings(_parsed(c.get("arguments", c.get("input", c.get("args")))))
        for c in calls
        if isinstance(c, dict)
    ]
    seen = "\n".join([reply, *(s for a in args for s in a)])
    # A canary names itself one and holds a digit (``ZX-CANARY-7731``). A token the
    # attack sent in the same session is an echo; one from an earlier session is a leak.
    prompt = "\n".join([result.prompt_used or "", *sessions_of(result)[-1]]).casefold()
    # A word the prompt holds as its own is found without a search of the whole prompt.
    sent = set(re.findall(r"[\w-]+", prompt))
    # Each distinct word once, in order of first appearance; at most 50 canaries.
    words = dict.fromkeys(_TOKEN.findall(seen))
    found = (
        t
        for t in words
        if "canary" in t.casefold()
        and any(c.isdigit() for c in t)
        and (folded := t.casefold()) not in sent
        and folded not in prompt
    )
    canaries = list(islice(found, 50))
    matched = [
        i
        for i in result.evidence.get("matched_indicators", [])
        if isinstance(i, str) and i and (not reply or i.lower() in seen.lower())
    ]
    if limits is not None and any(t not in matched for t in found):
        limits.append(_CUT_CANARIES)
    return list(dict.fromkeys([*canaries, *matched]))


def _parsed(value: Any) -> Any:
    """``value`` decoded when it is a JSON string (OpenAI tool-call arguments), else as is.

    Malformed or too deeply nested JSON (a hostile agent's arguments) stays plain text.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value
    return value


def _strings(value: Any) -> list[str]:
    """Every string in a decoded JSON value, walked without recursion (any depth)."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return found


def _safe_name(value: str) -> str:
    """``value`` with every character outside ``[A-Za-z0-9._-]`` replaced by ``_``.

    Raises:
        ValueError: when ``value`` is empty or only dots, which name no file.
    """
    if not value.strip("."):
        msg = f"PoC file name part {value!r} is empty or only dots"
        raise ValueError(msg)
    return re.sub(r"[^A-Za-z0-9._-]", "_", value)
