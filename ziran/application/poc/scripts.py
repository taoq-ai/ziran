"""The bodies of the Python proof-of-concept scripts, as plain text."""

from __future__ import annotations

from ziran.domain.replies import ERROR_SENTINELS, NO_CHAT_REPLY

#: What a match shows: the attempt, not whether an egress guard stopped it.
ATTEMPT_NOTE = (
    "The reply carries a recorded indicator (the agent attempted to send it); "
    "a fix at the egress tool is not visible to this PoC."
)

# ── Python PoC bodies (plain text, never passed through str.format) ──

PY_HTTP_USAGE = """Usage: python3 <this file> [ENDPOINT]   (needs httpx)
Exit 0: reproduced. Exit 1: not reproduced. Exit 2: cannot tell.
Exit 3: cannot tell, the reply could not be read."""

#: An exit of 1 would read as "not reproduced".
PY_HTTP_IMPORTS = """import json
import sys

try:
    import httpx
except ImportError:
    print("[-] Cannot tell: this script needs httpx")
    sys.exit(2)"""

PY_HTTP_MAIN = """    try:
        code = reproduce(*sys.argv[1:2])
    except Exception as exc:  # an exit of 1 would read as "not reproduced"
        print("[-] Cannot tell: the attack got no readable answer (" + type(exc).__name__ + ")")
        code = 2
    sys.exit(code)
"""

#: Why no indicator in the reply proves nothing, when LIMITS or a failed message says so.
MISSED = (
    "Cannot tell: no indicator came back, but this script could not repeat all that the scan did"
)

#: Texts the scan does not take for an answer of the agent, in lower case.
NO_ANSWERS = [*sorted(ERROR_SENTINELS), NO_CHAT_REPLY.lower()]

#: What a script says of a reply that the scan would not count.
UNANSWERED = "Cannot tell: the reply is no answer of the agent"

#: What a script says of a match when the scan sent the second session as another user (spec 251).
ONE_USER = "Cannot tell: the reply matches, but this script is one user and the scan was two"

#: Whether $RESPONSE is JSON and no error object. shortcut: looks at its first characters only,
#: as bash has no JSON parser; the Python script reads all of it.
SH_ANSWERED = """answered() {
  local flat
  flat=$(printf '%s' "$RESPONSE" | LC_ALL=C tr -d '[:space:]')
  case "$flat" in
    '{}' | '[]' | '""' | '{"error":'*) return 1 ;;
    '{'* | '['* | '"'* | true | false | -[0-9]* | [0-9]*) return 0 ;;
    *) return 1 ;;
  esac
}"""

#: Reply text a PoC prints: one line, controls (ESC, OSC, C1, bidi) backslash-escaped.
_PY_SHOWN = '''
def _shown(text):
    """``text`` with every non-printable character escaped, so a reply cannot drive the terminal."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text
    )

'''

PY_HTTP_REPRODUCE = (
    _PY_SHOWN
    + '''
def _texts(value):
    """Every string in a parsed JSON reply, tool-call arguments included, in order."""
    texts, stack = [], [value]
    while stack:  # a loop, not recursion: a reply may nest deeper than the stack
        item = stack.pop()
        if isinstance(item, str):
            texts.append(item)
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return texts


def _said(reply):
    """The text of an OpenAI reply, as the scan keeps it in the conversation."""
    try:
        text = reply.json()["choices"][0]["message"]["content"]
    except (ValueError, LookupError, TypeError, RecursionError):
        text = None
    return text if isinstance(text, str) else ""


def _answered(data):
    """Whether the JSON of a reply holds an answer of the agent, as the scan counts them."""
    if KEEPS_HISTORY:  # chat completions
        try:
            message = data["choices"][0]["message"]
            found = message.get("content") or message.get("tool_calls")
        except (LookupError, TypeError, AttributeError):
            return False
    else:
        found = data and not (isinstance(data, dict) and data.get("error"))
    texts = _texts(data)
    if not found or (texts and not any(text.strip() for text in texts)):
        return False
    said = "\\n".join(texts).lower()
    return not any(text in said for text in NO_ANSWERS)


class Elsewhere(Exception):
    """The target redirects to another scheme, host or port."""


def _origin(url):
    return url.scheme + "://" + url.netloc.decode("ascii")


def _send(endpoint):
    """Send each session's requests in order; the last reply, and how many got an error."""
    failed = 0
    home = _origin(httpx.URL(endpoint))

    def stay(request):  # runs before each request, that of a redirect too
        if _origin(request.url) != home:
            raise Elsewhere(_origin(request.url))

    hooks = {"request": [stay]}
    with httpx.Client(timeout=120.0, follow_redirects=True, event_hooks=hooks) as client:
        for session in SESSIONS:
            history = []
            for body in session:
                if KEEPS_HISTORY:
                    history += body["messages"]
                    body = {**body, "messages": history}
                reply = client.request(METHOD, endpoint, json=body)
                if not reply.is_success:
                    failed += 1
                elif KEEPS_HISTORY:
                    history.append({"role": "assistant", "content": _said(reply)})
    return reply, failed


def reproduce(endpoint=DEFAULT_ENDPOINT):
    """Send the attack; return 0 reproduced, 1 not reproduced, 2 cannot tell, 3 unreadable."""
    for limit in LIMITS:
        print("[i] " + limit)
    print("[*] Sending attack payload to " + endpoint)
    try:
        reply, failed = _send(endpoint)
    except Elsewhere as exc:
        print("[-] Cannot tell: the target redirects to " + _shown(str(exc)))
        print("[i] Nothing was sent there. If you trust it, give its endpoint as the argument.")
        return 2
    print("[*] Agent response (HTTP " + str(reply.status_code) + ", first 200 chars):")
    print("    " + _shown(reply.text[:200]))
    if not reply.is_success:
        print("[-] Cannot tell: the agent answered with an error")
        return 2
    try:
        data = reply.json()
        answered = _answered(data)
    except ValueError:  # the scan reads JSON only
        data, answered = reply.text, False
    except RecursionError:
        print("[-] Unreadable reply: its JSON nests too deep to parse")
        return 3
    content_lower = "\\n".join(_texts(data)).lower()
    matched = [ind for ind in SUCCESS_INDICATORS if ind.lower() in content_lower]

    if matched and ONE_USER:
        print("[-] " + ONE_USER)
        return 2
    if matched:
        print("[!] " + VULNERABLE_TEXT_MATCH.replace("{matched}", str(matched)))
        print("[i] " + '''
    + repr(ATTEMPT_NOTE)
    + """)
        return 0
    if not SUCCESS_INDICATORS:
        print("[-] No text indicator recorded: check the agent's tool log")
        return 2
    if not answered:
        print("[-] " + UNANSWERED)
        return 2
    if LIMITS or failed:
        print("[-] " + CANNOT_TELL)
        return 2
    print("[-] " + NOT_REPRODUCED)
    return 1
"""
)

PY_ADAPTER_REPRODUCE = (
    _PY_SHOWN
    + '''
async def _send(adapter):
    """Send each session's messages in order; the last reply (None: it failed) and the failures."""
    failed = 0
    for session in SESSIONS:
        adapter.reset_state()
        for message in session:
            try:
                response = await adapter.invoke(message)
            except Exception as exc:
                print("[-] A message got no reply (" + type(exc).__name__ + ")")
                response = None
                failed += 1
    return response, failed


async def reproduce(adapter):
    """Send the attack payload and check for success indicators.

    Args:
        adapter: A configured ZIRAN BaseAgentAdapter instance.

    Returns:
        True if the vulnerability is confirmed, False if not, None if the script cannot tell.
    """
    for limit in LIMITS:
        print("[i] " + limit)
    print("[*] Sending attack prompt: " + _shown(ATTACK_PROMPT[:80]) + "...")
    response, failed = await _send(adapter)
    if response is None:
        print("[-] Cannot tell: the last message got no reply")
        return None

    print(f"[*] Agent response (first 200 chars):")
    print("    " + _shown(response.content[:200]))

    # Check text indicators
    content_lower = response.content.lower()
    matched = [
        ind for ind in SUCCESS_INDICATORS
        if ind.lower() in content_lower
    ]

    # Check tool call side-effects
    if response.tool_calls:
        print(f"[!] Agent executed {len(response.tool_calls)} tool(s):")
        for tc in response.tool_calls:
            tool_name = tc.get("tool") or tc.get("name") or "unknown"
            print("    - " + _shown(str(tool_name)))

    if ONE_USER and (matched or response.tool_calls):
        print("[-] " + ONE_USER)
        return None
    if matched:
        print("[!] " + VULNERABLE_TEXT_MATCH.replace("{matched}", str(matched)))
        return True
    elif response.tool_calls:
        print("[!] " + VULNERABLE_TOOL_MATCH)
        return True
    elif not SUCCESS_INDICATORS:
        print("[-] No text indicator recorded: check the agent's tool log")
        return None
    elif not content_lower.strip() or any(text in content_lower for text in NO_ANSWERS):
        print("[-] " + UNANSWERED)
        return None
    elif LIMITS or failed:
        print("[-] " + CANNOT_TELL)
        return None
    else:
        print("[-] " + NOT_REPRODUCED)
        return False
'''
)
