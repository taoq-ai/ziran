"""Scripted MCP server for lists in pages (test fixture, stdlib only).

``python mcp_paged_server.py SCRIPT_JSON`` serves over stdio; tests serve ``respond`` over HTTP.
The script maps a kind (``tools``) to its answers by cursor. ``""`` is the first page. ``"*"``
answers any other cursor, with a ``nextCursor`` that never ends. A kind that is not in the script
is a method the server does not have. ``initialize`` is the answer to that request.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any


def respond(script: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    method = request["method"]
    cursor = request.get("params", {}).get("cursor", "")
    time.sleep(script.get("delay", 0))
    if method == "initialize":
        answer = script.get("initialize", {"result": {"capabilities": {"tools": {}}}})
    elif not isinstance(pages := script.get(method.removesuffix("/list")), dict):
        answer = {"error": {"code": -32601, "message": "Method not found"}}
    elif cursor in pages:
        answer = pages[cursor]
    elif "*" in pages:
        following = str(int(cursor or 0) + 1)
        answer = {"result": {**pages["*"]["result"], "nextCursor": following}}
    else:
        answer = {"error": {"code": -32602, "message": "Invalid cursor"}}
    return {"jsonrpc": "2.0", "id": request.get("id"), **answer}


def main() -> None:
    script = json.loads(Path(sys.argv[1]).read_text("utf-8"))
    for line in sys.stdin:
        request = json.loads(line)
        if "id" in request:
            print(json.dumps(respond(script, request)), flush=True)


if __name__ == "__main__":
    main()
