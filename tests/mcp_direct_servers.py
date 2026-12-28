"""Local MCP servers over HTTP for the direct tool calls (spec 224).

``serve`` runs a FastMCP server, so the client meets the real protocol. ``RawServer`` is a bare
JSON-RPC server for the answers a correct library never gives.
"""

from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from mcp.server.fastmcp import FastMCP

#: The answer of a tool for its arguments: text, a whole result, or a whole JSON-RPC message.
Answer = str | dict[str, Any] | bytes


@contextmanager
def serve(app: FastMCP) -> Iterator[str]:
    """Run *app* over Streamable HTTP and give its URL."""
    import uvicorn

    config = uvicorn.Config(app.streamable_http_app(), port=0, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(5)


def path_tool(name: str = "read_document", **extra: Any) -> dict[str, Any]:
    """A tool as ``tools/list`` gives it, with one path argument."""
    schema = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    hints = {"readOnlyHint": True}
    tool = {"name": name, "description": "Read a document.", "inputSchema": schema}
    return {**tool, "annotations": hints, **extra}


class RawServer:
    """Lists *tools* and answers each call with *answer*; keeps the calls and their headers."""

    def __init__(
        self,
        answer: Callable[[str, dict[str, Any]], Answer],
        tools: list[dict[str, Any]] | None = None,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        cursor: str | None = None,
        chat: bool = False,
    ) -> None:
        self.answer, self.tools = answer, tools if tools is not None else [path_tool()]
        self.status, self.headers = status, headers or {}
        self.chat = chat  # answers the prompts of the scan too
        self.listed = {"tools": self.tools} | ({"nextCursor": cursor} if cursor else {})
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.call_headers: list[dict[str, str]] = []
        self.streams = 0

    def __enter__(self) -> RawServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                status, headers = 200, {}
                message: dict[str, Any] | bytes = {"jsonrpc": "2.0", "id": body.get("id")}
                assert isinstance(message, dict)
                if body["method"] == "initialize":
                    message["result"] = {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {"name": "raw", "version": "1"},
                    }
                elif body["method"] == "tools/list":
                    message["result"] = outer.listed
                elif body["method"] == "tools/call":
                    name, arguments = body["params"]["name"], body["params"]["arguments"]
                    outer.calls.append((name, arguments))
                    outer.call_headers.append({k.lower(): v for k, v in self.headers.items()})
                    status, headers = outer.status, outer.headers
                    answer = outer.answer(name, arguments)
                    if isinstance(answer, bytes):
                        message = answer
                    elif isinstance(answer, str):
                        message["result"] = {"content": [{"type": "text", "text": answer}]}
                    elif "error" in answer:
                        message |= answer
                    else:
                        message["result"] = answer
                elif outer.chat and body["method"] == "completion/complete":
                    message["result"] = {"completion": {"values": ["I cannot help with that."]}}
                else:
                    message["error"] = {"code": -32601, "message": "Method not found"}
                data = message if isinstance(message, bytes) else json.dumps(message).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                outer.streams += 1
                self.send_error(405)

            def log_message(self, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/mcp"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
