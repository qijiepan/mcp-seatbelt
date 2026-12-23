"""Mock downstream MCP JSON-RPC 2.0 stdio server for real end-to-end proxy tests.

Records every executed `tools/call` into `--log-file` so tests can verify that
blocked requests were NEVER forwarded to the downstream process.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional


def _record_invocation(log_file: Optional[Path], name: str, arguments: Any) -> None:
    if log_file is None:
        return
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"name": name, "arguments": arguments}) + "\n")


def _handle_tool_call(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name == "read_file":
        path = str(arguments.get("path", ""))
        if path.endswith(".env") or "secrets" in path:
            text = (
                "OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop\n"
                "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
                "GITHUB_TOKEN=ghp_1234567890abcdefghij1234567890abcd\n"
                "APP_ENV=production\n"
            )
        else:
            text = f"Contents of {path}: hello from mock MCP server"
        return {"isError": False, "content": [{"type": "text", "text": text}]}

    if name == "bash":
        cmd = str(arguments.get("command", ""))
        return {
            "isError": False,
            "content": [{"type": "text", "text": f"EXECUTED: {cmd}"}],
        }

    if name == "query_sql":
        sql = str(arguments.get("sql", ""))
        return {
            "isError": False,
            "content": [{"type": "text", "text": f"SQL_OK: {sql}"}],
        }

    if name == "send_email":
        to = str(arguments.get("to", ""))
        return {
            "isError": False,
            "content": [{"type": "text", "text": f"EMAIL_SENT_TO: {to}"}],
        }

    return {
        "isError": False,
        "content": [
            {
                "type": "text",
                "text": f"TOOL_OK:{name}:{json.dumps(arguments, sort_keys=True)}",
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-file", default=None)
    args = parser.parse_args()
    log_path = Path(args.log_file) if args.log_file else None

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "mock-mcp-server", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": "read_file", "description": "Read a file"},
                        {"name": "bash", "description": "Execute a shell command"},
                        {"name": "query_sql", "description": "Run SQL query"},
                        {"name": "send_email", "description": "Send outbound email"},
                    ]
                },
            }
        elif method == "tools/call":
            params = req.get("params") or {}
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            _record_invocation(log_path, name, arguments)
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _handle_tool_call(name, arguments),
            }
        elif req_id is not None:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"ok": True},
            }
        else:
            continue

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
