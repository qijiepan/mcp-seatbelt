"""Real MCP JSON-RPC 2.0 Stdio Firewall Proxy.

Wraps any stdio MCP server (`mcp-seatbelt wrap -- <cmd> [args...]`):
- Transparently proxies line-delimited JSON-RPC 2.0 messages between client & server.
- Intercepts `method == "tools/call"` before execution:
  1. Budget & Infinite Loop Circuit Breaker (`BudgetBreaker`)
  2. Declarative Policy Rules (`PolicyEngine`)
  3. Optional HTTP / Telegram Webhook Human Approval Gate
- When blocked, returns an MCP-compliant `{result: {isError: true, content: [...]}}`
  response directly to the LLM without executing the downstream tool.
- Scrubs inbound `tools/call` responses (and optional outbound args) via `SecretScrubber`.
- Logs every event to local SQLite (`~/.mcp-seatbelt/audit.db`).
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, IO, List, Optional, Sequence, Tuple

from .audit import AuditLogger
from .policy import (
    BudgetBreaker,
    PolicyDecision,
    PolicyEngine,
    SeatbeltPolicy,
    default_policy,
)
from .scrubber import SecretScrubber


class MCPSeatbeltProxy:
    """Stdio JSON-RPC 2.0 firewall proxy for MCP servers."""

    def __init__(
        self,
        policy: Optional[SeatbeltPolicy] = None,
        audit: Optional[AuditLogger] = None,
        scrubber: Optional[SecretScrubber] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self.policy = policy or default_policy()
        self.audit = audit or AuditLogger()
        self.scrubber = scrubber or SecretScrubber()
        self.breaker = BudgetBreaker(self.policy.budget)
        self.engine = PolicyEngine(self.policy)
        self.session_id = session_id or uuid.uuid4().hex[:12]

        self._stdout_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending_tools: Dict[str, str] = {}

    @staticmethod
    def _id_key(msg_id: Any) -> str:
        return json.dumps(msg_id, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _make_blocked_response(
        req_id: Any, decision: PolicyDecision, tool_name: str
    ) -> Dict[str, Any]:
        text = (
            f"🛡️ [mcp-seatbelt BLOCKED] verdict={decision.verdict} "
            f"tool={tool_name} rule={decision.rule_id} — {decision.reason}"
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": text}],
            },
        }

    def _request_webhook_approval(
        self, tool_name: str, arguments: Any, decision: PolicyDecision
    ) -> Tuple[bool, str]:
        wh = self.policy.webhook
        if not wh.url:
            if wh.fail_open:
                return True, "No webhook URL configured (fail_open=true)"
            return (
                False,
                "Webhook approval required but webhook.url is not configured "
                "(fail-closed). Set webhook.url in seatbelt.json to enable remote approval.",
            )

        scrubbed_args, _ = self.scrubber.scrub_obj(arguments)
        payload = {
            "session_id": self.session_id,
            "tool": tool_name,
            "arguments": scrubbed_args,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "mcp-seatbelt/0.1"}
        headers.update(wh.headers)
        req = urllib.request.Request(wh.url, data=body, headers=headers, method="POST")

        try:
            with urllib.request.urlopen(req, timeout=wh.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                status = getattr(resp, "status", 200)
                if 200 <= status < 300:
                    try:
                        parsed = json.loads(raw)
                        if isinstance(parsed, dict) and "approved" in parsed:
                            approved = bool(parsed["approved"])
                            msg = str(parsed.get("reason") or ("Approved by webhook" if approved else "Denied by webhook"))
                            return approved, msg
                    except json.JSONDecodeError:
                        pass
                    return True, f"Approved by webhook (HTTP {status})"
                return False, f"Webhook returned HTTP {status}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if wh.fail_open:
                return True, f"Webhook unreachable ({exc}); allowed via fail_open=true"
            return False, f"Webhook approval failed ({exc}); blocked via fail-closed default"

    def inspect_request(
        self, message: Dict[str, Any]
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Inspect a client->server JSON-RPC message.

        Returns `(forward_message, immediate_response)`:
        - If allowed: `(message_to_forward, None)`
        - If blocked: `(None, synthetic_mcp_error_response)`
        """
        if message.get("method") != "tools/call":
            return message, None

        params = message.get("params") or {}
        if not isinstance(params, dict):
            return message, None

        tool_name = str(params.get("name") or "unknown_tool")
        arguments = params.get("arguments", {})
        req_id = message.get("id")

        # Always keep audit previews secret-free
        preview_obj, _ = self.scrubber.scrub_obj(arguments)
        args_preview = json.dumps(preview_obj, ensure_ascii=False, default=str)

        # 1. Budget & Infinite Loop Circuit Breaker
        breaker_decision = self.breaker.check_and_record(tool_name, arguments)
        if breaker_decision is not None:
            self.audit.log_event(
                session_id=self.session_id,
                direction="request",
                tool_name=tool_name,
                verdict=breaker_decision.verdict,
                rule_id=breaker_decision.rule_id,
                reason=breaker_decision.reason,
                args_preview=args_preview,
            )
            if self.policy.mode == "enforce" and req_id is not None:
                return None, self._make_blocked_response(
                    req_id, breaker_decision, tool_name
                )
            return message, None

        # 2. Ordered Policy Rules
        decision = self.engine.evaluate(tool_name, arguments)

        # 3. Optional Human Webhook Approval Gate
        if decision.verdict == "WEBHOOK_APPROVE":
            approved, wh_reason = self._request_webhook_approval(
                tool_name, arguments, decision
            )
            if approved:
                decision = PolicyDecision(
                    verdict="ALLOW",
                    allowed=True,
                    rule_id=decision.rule_id,
                    reason=wh_reason,
                    action="allow",
                )
            else:
                decision = PolicyDecision(
                    verdict="WEBHOOK_DENIED",
                    allowed=False,
                    rule_id=decision.rule_id,
                    reason=wh_reason,
                    action="deny",
                )

        if not decision.allowed:
            self.audit.log_event(
                session_id=self.session_id,
                direction="request",
                tool_name=tool_name,
                verdict=decision.verdict,
                rule_id=decision.rule_id,
                reason=decision.reason,
                args_preview=args_preview,
            )
            if self.policy.mode == "enforce" and req_id is not None:
                return None, self._make_blocked_response(req_id, decision, tool_name)
            return message, None

        # 4. Outbound argument scrubbing (optional or redact_only rule)
        outbound_redactions: Dict[str, int] = {}
        forward_msg = message
        if self.policy.scrub_outbound_args or decision.verdict == "REDACT_ONLY":
            scrubbed_args, outbound_redactions = self.scrubber.scrub_obj(arguments)
            forward_msg = dict(message)
            new_params = dict(params)
            new_params["arguments"] = scrubbed_args
            forward_msg["params"] = new_params

        self.audit.log_event(
            session_id=self.session_id,
            direction="request",
            tool_name=tool_name,
            verdict=decision.verdict,
            rule_id=decision.rule_id,
            reason=decision.reason,
            args_preview=args_preview,
            redactions=outbound_redactions,
        )

        if req_id is not None:
            with self._pending_lock:
                self._pending_tools[self._id_key(req_id)] = tool_name

        return forward_msg, None

    def inspect_response(self, message: Dict[str, Any]) -> Dict[str, Any]:
        """Inspect & scrub a server->client JSON-RPC response."""
        req_id = message.get("id")
        tool_name: Optional[str] = None
        if req_id is not None:
            with self._pending_lock:
                tool_name = self._pending_tools.pop(self._id_key(req_id), None)

        if not tool_name or not self.policy.scrub_inbound_results:
            return message

        if "result" not in message:
            return message

        scrubbed_result, redactions = self.scrubber.scrub_obj(message["result"])
        if redactions:
            self.audit.log_event(
                session_id=self.session_id,
                direction="response",
                tool_name=tool_name,
                verdict="REDACTED",
                rule_id="secret-scrubber",
                reason=f"Scrubbed {sum(redactions.values())} secret(s) from tool output before LLM context",
                args_preview=json.dumps(redactions, ensure_ascii=False),
                redactions=redactions,
            )
            cleaned = dict(message)
            cleaned["result"] = scrubbed_result
            return cleaned

        return message

    def _write_line(self, stream: IO[str], line: str) -> None:
        with self._stdout_lock:
            stream.write(line)
            if not line.endswith("\n"):
                stream.write("\n")
            stream.flush()

    def run_stdio(
        self,
        downstream_cmd: Sequence[str],
        upstream_in: Optional[IO[str]] = None,
        upstream_out: Optional[IO[str]] = None,
    ) -> int:
        """Spawn downstream MCP server and proxy JSON-RPC 2.0 over stdio."""
        if not downstream_cmd:
            raise ValueError("downstream_cmd must not be empty")

        in_stream = upstream_in or sys.stdin
        out_stream = upstream_out or sys.stdout

        proc = subprocess.Popen(
            list(downstream_cmd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def _pump_downstream_to_upstream() -> None:
            try:
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        msg = json.loads(stripped)
                    except json.JSONDecodeError:
                        self._write_line(out_stream, raw_line)
                        continue
                    if isinstance(msg, dict):
                        msg = self.inspect_response(msg)
                        self._write_line(
                            out_stream, json.dumps(msg, ensure_ascii=False)
                        )
                    else:
                        self._write_line(out_stream, raw_line)
            except BrokenPipeError:
                pass

        reader_thread = threading.Thread(
            target=_pump_downstream_to_upstream,
            name="mcp-seatbelt-downstream-reader",
            daemon=True,
        )
        reader_thread.start()

        try:
            for raw_line in in_stream:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
                    continue

                if isinstance(msg, dict):
                    forward_msg, blocked_resp = self.inspect_request(msg)
                    if blocked_resp is not None:
                        self._write_line(
                            out_stream, json.dumps(blocked_resp, ensure_ascii=False)
                        )
                    elif forward_msg is not None:
                        proc.stdin.write(
                            json.dumps(forward_msg, ensure_ascii=False) + "\n"
                        )
                        proc.stdin.flush()
                else:
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            exit_code = 0
            try:
                proc.stdin.close()
            except OSError:
                pass
            reader_thread.join(timeout=5.0)
            try:
                exit_code = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    exit_code = proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    exit_code = proc.wait()
        return exit_code
