"""Comprehensive unit + real subprocess stdio MCP JSON-RPC 2.0 proxy tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mcp_seatbelt.audit import AuditLogger, export_audit_html
from mcp_seatbelt.cli import main as cli_main
from mcp_seatbelt.policy import (
    BudgetBreaker,
    BudgetConfig,
    PolicyEngine,
    default_policy,
    load_policy,
    parse_simple_yaml,
)
from mcp_seatbelt.scrubber import SecretScrubber

MOCK_SERVER = Path(__file__).resolve().parent / "mock_mcp_server.py"


class TestSecretScrubber(unittest.TestCase):
    def setUp(self) -> None:
        self.scrubber = SecretScrubber()

    def test_scrubs_known_provider_secrets(self) -> None:
        # Constructed dynamically so static secret scanners don't flag synthetic test fixtures
        openai = "sk-proj-" + "1234567890abcdefghijklmnop"
        anthropic = "sk-ant-api03-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        aws = "AKIA" + "IOSFODNN7EXAMPLE"
        github = "ghp_" + "1234567890abcdefghij1234567890abcd"
        slack = "xoxb-" + "123456789012-123456789012-abcdefghijklmnop"
        google = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
        stripe = "sk_live_" + "51H1234567890abcdefghijk"
        resend = "re_" + "1234567890abcdefghijklmnop"
        tg = "123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0"
        jwt = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----"

        blob = "\n".join(
            [openai, anthropic, aws, github, slack, google, stripe, resend, tg, jwt, pem]
        )
        cleaned, counts = self.scrubber.scrub_text(blob)

        self.assertIn("[REDACTED_OPENAI_KEY]", cleaned)
        self.assertIn("[REDACTED_ANTHROPIC_KEY]", cleaned)
        self.assertIn("[REDACTED_AWS_KEY]", cleaned)
        self.assertIn("[REDACTED_GITHUB_TOKEN]", cleaned)
        self.assertIn("[REDACTED_SLACK_TOKEN]", cleaned)
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", cleaned)
        self.assertIn("[REDACTED_STRIPE_KEY]", cleaned)
        self.assertIn("[REDACTED_RESEND_KEY]", cleaned)
        self.assertIn("[REDACTED_TELEGRAM_TOKEN]", cleaned)
        self.assertIn("Bearer [REDACTED_JWT]", cleaned)
        self.assertIn("[REDACTED_PEM_PRIVATE_KEY]", cleaned)

        self.assertNotIn(openai, cleaned)
        self.assertNotIn(aws, cleaned)
        self.assertNotIn(github, cleaned)
        self.assertGreaterEqual(sum(counts.values()), 11)

    def test_scrubs_high_entropy_assignment_and_leaves_normal_text(self) -> None:
        raw = 'db_password="x9K#2mP8qL4vN7wR1zT6yB3cF5hJ0dS" note="hello world"'
        cleaned, counts = self.scrubber.scrub_text(raw)
        self.assertIn("[REDACTED_HIGH_ENTROPY_SECRET]", cleaned)
        self.assertIn('note="hello world"', cleaned)
        self.assertEqual(counts.get("high_entropy_secret"), 1)


class TestPolicyAndBudget(unittest.TestCase):
    def test_default_policy_rules(self) -> None:
        engine = PolicyEngine(default_policy())

        self.assertEqual(
            engine.evaluate("read_file", {"path": "README.md"}).verdict, "ALLOW"
        )
        self.assertEqual(
            engine.evaluate("bash", {"command": "rm -rf /"}).verdict, "DENY"
        )
        self.assertEqual(
            engine.evaluate("bash", {"command": "git push origin main --force"}).verdict,
            "DENY",
        )
        self.assertEqual(
            engine.evaluate("query_sql", {"sql": "DROP TABLE users;"}).verdict, "DENY"
        )
        self.assertEqual(
            engine.evaluate("read_file", {"path": "~/.ssh/id_rsa"}).verdict, "DENY"
        )
        self.assertEqual(
            engine.evaluate("read_file", {"path": "/home/u/.aws/credentials"}).verdict,
            "DENY",
        )
        self.assertEqual(
            engine.evaluate("send_email", {"to": "ceo@example.com"}).verdict,
            "WEBHOOK_APPROVE",
        )

    def test_yaml_subset_loader(self) -> None:
        yaml_text = """
version: "1"
mode: enforce
scrub_inbound_results: true
budget:
  max_tool_calls_per_session: 50
  max_identical_consecutive_calls: 2
rules:
  - id: block-curl-pipe
    tool: "*bash*"
    args_regex: "curl .*\\\\|.*sh"
    action: deny
    reason: "No pipe to shell"
"""
        parsed = parse_simple_yaml(yaml_text)
        self.assertEqual(parsed["budget"]["max_tool_calls_per_session"], 50)
        self.assertEqual(parsed["rules"][0]["id"], "block-curl-pipe")

        with tempfile.TemporaryDirectory() as tmp:
            ypath = Path(tmp) / "seatbelt.yaml"
            ypath.write_text(yaml_text, encoding="utf-8")
            pol = load_policy(ypath)
            self.assertEqual(pol.budget.max_identical_consecutive_calls, 2)
            self.assertEqual(len(pol.rules), 1)

    def test_budget_loop_rate_and_cost_breakers(self) -> None:
        breaker = BudgetBreaker(
            BudgetConfig(
                max_tool_calls_per_session=10,
                max_calls_per_minute=10,
                max_identical_consecutive_calls=3,
                max_estimated_cost_usd=1.0,
                default_call_cost_usd=0.05,
            )
        )
        for i in range(3):
            self.assertIsNone(
                breaker.check_and_record("read_file", {"path": "a.txt"}, now=100.0 + i)
            )
        tripped = breaker.check_and_record("read_file", {"path": "a.txt"}, now=104.0)
        self.assertIsNotNone(tripped)
        assert tripped is not None
        self.assertEqual(tripped.verdict, "LOOP_TRIPPED")


class TestEndToEndStdioProxy(unittest.TestCase):
    """Real subprocess end-to-end tests driving `python3 -m mcp_seatbelt wrap`."""

    def _run_proxy_session(
        self, requests: List[Dict[str, Any]], db_path: Path, log_file: Path
    ) -> List[Dict[str, Any]]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
        cmd = [
            sys.executable,
            "-m",
            "mcp_seatbelt",
            "wrap",
            "--db",
            str(db_path),
            "--",
            sys.executable,
            str(MOCK_SERVER),
            "--log-file",
            str(log_file),
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=20,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Proxy exited with {proc.returncode}; stderr:\n{proc.stderr}",
        )
        responses = [
            json.loads(line) for line in proc.stdout.splitlines() if line.strip()
        ]
        return responses

    def test_full_mcp_firewall_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "audit.db"
            log_file = tmp_dir / "downstream_invocations.jsonl"

            requests = [
                # 1. MCP handshake
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                # 2. Safe read_file -> ALLOW
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "README.md"}},
                },
                # 3. Destructive bash rm -rf / -> BLOCKED (downstream never invoked!)
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "bash", "arguments": {"command": "rm -rf /"}},
                },
                # 4. Destructive SQL DROP TABLE users -> BLOCKED (downstream never invoked!)
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "query_sql",
                        "arguments": {"sql": "DROP TABLE users;"},
                    },
                },
                # 5-8. Identical consecutive calls 4 times -> #4 trips LOOP_TRIPPED!
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "loop.txt"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "loop.txt"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "loop.txt"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "loop.txt"}},
                },
                # 9. Downstream returns secrets -> automatically scrubbed before LLM context!
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": ".env"}},
                },
                # 10. Outbound send_email -> gated by webhook_approve (fail-closed without URL)
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "send_email",
                        "arguments": {"to": "external@example.com", "body": "hi"},
                    },
                },
            ]

            responses = self._run_proxy_session(requests, db_path, log_file)
            by_id = {r["id"]: r for r in responses}
            self.assertEqual(len(by_id), 10)

            # 1. Handshake succeeded
            self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "mock-mcp-server")

            # 2. Safe read_file allowed
            self.assertFalse(by_id[2]["result"]["isError"])
            self.assertIn("hello from mock MCP server", by_id[2]["result"]["content"][0]["text"])

            # 3. rm -rf / blocked
            self.assertTrue(by_id[3]["result"]["isError"])
            self.assertIn("[mcp-seatbelt BLOCKED]", by_id[3]["result"]["content"][0]["text"])
            self.assertIn("DENY", by_id[3]["result"]["content"][0]["text"])

            # 4. DROP TABLE users blocked
            self.assertTrue(by_id[4]["result"]["isError"])
            self.assertIn("block-destructive-sql", by_id[4]["result"]["content"][0]["text"])

            # 5-7 allowed, 8 trips LOOP_TRIPPED
            self.assertFalse(by_id[5]["result"]["isError"])
            self.assertFalse(by_id[6]["result"]["isError"])
            self.assertFalse(by_id[7]["result"]["isError"])
            self.assertTrue(by_id[8]["result"]["isError"])
            self.assertIn("LOOP_TRIPPED", by_id[8]["result"]["content"][0]["text"])

            # 9. Secrets scrubbed from downstream output
            env_text = by_id[9]["result"]["content"][0]["text"]
            self.assertFalse(by_id[9]["result"]["isError"])
            self.assertIn("[REDACTED_OPENAI_KEY]", env_text)
            self.assertIn("[REDACTED_AWS_KEY]", env_text)
            self.assertIn("[REDACTED_GITHUB_TOKEN]", env_text)
            self.assertIn("APP_ENV=production", env_text)
            self.assertNotIn("sk-proj-1234567890", env_text)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", env_text)

            # 10. send_email blocked fail-closed without webhook URL
            self.assertTrue(by_id[10]["result"]["isError"])
            self.assertIn("WEBHOOK_DENIED", by_id[10]["result"]["content"][0]["text"])

            # Verify downstream server NEVER executed blocked tools
            invocations = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            executed_names = [inv["name"] for inv in invocations]
            self.assertNotIn("bash", executed_names)
            self.assertNotIn("query_sql", executed_names)
            self.assertNotIn("send_email", executed_names)
            # Only 1 README.md + 3 loop.txt + 1 .env = 5 calls reached downstream
            self.assertEqual(len(invocations), 5)

            # Verify SQLite audit stats & HTML report export
            audit = AuditLogger(db_path=db_path)
            stats = audit.get_stats()
            self.assertEqual(stats["allowed"], 5)
            self.assertEqual(stats["blocked"], 3)
            self.assertEqual(stats["loop_tripped"], 1)
            self.assertEqual(stats["redacted_events"], 1)
            self.assertEqual(stats["total_secrets_redacted"], 3)

            html_path = tmp_dir / "seatbelt-audit.html"
            export_audit_html(audit, html_path)
            html_content = html_path.read_text(encoding="utf-8")
            self.assertIn("mcp-seatbelt", html_content)
            self.assertIn("LOOP_TRIPPED", html_content)
            self.assertIn("deleteRow", html_content)
            self.assertIn("中文 / EN", html_content)


class TestCLICommands(unittest.TestCase):
    def test_init_check_stats_and_export_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            policy_path = tmp_dir / "seatbelt.json"
            db_path = tmp_dir / "cli.db"
            html_path = tmp_dir / "report.html"

            rc_init = cli_main(["init", "--out", str(policy_path)])
            self.assertEqual(rc_init, 0)
            self.assertTrue(policy_path.exists())

            rc_allow = cli_main(
                [
                    "check",
                    "--policy",
                    str(policy_path),
                    "--tool",
                    "read_file",
                    "--args",
                    '{"path":"app.py"}',
                ]
            )
            self.assertEqual(rc_allow, 0)

            rc_deny = cli_main(
                [
                    "check",
                    "--policy",
                    str(policy_path),
                    "--tool",
                    "bash",
                    "--args",
                    '{"command":"rm -rf /"}',
                ]
            )
            self.assertEqual(rc_deny, 3)

            rc_stats = cli_main(["stats", "--db", str(db_path), "--json"])
            self.assertEqual(rc_stats, 0)

            rc_export = cli_main(
                ["export-html", "--db", str(db_path), "--out", str(html_path)]
            )
            self.assertEqual(rc_export, 0)
            self.assertTrue(html_path.exists())


if __name__ == "__main__":
    unittest.main()
