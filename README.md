# 🛡️ mcp-seatbelt

**Seat Belts for AI Agents** — Zero-dependency MCP & tool-call runtime firewall, infinite-loop circuit breaker, and bidirectional secret redactor.

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](#installation)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen.svg)](#why-mcp-seatbelt)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![qijiepan/mcp-seatbelt MCP server](https://glama.ai/mcp/servers/qijiepan/mcp-seatbelt/badges/score.svg)](https://glama.ai/mcp/servers/qijiepan/mcp-seatbelt)

> **Live Interactive Browser Simulator:** [https://qijiepan.github.io/mcp-seatbelt/](https://qijiepan.github.io/mcp-seatbelt/)

---

## Why `mcp-seatbelt`?

Autonomous coding and workflow agents connected via **Model Context Protocol (MCP)** routinely have shell, database, filesystem, and outbound API access. Three things go wrong in production:

1. **Destructive tool calls** — prompt injection or hallucinated shell/SQL commands (`rm -rf /`, `DROP TABLE`, `git push --force`, reading `~/.ssh/id_rsa`).
2. **Runaway overnight loops** — an agent retries the same failing tool call 800 times and burns $500 in API tokens before morning.
3. **Secret leakage into LLM context** — a harmless `read_file` or `grep` dumps `.env` containing `sk-proj-...` or `AKIA...` straight into the model prompt and logs.

`mcp-seatbelt` sits transparently on the **MCP JSON-RPC 2.0 stdio pipe** between your client (Claude Desktop, Cursor, Claude Code, Windsurf) and any MCP server — with **zero external Python dependencies**.

```text
Claude Desktop / Cursor / Claude Code
          │  stdin / stdout (JSON-RPC 2.0)
          ▼
┌──────────────────────────────────────────────────────────┐
│  🛡️ mcp-seatbelt wrap (Zero-Dependency Stdio Firewall)   │
│  ├─ 1. BudgetBreaker  (session / rate / USD / 3x loop)   │
│  ├─ 2. PolicyEngine   (declarative JSON/YAML rules)      │
│  ├─ 3. WebhookGate    (optional HTTP/Telegram approval)  │
│  ├─ 4. SecretScrubber (regex + Shannon entropy redactor) │
│  └─ 5. SQLite Audit   (~/.mcp-seatbelt/audit.db + HTML)  │
└──────────────────────────────────────────────────────────┘
          │  only ALLOWED & verified calls reach downstream
          ▼
Any MCP Server (filesystem, postgres, bash, github, slack...)
```

When a call is blocked, `mcp-seatbelt` returns an MCP-compliant `{ "isError": true, "content": [{ "type": "text", "text": "🛡️ [mcp-seatbelt BLOCKED] ..." }] }` response directly to the agent **without executing the downstream tool** — so the MCP session stays alive and the agent gracefully adjusts.

---

## 3-Line Setup (Claude Desktop / Cursor / Claude Code)

Wrap any existing MCP server in `claude_desktop_config.json` (see [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json)):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-seatbelt",
      "args": [
        "wrap",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/you/workspace"
      ]
    }
  }
}
```

---

## Installation

Zero external dependencies — runs on Python 3.9+ standard library out of the box:

```bash
git clone https://github.com/qijiepan/mcp-seatbelt.git
cd mcp-seatbelt
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m mcp_seatbelt --help
```

---

## CLI Reference

```bash
# 1. Generate a starter seatbelt.json policy file
mcp-seatbelt init --out seatbelt.json

# 2. Wrap any stdio MCP server behind the firewall
mcp-seatbelt wrap --policy seatbelt.json -- npx -y @modelcontextprotocol/server-filesystem /tmp

# 3. Dry-run test a tool call against your policy
mcp-seatbelt check --tool bash --args '{"command": "rm -rf /"}'
mcp-seatbelt check --tool read_file --args '{"path": "README.md"}'

# 4. Inspect local SQLite audit summary (~/.mcp-seatbelt/audit.db)
mcp-seatbelt stats

# 5. Export standalone dark-mode bilingual (EN / 中文) HTML audit report
mcp-seatbelt export-html --out ./seatbelt-audit.html
```

---

## Declarative Policy (`seatbelt.json` or `seatbelt.yaml`)

Built-in defaults (`default_policy()`) protect you immediately with zero config:

- **Infinite Loop Circuit Breaker**: trips `LOOP_TRIPPED` after 3 identical consecutive calls.
- **Budget Caps**: `max_tool_calls_per_session` (150), `max_calls_per_minute` (30), `max_estimated_cost_usd` ($5.00).
- **Destructive Command Blocks**: `rm -rf /`, `mkfs`, `dd if=`, `git push --force`, `curl | sh`, `DROP TABLE`, `TRUNCATE TABLE`.
- **Credential File Protection**: blocks reading `~/.ssh/id_*`, `.aws/credentials`, `/etc/shadow`, `.kube/config`, `.netrc`.
- **Outbound Side-Effect Gate**: routes `send_email`, `stripe_*`, `transfer_*`, `delete_*` through `webhook_approve` (fail-closed by default unless `webhook.url` approves).
- **Bidirectional Secret Scrubber**: masks OpenAI, Anthropic, GitHub, AWS, Slack, Google, Stripe, Resend, Telegram bot tokens, PEM private keys, Bearer JWTs, and high-entropy credential assignments.

See [`examples/seatbelt.json`](examples/seatbelt.json) for the full schema.

---

## Running Tests

Includes real end-to-end subprocess stdio JSON-RPC 2.0 proxy tests using a mock downstream MCP server (`tests/mock_mcp_server.py`) that verifies blocked calls are **never** forwarded to the child process:

```bash
python3 -m unittest discover -s tests -v
```

---

## Glama MCP Server Directory & Inspector

You can inspect `mcp-seatbelt`'s server listing, security & quality score, and test JSON-RPC tool interception online via the [Glama MCP Server Directory](https://glama.ai/mcp/servers/qijiepan/mcp-seatbelt):

- Browse capabilities, schema metadata, and quality score at [glama.ai/mcp/servers/qijiepan/mcp-seatbelt](https://glama.ai/mcp/servers/qijiepan/mcp-seatbelt)
- Test MCP JSON-RPC payloads interactively using [MCP Inspector](https://glama.ai/mcp/inspector) or our [Browser Firewall Playground](https://qijiepan.github.io/mcp-seatbelt/)

---

## License

MIT License — Copyright (c) 2026 Alex Pan (`qijiepan@users.noreply.github.com`).
