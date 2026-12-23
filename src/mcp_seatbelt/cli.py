"""Command-line interface for mcp-seatbelt.

Commands:
  mcp-seatbelt init [--out seatbelt.json] [--force]
  mcp-seatbelt wrap [--policy seatbelt.json] [--db audit.db] -- <cmd...>
  mcp-seatbelt check --tool <name> --args '<json>' [--policy seatbelt.json]
  mcp-seatbelt stats [--db audit.db] [--json]
  mcp-seatbelt export-html --out ./seatbelt-audit.html [--db audit.db]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .audit import AuditLogger, export_audit_html
from .policy import PolicyEngine, default_policy, load_policy
from .proxy import MCPSeatbeltProxy
from .scrubber import SecretScrubber


def _cmd_init(args: argparse.Namespace) -> int:
    out_path = Path(args.out).expanduser()
    if out_path.exists() and not args.force:
        print(
            f"[mcp-seatbelt] Refusing to overwrite existing {out_path}. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1
    policy_dict = default_policy().to_dict()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(policy_dict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"🛡️  Wrote starter policy to {out_path}")
    return 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    downstream: List[str] = list(args.cmd)
    if downstream and downstream[0] == "--":
        downstream = downstream[1:]
    if not downstream:
        print(
            "[mcp-seatbelt] Missing downstream command. Example:\n"
            "  mcp-seatbelt wrap -- npx -y @modelcontextprotocol/server-filesystem /tmp",
            file=sys.stderr,
        )
        return 2

    policy = load_policy(args.policy)
    audit = AuditLogger(db_path=args.db)
    proxy = MCPSeatbeltProxy(policy=policy, audit=audit)
    return proxy.run_stdio(downstream)


def _cmd_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    engine = PolicyEngine(policy)
    scrubber = SecretScrubber()

    try:
        parsed_args = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError as exc:
        print(f"[mcp-seatbelt] Invalid JSON in --args: {exc}", file=sys.stderr)
        return 2

    decision = engine.evaluate(args.tool, parsed_args)
    scrubbed_args, redactions = scrubber.scrub_obj(parsed_args)

    result = {
        "tool": args.tool,
        "verdict": decision.verdict,
        "allowed": decision.allowed,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "secrets_detected_in_args": redactions,
        "scrubbed_args_preview": scrubbed_args,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if decision.allowed else 3


def _cmd_stats(args: argparse.Namespace) -> int:
    audit = AuditLogger(db_path=args.db)
    stats = audit.get_stats()
    if args.json:
        print(json.dumps(stats, indent=2, ensure_ascii=False))
        return 0

    print("🛡️  mcp-seatbelt Audit Summary")
    print(f"   Database:         {stats['db_path']}")
    print(f"   Total Events:     {stats['total_events']}")
    print(f"   Allowed:          {stats['allowed']}")
    print(f"   Blocked:          {stats['blocked']}")
    print(f"   Loop Tripped:     {stats['loop_tripped']}")
    print(
        f"   Redacted Events:  {stats['redacted_events']} "
        f"({stats['total_secrets_redacted']} secrets scrubbed)"
    )
    if stats["top_tools"]:
        print("   Top Tools:")
        for item in stats["top_tools"]:
            print(f"     - {item['tool']}: {item['count']}")
    return 0


def _cmd_export_html(args: argparse.Namespace) -> int:
    audit = AuditLogger(db_path=args.db)
    out = export_audit_html(audit, args.out, limit=args.limit)
    print(f"🛡️  Exported standalone bilingual audit report to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-seatbelt",
        description=(
            "Seat Belts for AI Agents — Zero-dependency MCP runtime firewall, "
            "infinite-loop circuit breaker & bidirectional secret redactor."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"mcp-seatbelt {__version__}"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Write a starter seatbelt.json policy file")
    p_init.add_argument(
        "--out", default="seatbelt.json", help="Output path (default: seatbelt.json)"
    )
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite if file already exists"
    )
    p_init.set_defaults(func=_cmd_init)

    p_wrap = sub.add_parser(
        "wrap",
        help="Wrap any stdio MCP server behind the mcp-seatbelt firewall",
    )
    p_wrap.add_argument(
        "--policy",
        default=None,
        help="Path to seatbelt.json or seatbelt.yaml (defaults to built-in preset)",
    )
    p_wrap.add_argument(
        "--db",
        default=None,
        help="Override SQLite audit DB path (default: ~/.mcp-seatbelt/audit.db)",
    )
    p_wrap.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command after `--`",
    )
    p_wrap.set_defaults(func=_cmd_wrap)

    p_check = sub.add_parser(
        "check", help="Dry-run test a tool call against a seatbelt policy"
    )
    p_check.add_argument("--tool", required=True, help="MCP tool name")
    p_check.add_argument(
        "--args", default="{}", help="JSON object of tool arguments"
    )
    p_check.add_argument(
        "--policy", default=None, help="Path to seatbelt.json or seatbelt.yaml"
    )
    p_check.set_defaults(func=_cmd_check)

    p_stats = sub.add_parser(
        "stats", help="Show summary of allowed, blocked, loop-tripped & redacted calls"
    )
    p_stats.add_argument("--db", default=None, help="Override SQLite audit DB path")
    p_stats.add_argument(
        "--json", action="store_true", help="Emit machine-readable JSON"
    )
    p_stats.set_defaults(func=_cmd_stats)

    p_html = sub.add_parser(
        "export-html",
        help="Export standalone dark-mode bilingual (EN/中文) HTML audit report",
    )
    p_html.add_argument(
        "--out",
        default="./seatbelt-audit.html",
        help="Output HTML path (default: ./seatbelt-audit.html)",
    )
    p_html.add_argument("--db", default=None, help="Override SQLite audit DB path")
    p_html.add_argument(
        "--limit", type=int, default=500, help="Max events to include (default: 500)"
    )
    p_html.set_defaults(func=_cmd_export_html)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
