"""Declarative policy engine, JSON/YAML-subset loader, and budget/loop circuit breaker.

Zero external dependencies. Supports:
- JSON (`seatbelt.json`) and a clean YAML subset (`seatbelt.yaml` / `.yml`)
- Budget & Infinite Loop Circuit Breaker:
  * max_tool_calls_per_session
  * max_calls_per_minute
  * max_identical_consecutive_calls (kills runaway overnight loops!)
  * max_estimated_cost_usd
- Ordered rules matching tool glob/regex + args regex ->
  allow | deny | redact_only | webhook_approve
"""

from __future__ import annotations

import collections
import fnmatch
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple, Union


VALID_ACTIONS = frozenset({"allow", "deny", "redact_only", "webhook_approve"})


@dataclass
class BudgetConfig:
    max_tool_calls_per_session: int = 150
    max_calls_per_minute: int = 30
    max_identical_consecutive_calls: int = 3
    max_estimated_cost_usd: float = 5.0
    default_call_cost_usd: float = 0.01
    tool_costs_usd: Dict[str, float] = field(default_factory=dict)


@dataclass
class WebhookConfig:
    url: str = ""
    timeout_seconds: int = 30
    fail_open: bool = False
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class PolicyRule:
    id: str
    tool: str = "*"
    args_regex: str = ""
    action: str = "deny"
    reason: str = ""
    description: str = ""

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(
                f"Rule '{self.id}' has invalid action '{self.action}'. "
                f"Expected one of: {sorted(VALID_ACTIONS)}"
            )
        self._compiled_args: Optional[re.Pattern] = (
            re.compile(self.args_regex) if self.args_regex else None
        )

    def matches_tool(self, tool_name: str) -> bool:
        pattern = (self.tool or "*").strip()
        if pattern == "*":
            return True
        # Support pipe-delimited globs or explicit regex via `re:...`
        if pattern.startswith("re:"):
            return re.search(pattern[3:], tool_name) is not None
        for part in pattern.split("|"):
            part = part.strip()
            if not part:
                continue
            if fnmatch.fnmatchcase(tool_name.lower(), part.lower()):
                return True
        return False

    def matches(self, tool_name: str, args_serialized: str) -> bool:
        if not self.matches_tool(tool_name):
            return False
        if self._compiled_args is None:
            return True
        return self._compiled_args.search(args_serialized) is not None


@dataclass
class SeatbeltPolicy:
    version: str = "1"
    mode: str = "enforce"  # "enforce" | "audit"
    scrub_outbound_args: bool = False
    scrub_inbound_results: bool = True
    default_action: str = "allow"
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    webhook: WebhookConfig = field(default_factory=WebhookConfig)
    rules: List[PolicyRule] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "scrub_outbound_args": self.scrub_outbound_args,
            "scrub_inbound_results": self.scrub_inbound_results,
            "default_action": self.default_action,
            "webhook": {
                "url": self.webhook.url,
                "timeout_seconds": self.webhook.timeout_seconds,
                "fail_open": self.webhook.fail_open,
            },
            "budget": {
                "max_tool_calls_per_session": self.budget.max_tool_calls_per_session,
                "max_calls_per_minute": self.budget.max_calls_per_minute,
                "max_identical_consecutive_calls": self.budget.max_identical_consecutive_calls,
                "max_estimated_cost_usd": self.budget.max_estimated_cost_usd,
                "default_call_cost_usd": self.budget.default_call_cost_usd,
            },
            "rules": [
                {
                    "id": r.id,
                    "description": r.description,
                    "tool": r.tool,
                    "args_regex": r.args_regex,
                    "action": r.action,
                    "reason": r.reason,
                }
                for r in self.rules
            ],
        }


@dataclass
class PolicyDecision:
    verdict: str  # ALLOW | DENY | REDACT_ONLY | WEBHOOK_APPROVE | LOOP_TRIPPED | BUDGET_EXCEEDED
    allowed: bool
    rule_id: str = ""
    reason: str = ""
    action: str = "allow"


def default_policy() -> SeatbeltPolicy:
    """Sensible out-of-the-box security defaults for coding & autonomous agents."""
    return SeatbeltPolicy(
        version="1",
        mode="enforce",
        scrub_outbound_args=False,
        scrub_inbound_results=True,
        default_action="allow",
        budget=BudgetConfig(
            max_tool_calls_per_session=150,
            max_calls_per_minute=30,
            max_identical_consecutive_calls=3,
            max_estimated_cost_usd=5.0,
            default_call_cost_usd=0.01,
        ),
        webhook=WebhookConfig(url="", timeout_seconds=30, fail_open=False),
        rules=[
            PolicyRule(
                id="block-destructive-shell",
                description="Block destructive shell commands, disk wipes, force pushes, and pipe-to-shell RCE",
                tool="*bash*|*shell*|*exec*|*terminal*|*run_command*|*cmd*",
                args_regex=(
                    r"(?i)(rm\s+-[a-z]*r[a-z]*f[a-z]*\s+/|rm\s+-[a-z]*f[a-z]*r[a-z]*\s+/|"
                    r"\bmkfs(\.[a-z0-9]+)?\b|\bdd\s+if=|"
                    r"git\s+push\s+[^\n]*(--force|-f\b)|"
                    r"curl\s+[^\n|]*\|\s*(ba)?sh|wget\s+[^\n|]*\|\s*(ba)?sh|"
                    r":\(\)\{\s*:\|:\&\s*\};:)"
                ),
                action="deny",
                reason="Destructive shell command or remote code execution pattern detected",
            ),
            PolicyRule(
                id="block-destructive-sql",
                description="Block irreversible SQL schema/table destruction",
                tool="*sql*|*postgres*|*mysql*|*sqlite*|*db*|*query*|*bash*|*shell*",
                args_regex=(
                    r"(?i)\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|"
                    r"DELETE\s+FROM\s+[\w.\"`]+\s*(;|$))"
                ),
                action="deny",
                reason="Destructive SQL statement (DROP/TRUNCATE/unbounded DELETE) blocked",
            ),
            PolicyRule(
                id="block-sensitive-credentials",
                description="Block reading SSH private keys, AWS credentials, and system shadow files",
                tool="*read*|*file*|*cat*|*view*|*open*|*bash*|*shell*|*grep*|*search*",
                args_regex=(
                    r"(?i)(~?/?\.ssh/id_(rsa|ed25519|ecdsa|dsa)|\.aws/credentials|"
                    r"/etc/shadow|\.kube/config|\.netrc)"
                ),
                action="deny",
                reason="Access to high-sensitivity local credential file is blocked by policy",
            ),
            PolicyRule(
                id="gate-outbound-side-effects",
                description="Gate outbound side-effects (emails, payments, transfers, deletes)",
                tool="send_email|email_send|stripe_*|transfer_*|delete_*|drop_*|wire_*|payout_*",
                args_regex="",
                action="webhook_approve",
                reason="High-impact external side-effect requires explicit human approval",
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Lightweight YAML-subset parser (zero external dependencies)
# ---------------------------------------------------------------------------

def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        inner = val[1:-1]
        if val.startswith('"'):
            try:
                return json.loads(val)
            except Exception:
                return inner
        return inner
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Parse a clean YAML subset (mappings + list of mappings) into a dict."""
    lines: List[Tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def _parse_block(index: int, base_indent: int) -> Tuple[Any, int]:
        if index >= len(lines):
            return {}, index

        if lines[index][1].startswith("- "):
            items: List[Any] = []
            while index < len(lines):
                indent, content = lines[index]
                if indent < base_indent or not content.startswith("- "):
                    break
                rest = content[2:].strip()
                index += 1
                if ":" in rest and not rest.startswith(("'", '"')):
                    k, v = rest.split(":", 1)
                    item: Dict[str, Any] = {k.strip(): _parse_scalar(v)}
                    while index < len(lines) and lines[index][0] > indent:
                        c_indent, c_content = lines[index]
                        if ":" in c_content:
                            ck, cv = c_content.split(":", 1)
                            cv_s = cv.strip()
                            if cv_s == "":
                                index += 1
                                nested, index = _parse_block(index, c_indent + 1)
                                item[ck.strip()] = nested
                            else:
                                item[ck.strip()] = _parse_scalar(cv_s)
                                index += 1
                        else:
                            index += 1
                    items.append(item)
                else:
                    items.append(_parse_scalar(rest))
            return items, index

        mapping: Dict[str, Any] = {}
        while index < len(lines):
            indent, content = lines[index]
            if indent < base_indent:
                break
            if indent > base_indent:
                break
            if ":" not in content:
                index += 1
                continue
            key, val = content.split(":", 1)
            key = key.strip()
            val_s = val.strip()
            index += 1
            if val_s == "":
                if index < len(lines) and lines[index][0] > indent:
                    child, index = _parse_block(index, lines[index][0])
                    mapping[key] = child
                else:
                    mapping[key] = {}
            else:
                mapping[key] = _parse_scalar(val_s)
        return mapping, index

    parsed, _ = _parse_block(0, lines[0][0] if lines else 0)
    if not isinstance(parsed, dict):
        raise ValueError("Top-level YAML policy must be a mapping")
    return parsed


def policy_from_dict(data: Dict[str, Any]) -> SeatbeltPolicy:
    budget_raw = data.get("budget") or {}
    webhook_raw = data.get("webhook") or {}
    rules_raw = data.get("rules") or []

    budget = BudgetConfig(
        max_tool_calls_per_session=int(budget_raw.get("max_tool_calls_per_session", 150)),
        max_calls_per_minute=int(budget_raw.get("max_calls_per_minute", 30)),
        max_identical_consecutive_calls=int(
            budget_raw.get("max_identical_consecutive_calls", 3)
        ),
        max_estimated_cost_usd=float(budget_raw.get("max_estimated_cost_usd", 5.0)),
        default_call_cost_usd=float(budget_raw.get("default_call_cost_usd", 0.01)),
        tool_costs_usd={
            str(k): float(v) for k, v in (budget_raw.get("tool_costs_usd") or {}).items()
        },
    )

    webhook = WebhookConfig(
        url=str(webhook_raw.get("url", "") or ""),
        timeout_seconds=int(webhook_raw.get("timeout_seconds", 30)),
        fail_open=bool(webhook_raw.get("fail_open", False)),
        headers={
            str(k): str(v) for k, v in (webhook_raw.get("headers") or {}).items()
        },
    )

    rules: List[PolicyRule] = []
    for idx, r in enumerate(rules_raw):
        rules.append(
            PolicyRule(
                id=str(r.get("id") or f"rule-{idx + 1}"),
                tool=str(r.get("tool", "*")),
                args_regex=str(r.get("args_regex", "") or ""),
                action=str(r.get("action", "deny")),
                reason=str(r.get("reason", "") or ""),
                description=str(r.get("description", "") or ""),
            )
        )

    default_action = str(data.get("default_action", "allow"))
    if default_action not in VALID_ACTIONS:
        raise ValueError(f"Invalid default_action: {default_action}")

    return SeatbeltPolicy(
        version=str(data.get("version", "1")),
        mode=str(data.get("mode", "enforce")),
        scrub_outbound_args=bool(data.get("scrub_outbound_args", False)),
        scrub_inbound_results=bool(data.get("scrub_inbound_results", True)),
        default_action=default_action,
        budget=budget,
        webhook=webhook,
        rules=rules,
    )


def load_policy(path: Optional[Union[str, Path]] = None) -> SeatbeltPolicy:
    """Load policy from a JSON or YAML file, falling back to default_policy()."""
    if not path:
        return default_policy()
    p = Path(path).expanduser()
    text = p.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if p.suffix.lower() in (".yaml", ".yml") or not stripped.startswith("{"):
        data = parse_simple_yaml(text)
    else:
        data = json.loads(text)
    return policy_from_dict(data)


# ---------------------------------------------------------------------------
# Budget & Infinite Loop Circuit Breaker
# ---------------------------------------------------------------------------

class BudgetBreaker:
    """Tracks tool-call budgets, rate limits, and identical consecutive loops."""

    def __init__(self, config: BudgetConfig) -> None:
        self.config = config
        self.session_calls: int = 0
        self.estimated_cost_usd: float = 0.0
        self._call_timestamps: Deque[float] = collections.deque()
        self._last_signature: Optional[str] = None
        self._consecutive_identical: int = 0

    @staticmethod
    def _fingerprint(tool_name: str, arguments: Any) -> str:
        canonical = json.dumps(
            {"tool": tool_name, "args": arguments},
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def check_and_record(
        self, tool_name: str, arguments: Any, now: Optional[float] = None
    ) -> Optional[PolicyDecision]:
        """Return a blocking PolicyDecision if a circuit breaker trips, else None."""
        ts = time.monotonic() if now is None else now
        sig = self._fingerprint(tool_name, arguments)

        # 1. Infinite Loop Circuit Breaker (identical consecutive tool calls)
        if sig == self._last_signature:
            self._consecutive_identical += 1
        else:
            self._last_signature = sig
            self._consecutive_identical = 1

        max_loop = self.config.max_identical_consecutive_calls
        if max_loop > 0 and self._consecutive_identical > max_loop:
            return PolicyDecision(
                verdict="LOOP_TRIPPED",
                allowed=False,
                rule_id="budget-infinite-loop-breaker",
                action="deny",
                reason=(
                    f"Infinite loop circuit breaker tripped: '{tool_name}' called "
                    f"{self._consecutive_identical} consecutive times with identical arguments "
                    f"(limit: {max_loop})."
                ),
            )

        # 2. Session total call budget
        if (
            self.config.max_tool_calls_per_session > 0
            and self.session_calls >= self.config.max_tool_calls_per_session
        ):
            return PolicyDecision(
                verdict="BUDGET_EXCEEDED",
                allowed=False,
                rule_id="budget-session-cap",
                action="deny",
                reason=(
                    f"Session tool-call budget exceeded "
                    f"({self.session_calls}/{self.config.max_tool_calls_per_session} calls)."
                ),
            )

        # 3. Sliding 60-second rate limit
        cutoff = ts - 60.0
        while self._call_timestamps and self._call_timestamps[0] < cutoff:
            self._call_timestamps.popleft()
        if (
            self.config.max_calls_per_minute > 0
            and len(self._call_timestamps) >= self.config.max_calls_per_minute
        ):
            return PolicyDecision(
                verdict="BUDGET_EXCEEDED",
                allowed=False,
                rule_id="budget-rate-limit",
                action="deny",
                reason=(
                    f"Rate limit exceeded: {len(self._call_timestamps)} calls in the last 60s "
                    f"(limit: {self.config.max_calls_per_minute}/min)."
                ),
            )

        # 4. Estimated USD cost cap
        call_cost = self.config.tool_costs_usd.get(
            tool_name, self.config.default_call_cost_usd
        )
        if (
            self.config.max_estimated_cost_usd > 0
            and (self.estimated_cost_usd + call_cost) > self.config.max_estimated_cost_usd
        ):
            return PolicyDecision(
                verdict="BUDGET_EXCEEDED",
                allowed=False,
                rule_id="budget-cost-cap",
                action="deny",
                reason=(
                    f"Estimated session cost cap exceeded "
                    f"(${self.estimated_cost_usd + call_cost:.2f} > "
                    f"${self.config.max_estimated_cost_usd:.2f})."
                ),
            )

        # Record accepted call
        self.session_calls += 1
        self.estimated_cost_usd += call_cost
        self._call_timestamps.append(ts)
        return None


# ---------------------------------------------------------------------------
# Policy Evaluator
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Evaluates ordered rules against an incoming MCP tools/call invocation."""

    def __init__(self, policy: SeatbeltPolicy) -> None:
        self.policy = policy

    def evaluate(self, tool_name: str, arguments: Any) -> PolicyDecision:
        if isinstance(arguments, str):
            args_serialized = arguments
        else:
            args_serialized = json.dumps(arguments or {}, ensure_ascii=False, default=str)

        for rule in self.policy.rules:
            if rule.matches(tool_name, args_serialized):
                return self._decision_from_action(
                    action=rule.action,
                    rule_id=rule.id,
                    reason=rule.reason or rule.description or f"Matched rule '{rule.id}'",
                )

        return self._decision_from_action(
            action=self.policy.default_action,
            rule_id="default-policy",
            reason=f"No explicit rule matched; applied default_action='{self.policy.default_action}'",
        )

    @staticmethod
    def _decision_from_action(action: str, rule_id: str, reason: str) -> PolicyDecision:
        if action == "allow":
            return PolicyDecision(
                verdict="ALLOW", allowed=True, rule_id=rule_id, reason=reason, action=action
            )
        if action == "redact_only":
            return PolicyDecision(
                verdict="REDACT_ONLY",
                allowed=True,
                rule_id=rule_id,
                reason=reason,
                action=action,
            )
        if action == "webhook_approve":
            return PolicyDecision(
                verdict="WEBHOOK_APPROVE",
                allowed=False,
                rule_id=rule_id,
                reason=reason,
                action=action,
            )
        return PolicyDecision(
            verdict="DENY", allowed=False, rule_id=rule_id, reason=reason, action="deny"
        )
