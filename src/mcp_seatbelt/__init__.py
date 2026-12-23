"""mcp-seatbelt: Seat Belts for AI Agents.

Zero-dependency MCP & tool-call runtime firewall, infinite-loop circuit breaker,
and bidirectional secret redactor.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import AuditLogger, export_audit_html
from .policy import (
    BudgetBreaker,
    BudgetConfig,
    PolicyDecision,
    PolicyEngine,
    PolicyRule,
    SeatbeltPolicy,
    WebhookConfig,
    default_policy,
    load_policy,
)
from .proxy import MCPSeatbeltProxy
from .scrubber import SecretScrubber, shannon_entropy

__all__ = [
    "__version__",
    "AuditLogger",
    "BudgetBreaker",
    "BudgetConfig",
    "MCPSeatbeltProxy",
    "PolicyDecision",
    "PolicyEngine",
    "PolicyRule",
    "SeatbeltPolicy",
    "SecretScrubber",
    "WebhookConfig",
    "default_policy",
    "export_audit_html",
    "load_policy",
    "shannon_entropy",
]
