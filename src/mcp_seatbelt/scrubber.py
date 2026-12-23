"""Bidirectional high-speed secret redactor (regex + Shannon entropy).

Zero external dependencies. Scrubs API keys, tokens, PEM private keys, JWTs,
and high-entropy credentials from both outbound tool arguments (optional) and
inbound tool outputs before they enter an LLM context window.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern, Tuple


@dataclass(frozen=True)
class SecretPattern:
    name: str
    replacement: str
    regex: Pattern[str]


# Ordered from most specific prefix to more generic patterns to avoid partial masks.
DEFAULT_PATTERNS: Tuple[SecretPattern, ...] = (
    SecretPattern(
        name="pem_private_key",
        replacement="[REDACTED_PEM_PRIVATE_KEY]",
        regex=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    SecretPattern(
        name="anthropic_key",
        replacement="[REDACTED_ANTHROPIC_KEY]",
        regex=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    SecretPattern(
        name="stripe_key",
        replacement="[REDACTED_STRIPE_KEY]",
        regex=re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
    ),
    SecretPattern(
        name="openai_key",
        replacement="[REDACTED_OPENAI_KEY]",
        regex=re.compile(
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}\b"
        ),
    ),
    SecretPattern(
        name="github_token",
        replacement="[REDACTED_GITHUB_TOKEN]",
        regex=re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        ),
    ),
    SecretPattern(
        name="aws_access_key",
        replacement="[REDACTED_AWS_KEY]",
        regex=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretPattern(
        name="slack_token",
        replacement="[REDACTED_SLACK_TOKEN]",
        regex=re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    ),
    SecretPattern(
        name="google_api_key",
        replacement="[REDACTED_GOOGLE_API_KEY]",
        regex=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    SecretPattern(
        name="resend_key",
        replacement="[REDACTED_RESEND_KEY]",
        regex=re.compile(r"\bre_[A-Za-z0-9_]{20,}\b"),
    ),
    SecretPattern(
        name="telegram_bot_token",
        replacement="[REDACTED_TELEGRAM_TOKEN]",
        regex=re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),
    ),
    SecretPattern(
        name="bearer_jwt",
        replacement="Bearer [REDACTED_JWT]",
        regex=re.compile(
            r"\bBearer\s+eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
    ),
    SecretPattern(
        name="jwt_token",
        replacement="[REDACTED_JWT]",
        regex=re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
    ),
)

# Contextual key=value / JSON "secret": "..." detector backed by Shannon entropy.
_CONTEXTUAL_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|private[_-]?key|db[_-]?password|password|passwd|token|secret)"
    r"[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9+/=_\-\.!@#$%^&*]{20,})([\"']?)"
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = float(len(value))
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _looks_like_high_entropy_secret(token: str, min_entropy: float) -> bool:
    if len(token) < 20:
        return False
    if token.startswith("[REDACTED_"):
        return False
    # Ignore obvious paths or URLs without credentials
    if "/" in token and token.startswith(("/", "./", "../", "http://", "https://")):
        return False
    # Require at least two character classes to reduce false positives on words
    classes = sum(
        [
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
            any(c in "+/=_-." for c in token),
        ]
    )
    if classes < 2:
        return False
    return shannon_entropy(token) >= min_entropy


class SecretScrubber:
    """Scrubs known secret formats and high-entropy credential assignments."""

    def __init__(
        self,
        patterns: Tuple[SecretPattern, ...] = DEFAULT_PATTERNS,
        enable_entropy_check: bool = True,
        entropy_threshold: float = 3.6,
    ) -> None:
        self.patterns = patterns
        self.enable_entropy_check = enable_entropy_check
        self.entropy_threshold = entropy_threshold

    def scrub_text(self, text: str) -> Tuple[str, Dict[str, int]]:
        """Return (scrubbed_text, {pattern_name: match_count})."""
        if not text:
            return text, {}

        redactions: Dict[str, int] = {}
        result = text

        for pat in self.patterns:
            result, count = pat.regex.subn(pat.replacement, result)
            if count:
                redactions[pat.name] = redactions.get(pat.name, 0) + count

        if self.enable_entropy_check:
            entropy_hits = 0

            def _replace_entropy(match: re.Match) -> str:
                nonlocal entropy_hits
                prefix, candidate, suffix = match.group(1), match.group(2), match.group(3)
                if _looks_like_high_entropy_secret(candidate, self.entropy_threshold):
                    entropy_hits += 1
                    return f"{prefix}[REDACTED_HIGH_ENTROPY_SECRET]{suffix}"
                return match.group(0)

            result = _CONTEXTUAL_ASSIGNMENT_RE.sub(_replace_entropy, result)
            if entropy_hits:
                redactions["high_entropy_secret"] = (
                    redactions.get("high_entropy_secret", 0) + entropy_hits
                )

        return result, redactions

    def scrub_obj(self, obj: Any) -> Tuple[Any, Dict[str, int]]:
        """Recursively scrub strings inside dicts, lists, and tuples."""
        totals: Dict[str, int] = {}

        def _merge(counts: Dict[str, int]) -> None:
            for k, v in counts.items():
                totals[k] = totals.get(k, 0) + v

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                cleaned, counts = self.scrub_text(node)
                if counts:
                    _merge(counts)
                return cleaned
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, tuple):
                return tuple(_walk(item) for item in node)
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            return node

        return _walk(obj), totals
