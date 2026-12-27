"""Detection rules and helpers for warden."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Pattern


@dataclass(frozen=True)
class Rule:
    """A single detection rule."""

    id: str
    name: str
    severity: str  # critical | high | medium
    pattern: Pattern[str]
    description: str
    secret_group: int = 0
    min_entropy: float = 0.0
    check_placeholder: bool = False
    generic: bool = False


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy of *data* in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_PLACEHOLDER_WORDS = (
    "example",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "your_",
    "your-",
    "dummy",
    "sample",
    "redacted",
    "insert_",
    "replace_",
    "notasecret",
    "not-a-secret",
    "fake",
    "todo",
    "fixme",
)

_PLACEHOLDER_EXACT = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "default",
    "none",
    "null",
    "true",
    "false",
    "undefined",
    "test",
    "demo",
    "root",
    "admin",
}


def is_placeholder(value: str) -> bool:
    """Return True when *value* looks like an example or template value."""
    v = value.strip().strip("'\"")
    low = v.lower()
    if len(low) < 8:
        return True
    if low in _PLACEHOLDER_EXACT:
        return True
    if any(word in low for word in _PLACEHOLDER_WORDS):
        return True
    if re.search(r"(.)\1{4,}", low):
        return True
    if re.fullmatch(r"[a-z_]+", low) and "_" in low:
        return True
    if re.fullmatch(r"[A-Z_]+", v) and len(set(v)) < 6:
        return True
    return False


RULES: tuple[Rule, ...] = (
    Rule(
        id="private-key",
        name="Private key block",
        severity="critical",
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
        description="PEM-encoded private key material",
    ),
    Rule(
        id="aws-access-key-id",
        name="AWS access key ID",
        severity="high",
        pattern=re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\b"),
        description="Amazon Web Services access key identifier",
    ),
    Rule(
        id="aws-secret-access-key",
        name="AWS secret access key",
        severity="critical",
        pattern=re.compile(
            r"(?i)aws[_-]?(?:secret[_-]?)?(?:access[_-]?)?key[^A-Za-z0-9\n]{0,8}['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        description="Amazon Web Services secret access key assigned in code or config",
        secret_group=1,
        min_entropy=3.5,
    ),
    Rule(
        id="github-token",
        name="GitHub token",
        severity="critical",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
        description="GitHub personal access token or OAuth token",
    ),
    Rule(
        id="github-fine-grained-token",
        name="GitHub fine-grained token",
        severity="critical",
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        description="GitHub fine-grained personal access token",
    ),
    Rule(
        id="gitlab-token",
        name="GitLab token",
        severity="critical",
        pattern=re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        description="GitLab personal access token",
    ),
    Rule(
        id="slack-token",
        name="Slack token",
        severity="critical",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        description="Slack OAuth or bot token",
    ),
    Rule(
        id="slack-webhook",
        name="Slack webhook URL",
        severity="high",
        pattern=re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
        description="Slack incoming webhook URL",
    ),
    Rule(
        id="stripe-secret-key",
        name="Stripe live secret key",
        severity="critical",
        pattern=re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        description="Stripe live secret or restricted key",
    ),
    Rule(
        id="stripe-webhook-secret",
        name="Stripe webhook secret",
        severity="high",
        pattern=re.compile(r"\bwhsec_[A-Za-z0-9]{20,}\b"),
        description="Stripe webhook signing secret",
    ),
    Rule(
        id="anthropic-api-key",
        name="Anthropic API key",
        severity="critical",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        description="Anthropic Claude API key",
    ),
    Rule(
        id="openai-api-key",
        name="OpenAI API key",
        severity="critical",
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
        description="OpenAI API key",
    ),
    Rule(
        id="google-api-key",
        name="Google API key",
        severity="high",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        description="Google Cloud / Firebase API key",
    ),
    Rule(
        id="sendgrid-api-key",
        name="SendGrid API key",
        severity="high",
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        description="SendGrid API key",
    ),
    Rule(
        id="npm-token",
        name="npm access token",
        severity="high",
        pattern=re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        description="npm registry access token",
    ),
    Rule(
        id="pypi-token",
        name="PyPI API token",
        severity="high",
        pattern=re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b"),
        description="PyPI upload token",
    ),
    Rule(
        id="twilio-api-key",
        name="Twilio API key",
        severity="medium",
        pattern=re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
        description="Twilio API key SID",
        min_entropy=3.0,
    ),
    Rule(
        id="telegram-bot-token",
        name="Telegram bot token",
        severity="high",
        pattern=re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        description="Telegram bot API token",
    ),
    Rule(
        id="discord-webhook",
        name="Discord webhook URL",
        severity="high",
        pattern=re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
        description="Discord webhook URL containing a token",
    ),
    Rule(
        id="vault-token",
        name="HashiCorp Vault token",
        severity="high",
        pattern=re.compile(r"\bhvs\.[A-Za-z0-9_-]{24,}\b"),
        description="HashiCorp Vault service token",
    ),
    Rule(
        id="database-url",
        name="Database URL with password",
        severity="critical",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|cockroachdb)://"
            r"[^:\s/@'\"]*:([^@\s/'\"]+)@[^\s'\"/]+"
        ),
        description="Connection string with embedded credentials",
        secret_group=1,
        check_placeholder=True,
    ),
    Rule(
        id="url-credentials",
        name="URL with embedded credentials",
        severity="high",
        pattern=re.compile(r"https?://[^:\s/@'\"]+:([^@\s/'\"]+)@[^\s'\"]+"),
        description="HTTP(S) URL containing a username and password",
        secret_group=1,
        check_placeholder=True,
    ),
    Rule(
        id="jwt",
        name="JSON Web Token",
        severity="medium",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        description="Hardcoded JSON Web Token",
    ),
    Rule(
        id="bearer-token",
        name="Bearer token",
        severity="medium",
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})"),
        description="Hardcoded Authorization: Bearer token",
        secret_group=1,
        min_entropy=3.0,
        generic=True,
    ),
    Rule(
        id="generic-secret",
        name="Hardcoded secret assignment",
        severity="medium",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret(?:[_-]?key)?|token|api[_-]?key|apikey|access[_-]?key|"
            r"auth[_-]?key|client[_-]?secret|private[_-]?key|signing[_-]?key|webhook[_-]?secret|credentials?)\b"
            r"['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9+/_.~\-]{12,})(?![A-Za-z0-9_])['\"]?(?!\s*\()"
        ),
        description="High-entropy value assigned to a secret-looking variable",
        secret_group=1,
        min_entropy=3.5,
        check_placeholder=True,
        generic=True,
    ),
)


def rule_by_id(rule_id: str) -> Rule | None:
    for rule in RULES:
        if rule.id == rule_id:
            return rule
    return None
