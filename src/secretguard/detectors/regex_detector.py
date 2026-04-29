"""Regex-based secret detector using 50+ patterns for common secret formats."""

from __future__ import annotations

import re
from typing import NamedTuple


class SecretMatch(NamedTuple):
    kind: str
    value: str
    line_number: int
    line_content: str
    span: tuple[int, int]


PATTERNS: dict[str, str] = {
    "AWS Access Key": r"(?i)AWS[_-]?(ACCESS[_-]?KEY[_-]?ID|KEY)[=:\s\"']+([A-Z0-9]{20})",
    "AWS Secret Key": r"(?i)AWS[_-]?(SECRET[_-]?(ACCESS[_-]?KEY)?)[=:\s\"']+([A-Za-z0-9/+=]{40})",
    "GitHub Token": r"(?i)(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}",
    "GitHub Fine-grained": r"(?i)github_pat_[A-Za-z0-9_]{22,}",
    "Stripe Publishable Key": r"pk_live_[A-Za-z0-9]{24,}",
    "Stripe Secret Key": r"sk_live_[A-Za-z0-9]{24,}",
    "Stripe Restricted Key": r"rk_live_[A-Za-z0-9]{24,}",
    "Stripe Webhook": r"whsec_[A-Za-z0-9]{32,}",
    "JWT Token": r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)[=:\s\"']+([A-Za-z0-9]{20,})",
    "Generic Secret": r"(?i)(secret|password|passwd|pwd)[=:\s\"']+([A-Za-z0-9!@#$%^&*()_=+-]{8,})",
    "Slack Token": r"xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[A-Za-z0-9]+",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
    "Discord Token": r"[MN][A-Za-z\d]{23,}\.[A-Za-z\d]{6}\.[A-Za-z\d_-]{27,}",
    "Discord Webhook": r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
    "Twitter API Key": r"(?i)twitter[_-]?(api[_-]?key)?[=:\s\"']+[A-Za-z0-9]{25,}",
    "Facebook Access Token": r"EAACEdEose0cBA[0-9A-Za-z]+",
    "Google API Key": r"AIza[0-9A-Za-z_-]{35,}",
    "Google OAuth": r"[0-9]+-[A-Za-z0-9_]{30,}\.apps\.googleusercontent\.com",
    "SendGrid API Key": r"SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{43,}",
    "Mailgun API Key": r"key-[0-9a-f]{32}",
    "Twilio Account SID": r"AC[a-zA-Z0-9]{32}",
    "Twilio Auth Token": r"[a-zA-Z0-9]{32}",
    "OpenAI API Key": r"sk-[A-Za-z0-9]{48,}",
    "Anthropic API Key": r"sk-ant-[A-Za-z0-9]{48,}",
    "NPM Token": r"npm_[A-Za-z0-9]{36,}",
    "PyPI Token": r"pypi-[A-Za-z0-9]{50,}",
    "Docker Hub Token": r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
    "Heroku API Key": r"[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "Private Key Header": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
    "PGP Private Key": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "Connection String": r"(?i)(mongodb|mysql|postgres|postgresql|redis|amqp|amqps):\/\/[^\s\"']+:[^\s\"']+@[^\s\"']+",
    "Basic Auth": r"(?i)Authorization[=:\s\"']+Basic\s+[A-Za-z0-9+/]+=*",
    "Bearer Token": r"(?i)Authorization[=:\s\"']+Bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
    "FTP Password": r"ftp[^\s]*:[^\s]*@[^\s]*",
    "S3 Bucket": r"(?i)s3://[a-zA-Z0-9._-]+(?::[0-9]+)?(?:\/[a-zA-Z0-9._/-]+)?",
    "IP Address + Port": r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{2,5}",
    "Database URL": r"(?i)(mysql|postgres|postgresql|mongodb|sqlite):\/\/[^\s]+",
    "Hotmail SMTP": r"(?i)smtp\.live\.com",
    "Gmail SMTP": r"(?i)smtp\.gmail\.com",
    "SSH Config": r"Host\s+[^\n]+\n\s+User[^\n]+\n\s+Password\s+[^\n]+",
    "XML Credential": r"<credential>[^<]+</credential>",
    "Env Variable Assignment": r"export\s+[A-Z_]+=(?:'|\")[^\"'=]+(?:'|\")",
    "Telegram Bot Token": r"[0-9]+:[A-Za-z0-9_-]{35,}",
    "Shopify Private App": r"shpat_[a-fA-F0-9]{32}",
    "Shopify Shared App": r"shpat_[a-fA-F0-9]{32}",
    "Square Access Token": r"sq0[a-z]{3}-[A-Za-z0-9_-]{22,}",
    "Square OAuth Secret": r"sq0csp-[A-Za-z0-9_-]{43,}",
    "Stripe Charge ID": r"ch_[a-zA-Z0-9]{24,}",
    "PayPal Access Token": r"[A-Za-z0-9_-]{42}",
    "Mailchimp API Key": r"[a-f0-9]{32}-us[0-9]{1,2}",
    "Zoom JWT": r"eyJhbGciOiJIUzI1NiJ9",
}


_COMPILED: dict[str, re.Pattern] = {k: re.compile(v) for k, v in PATTERNS.items()}


def scan_content(content: str, allowlist: frozenset[str] | None = None) -> list[SecretMatch]:
    """Scan content for regex-based secret matches.

    Args:
        content: File content to scan
        allowlist: Set of patterns to skip (e.g. "AWS Access Key")

    Returns:
        List of SecretMatch tuples
    """
    if allowlist is None:
        allowlist = frozenset()
    matches: list[SecretMatch] = []
    lines = content.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for name, pattern in _COMPILED.items():
            if name in allowlist:
                continue
            for m in pattern.finditer(line):
                matched_text = m.group(0)
                if len(matched_text) < 8:
                    continue
                matches.append(
                    SecretMatch(
                        kind=name,
                        value=matched_text[:8] + "...",
                        line_number=lineno,
                        line_content=line,
                        span=(m.start(), m.end()),
                    )
                )
    return matches
