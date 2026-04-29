"""Shannon entropy detector for high-entropy strings that may be secrets."""

from __future__ import annotations

import math
from typing import NamedTuple


class EntropyMatch(NamedTuple):
    value: str
    entropy: float
    line_number: int
    line_content: str


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq: dict[str, float] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0.0) + 1.0
    entropy = 0.0
    length = len(s)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def scan_content(content: str, min_entropy: float = 4.5, min_length: int = 20) -> list[EntropyMatch]:
    """Scan content for high-entropy strings.

    Args:
        content: File content to scan
        min_entropy: Minimum Shannon entropy bits (default 4.5)
        min_length: Minimum string length to consider

    Returns:
        List of EntropyMatch tuples
    """
    matches: list[EntropyMatch] = []
    lines = content.splitlines()
    for lineno, line in enumerate(lines, start=1):
        words = line.split()
        for word in words:
            clean = word.strip("\"'`,;[]{}()")
            if len(clean) >= min_length:
                ent = _shannon_entropy(clean)
                if ent >= min_entropy:
                    matches.append(
                        EntropyMatch(
                            value=clean[:12] + "...",
                            entropy=round(ent, 2),
                            line_number=lineno,
                            line_content=line,
                        )
                    )
    return matches
