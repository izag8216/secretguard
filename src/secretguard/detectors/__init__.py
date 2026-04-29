"""SecretGuard detectors package."""

from __future__ import annotations

from secretguard.detectors.entropy_detector import EntropyMatch, scan_content as scan_entropy
from secretguard.detectors.regex_detector import SecretMatch, scan_content as scan_regex

__all__ = ["SecretMatch", "EntropyMatch", "scan_regex", "scan_entropy"]
