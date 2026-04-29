"""SecretGuard: Pre-commit secret scanner for API keys, tokens, and passwords.

SecretGuard scans staged files and diffs for secrets using a multi-signal approach:
regex pattern matching, Shannon entropy analysis, and structural detection.
"""

from __future__ import annotations

from secretguard.scanner import Finding, ScanResult, scan_files

__all__ = ["Finding", "ScanResult", "scan_files"]
__version__ = "0.1.0"
