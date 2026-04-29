"""SecretGuard utils package."""

from __future__ import annotations

from secretguard.utils.allowlist import get_allowed_patterns, load_allowlist
from secretguard.utils.git import get_staged_diff, get_staged_files

__all__ = ["get_staged_files", "get_staged_diff", "load_allowlist", "get_allowed_patterns"]
