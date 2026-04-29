"""YAML allowlist loader and validator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_allowlist(path: Path) -> dict[str, Any]:
    """Load allowlist from YAML file."""
    if not path.exists():
        return {"version": 1, "rules": []}
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {"version": 1, "rules": []}


def get_allowed_patterns(allowlist: dict[str, Any]) -> frozenset[str]:
    """Extract set of allowed pattern names from allowlist."""
    rules = allowlist.get("rules", [])
    allowed: list[str] = []
    for rule in rules:
        if rule.get("enabled", True):
            if "pattern" in rule:
                allowed.append(rule["pattern"])
    return frozenset(allowed)
