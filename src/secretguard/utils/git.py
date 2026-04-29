"""Utility functions for SecretGuard."""

from __future__ import annotations

import subprocess
from typing import NamedTuple


class StagedFile(NamedTuple):
    path: str
    content: str


def get_staged_files() -> list[StagedFile]:
    """Get list of staged files from git."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=AM"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    files = []
    for path in result.stdout.strip().splitlines():
        if not path:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            files.append(StagedFile(path=path, content=content))
        except (OSError, IOError):
            continue
    return files


def get_staged_diff() -> str:
    """Get staged diff content."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached"],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""
