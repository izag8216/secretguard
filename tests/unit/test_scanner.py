"""Tests for scanner module."""

from __future__ import annotations

import pytest

from secretguard.scanner import Finding, ScanResult, scan_files


class FakeFile:
    def __init__(self, path: str, content: str):
        self.path = path
        self.content = content


class TestScanner:
    def test_scan_files_finds_regex_secrets(self):
        files = [
            FakeFile("config.py", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
        ]
        result = scan_files(files)
        assert result.files_scanned == 1
        assert result.secrets_found >= 1
        assert any(f.kind == "AWS Access Key" for f in result.findings)

    def test_scan_files_counts_multiple(self):
        files = [
            FakeFile("config.py", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
            FakeFile("keys.py", "ghp_xK4R9bG7hM5mN2dL3qT8vC6jF4eP9wA1sD7fG2hJ0"),
        ]
        result = scan_files(files)
        assert result.files_scanned == 2
        assert result.secrets_found >= 2

    def test_scan_files_returns_scan_result(self):
        files = [FakeFile("clean.py", "x = 1")]
        result = scan_files(files)
        assert isinstance(result, ScanResult)
        assert result.files_scanned == 1
        assert result.secrets_found == 0
        assert len(result.findings) == 0

    def test_scan_files_allowlist(self):
        files = [
            FakeFile("config.py", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
        ]
        result = scan_files(files, allowlist=frozenset(["AWS Access Key"]))
        assert result.secrets_found == 0

    def test_findings_have_required_fields(self):
        files = [
            FakeFile("config.py", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
        ]
        result = scan_files(files)
        for f in result.findings:
            assert isinstance(f, Finding)
            assert f.severity in ("HIGH", "MEDIUM")
            assert f.kind
            assert f.value
            assert f.line_number > 0
