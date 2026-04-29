"""Tests for regex detector."""

from __future__ import annotations

import pytest

from secretguard.detectors.regex_detector import PATTERNS, scan_content


class TestRegexDetector:
    def test_aws_access_key(self):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLEXXX"'
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "AWS Access Key" for m in matches)

    def test_github_token(self):
        content = "ghp_xK4R9bG7hM5mN2dL3qT8vC6jF4eP9wA1sD7fG2hJ0XXX"
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "GitHub Token" for m in matches)

    def test_jwt_token(self):
        content = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SFL"
        matches = scan_content(content)
        assert len(matches) >= 1

    def test_aws_secret_key(self):
        content = 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEYXXX"'
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "AWS Secret Key" for m in matches)

    def test_generic_api_key(self):
        content = 'MY_API_KEY = "ak_test_1234567890abcdefghij"'
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "Generic API Key" for m in matches)

    def test_connection_string(self):
        content = "mysql://user:password123@localhost:3306/db"
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "Connection String" for m in matches)

    def test_openai_api_key(self):
        content = 'OPENAI_API_KEY = "sk-prod-5dJ8K9mN2pL3qT8vC6jF4eP9wA1sD7fG2hJ4kL5XXX"'
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "OpenAI API Key" for m in matches)

    def test_allowlist_skips_pattern(self):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLEXXX"'
        matches = scan_content(content, allowlist=frozenset(["AWS Access Key"]))
        assert len(matches) == 0

    def test_no_false_positives_on_clean_code(self):
        content = '''
def hello():
    print("Hello, World!")
    return 42
'''
        matches = scan_content(content)
        assert len(matches) == 0

    def test_private_key_header(self):
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
        matches = scan_content(content)
        assert len(matches) >= 1
        assert any(m.kind == "Private Key Header" for m in matches)

    def test_pattern_count(self):
        assert len(PATTERNS) >= 50

    def test_all_patterns_compile(self):
        from secretguard.detectors.regex_detector import _COMPILED
        assert len(_COMPILED) == len(PATTERNS)
