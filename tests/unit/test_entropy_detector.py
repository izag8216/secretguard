"""Tests for entropy detector."""

from __future__ import annotations

import pytest

from secretguard.detectors.entropy_detector import _shannon_entropy, scan_content


class TestEntropyDetector:
    def test_high_entropy_string_detected(self):
        content = 'SECRET_TOKEN = "xK4R9bG7hM5mN2dL3qT8vC6jF4eP9wA1"'
        matches = scan_content(content, min_entropy=4.0)
        assert len(matches) >= 1

    def test_low_entropy_string_not_detected(self):
        content = 'USERNAME = "admin"'
        matches = scan_content(content, min_entropy=4.5)
        assert len(matches) == 0

    def test_shannon_entropy_calculation(self):
        assert _shannon_entropy("aaaaaa") < _shannon_entropy("xK4R9b")
        assert _shannon_entropy("hello") < _shannon_entropy("@#\$%@#\$")

    def test_entropy_threshold(self):
        content = 'API_KEY = "abcdefgh123456789012345678901234"'
        matches = scan_content(content, min_entropy=3.5)
        assert len(matches) >= 1

    def test_min_length_filter(self):
        content = 'KEY = "xK4R9bG7hM5mN2dL3qT8vC6jF4"'
        matches = scan_content(content, min_entropy=3.0, min_length=30)
        assert len(matches) == 0

    def test_clean_code_no_entropy(self):
        content = '''
def calculate_sum(a, b):
    return a + b

result = calculate_sum(1, 2)
'''
        matches = scan_content(content, min_entropy=4.5)
        assert len(matches) == 0
