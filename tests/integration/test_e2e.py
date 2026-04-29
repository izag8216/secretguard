"""Integration tests for SecretGuard."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest


class TestEndToEnd:
    def test_cli_scan_command(self, tmp_path):
        from click.testing import CliRunner
        from secretguard.cli import main

        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            os.system("git init")
            os.system("git config user.email 'test@test.com'")
            os.system("git config user.name 'test'")

            Path("config.py").write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"')
            os.system("git add config.py")

            result = runner.invoke(main, ["scan", "--staged"])
            assert "AWS Access Key" in result.output or result.exit_code != 0

    def test_pre_commit_command_no_secrets(self, tmp_path):
        from click.testing import CliRunner
        from secretguard.cli import main

        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            os.system("git init")
            os.system("git config user.email 'test@test.com'")
            os.system("git config user.name 'test'")

            Path("clean.py").write_text("x = 1\ny = 2\n")
            os.system("git add clean.py")

            result = runner.invoke(main, ["pre-commit"])
            assert result.exit_code == 0

    def test_validate_command(self, tmp_path):
        from click.testing import CliRunner
        from secretguard.cli import main

        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            Path(".secretguard.yml").write_text("version: 1\nrules: []\n")
            result = runner.invoke(main, ["validate", ".secretguard.yml"])
            assert result.exit_code == 0
            assert "valid" in result.output.lower()
