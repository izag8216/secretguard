"""SecretGuard CLI."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from secretguard.scanner import Finding, ScanResult, scan_files
from secretguard.utils import get_allowed_patterns, get_staged_diff, get_staged_files, load_allowlist


def print_finding(f: Finding) -> None:
    color = "red" if f.severity == "HIGH" else "yellow"
    click.secho(f"[{f.severity}] {f.kind} detected in {f.file}:{f.line_number}", fg=color)
    click.echo(f"  -> {f.line_content.strip()}")
    click.echo(f"  -> Value: {f.value}")


@click.group()
@click.version_option(version="0.1.0")
def main() -> None:
    """SecretGuard: Pre-commit secret scanner for API keys, tokens, and passwords."""
    pass


@main.command()
@click.option("--staged", is_flag=True, help="Scan staged files only")
@click.option("--strict", is_flag=True, help="Exit non-zero on any detection")
@click.option("--allowlist", type=click.Path(exists=True), help="Path to allowlist YAML")
@click.option("--min-entropy", type=float, default=4.5, help="Minimum entropy threshold")
def scan(staged: bool, strict: bool, allowlist: str | None, min_entropy: float) -> None:
    """Scan files for secrets."""
    allowlist_path = Path(allowlist) if allowlist else Path(".secretguard.yml")
    allowlist_data = load_allowlist(allowlist_path) if allowlist_path.exists() else {"version": 1, "rules": []}
    allowed = get_allowed_patterns(allowlist_data)

    if staged:
        files = get_staged_files()
        if not files:
            click.secho("No staged files found.", fg="yellow")
            sys.exit(0)
    else:
        click.secho("Error: --staged is required for safety. Use 'secretguard pre-commit' for hook mode.", fg="red")
        sys.exit(1)

    result = scan_files(files, allowed, min_entropy)

    if result.findings:
        click.secho(f"\n⚠️  SecretGuard detected {len(result.findings)} secret(s):\n", fg="red")
        for f in result.findings:
            print_finding(f)
        click.echo()
        if strict:
            click.secho("Strict mode: blocking commit.", fg="red")
            sys.exit(1)
        click.secho("Secrets detected. Review above or use --strict to block.", fg="yellow")
        sys.exit(1)
    else:
        click.secho("✅ No secrets detected.", fg="green")


@main.command()
@click.option("--allowlist", type=click.Path(exists=True), default=".secretguard.yml", help="Path to allowlist YAML")
def pre_commit(allowlist: str) -> None:
    """Run as pre-commit hook."""
    allowlist_path = Path(allowlist)
    allowlist_data = load_allowlist(allowlist_path) if allowlist_path.exists() else {"version": 1, "rules": []}
    allowed = get_allowed_patterns(allowlist_data)
    diff = get_staged_diff()
    if not diff:
        click.secho("No staged changes.", fg="green")
        sys.exit(0)
    files = get_staged_files()
    result = scan_files(files, allowed)
    if result.findings:
        click.secho(f"⚠️  SecretGuard: {len(result.findings)} secret(s) found:", fg="red")
        for f in result.findings:
            print_finding(f)
        sys.exit(1)
    click.secho("✅ No secrets detected.", fg="green")


@main.command()
@click.option("--branch", default="main", help="Branch to scan")
@click.option("--depth", type=int, default=100, help="Number of commits to scan")
def history(branch: str, depth: int) -> None:
    """Scan git history for secrets."""
    click.secho(f"Scanning {depth} commits on {branch}... (history scan not yet implemented)", fg="yellow")
    click.secho("Install pre-commit hook to prevent future leaks:", fg="yellow")
    click.echo("  secretguard pre-commit --allowlist .secretguard.yml")


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--test-patterns", is_flag=True, help="Test pattern detection")
def validate(path: str, test_patterns: bool) -> None:
    """Validate allowlist file."""
    allowlist_path = Path(path)
    data = load_allowlist(allowlist_path)
    click.secho(f"✅ Allowlist valid: {path}", fg="green")
    click.echo(f"  Version: {data.get('version', 1)}")
    rules = data.get("rules", [])
    click.echo(f"  Rules: {len(rules)}")
    if test_patterns:
        from secretguard.detectors import PATTERNS
        click.echo(f"\nAvailable patterns ({len(PATTERNS)}):")
        for name in sorted(PATTERNS.keys()):
            click.echo(f"  - {name}")


if __name__ == "__main__":
    main()
