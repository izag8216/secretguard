"""Core scanner engine combining all detectors."""

from __future__ import annotations

from dataclasses import dataclass, field

from secretguard.detectors.entropy_detector import EntropyMatch
from secretguard.detectors.regex_detector import SecretMatch


@dataclass
class Finding:
    severity: str
    kind: str
    value: str
    line_number: int
    line_content: str
    file: str = ""


@dataclass
class ScanResult:
    files_scanned: int = 0
    secrets_found: int = 0
    findings: list[Finding] = field(default_factory=list)


def scan_files(
    files: list,
    allowlist: frozenset | None = None,
    min_entropy: float = 4.5,
) -> ScanResult:
    """Scan files for secrets using all detectors."""
    from secretguard.detectors import scan_entropy, scan_regex

    result = ScanResult()
    for f in files:
        path = getattr(f, "path", str(f))
        content = getattr(f, "content", str(f))
        if not isinstance(content, str):
            content = str(content)
        result.files_scanned += 1
        regex_matches = scan_regex(content, allowlist)
        for m in regex_matches:
            result.secrets_found += 1
            result.findings.append(
                Finding(
                    severity="HIGH",
                    kind=m.kind,
                    value=m.value,
                    line_number=m.line_number,
                    line_content=m.line_content,
                    file=path,
                )
            )
        entropy_matches = scan_entropy(content, min_entropy)
        for m in entropy_matches:
            result.secrets_found += 1
            result.findings.append(
                Finding(
                    severity="MEDIUM",
                    kind="HIGH_ENTROPY",
                    value=m.value,
                    line_number=m.line_number,
                    line_content=m.line_content,
                    file=path,
                )
            )
    return result
