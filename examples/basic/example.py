# Minimal example for SecretGuard

import subprocess
from secretguard import scan_files
from secretguard.utils import get_staged_files, load_allowlist, get_allowed_patterns

# Check staged files
files = get_staged_files()
if not files:
    print("No staged files")
    exit(0)

# Load allowlist
allowlist_data = load_allowlist(".secretguard.yml")
allowed = get_allowed_patterns(allowlist_data)

# Scan
result = scan_files(files, allowlist=allowed)

if result.findings:
    print(f"Found {len(result.findings)} secret(s):")
    for f in result.findings:
        print(f"  [{f.severity}] {f.kind} in {f.file}:{f.line_number}")
else:
    print("No secrets detected")
