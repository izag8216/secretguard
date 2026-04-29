# SecretGuard API Reference

## scan_files

Main scanning function.

```python
from secretguard import scan_files

result = scan_files(files, allowlist=None, min_entropy=4.5)
```

### Parameters

- `files`: List of file-like objects with `path` and `content` attributes
- `allowlist`: Optional frozenset of pattern names to skip
- `min_entropy`: Minimum Shannon entropy threshold (default 4.5)

### Returns

`ScanResult` with `files_scanned`, `secrets_found`, and `findings` list.

### Finding Fields

- `severity`: "HIGH" or "MEDIUM"
- `kind`: Pattern name (e.g., "AWS Access Key")
- `value`: Partial match value (truncated)
- `line_number`: Line where secret was found
- `line_content`: Full line content
- `file`: File path

## CLI Commands

### scan --staged --strict

Scan staged git files and exit non-zero if secrets found.

### pre-commit --allowlist

Run as pre-commit hook with allowlist support.

### validate

Validate allowlist YAML file and list available patterns.

### history

Scan git history (not yet implemented).
