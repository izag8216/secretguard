# SecretGuard

<p align="center">
  <a href="https://github.com/izag8216/secretguard">
    <img src="header.svg" alt="SecretGuard" width="600" style="border-radius:12px;border:2px solid #00ff88;">
  </a>
</p>

<p align="center">
  <strong>Pre-commit Secret Scanner for API Keys, Tokens & Passwords</strong><br>
  <sub>Detect secrets before they reach git history</sub>
</p>

<p align="center">
  <a href="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
    <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  </a>
  <a href="https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge">
    <img src="https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge" alt="License">
  </a>
  <a href="https://img.shields.io/badge/version-0.1.0-00ff88?style=for-the-badge">
    <img src="https://img.shields.io/badge/version-0.1.0-00ff88?style=for-the-badge" alt="Version">
  </a>
  <a href="https://github.com/izag8216/secretguard/actions">
    <img src="https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?style=for-the-badge&logo=github-actions&logoColor=white" alt="CI">
  </a>
</p>

---

## Features

- **Multi-Signal Detection**: Regex patterns (50+ secret formats) + Shannon entropy analysis + structural detection
- **Pre-commit Hook**: Block secrets before they reach git history
- **Allowlist Support**: Mark known-safe patterns to reduce false positives
- **Clear Remediation**: Human-readable output with file, line, and remediation guidance
- **Python Native**: No external binary required, pure Python implementation

## Supported Secret Types

AWS keys, GitHub tokens (classic + fine-grained), Stripe keys, JWT tokens, OpenAI/Anthropic API keys, Slack/Discord tokens, SMTP credentials, private keys (RSA/EC/SSH), database connection strings, and 40+ more.

## Installation

### via pip

```bash
pip install secretguard
```

### via Homebrew

```bash
brew tap izag8216/tap
brew install secretguard
```

### via curl (latest)

```bash
curl -fsSL https://raw.githubusercontent.com/izag8216/secretguard/main/install.sh | bash
```

## Quick Start

### Scan staged files

```bash
secretguard scan --staged --strict
```

### Set up pre-commit hook

```bash
secretguard pre-commit --allowlist .secretguard.yml
```

### Validate allowlist

```bash
secretguard validate .secretguard.yml --test-patterns
```

## Usage

```
secretguard scan --staged --strict
secretguard pre-commit --allowlist .secretguard.yml
secretguard history --branch main --depth 100
secretguard validate .secretguard.yml --test-patterns
```

## Configuration

Create `.secretguard.yml` in your repository root:

```yaml
version: 1
rules:
  - pattern: "AWS Access Key"
    enabled: true
    comment: "Dev bucket only"
  - pattern: "GitHub Token"
    enabled: true
```

## License

MIT License - see [LICENSE](LICENSE)
