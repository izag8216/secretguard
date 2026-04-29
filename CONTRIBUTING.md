# Contributing to SecretGuard

## Development Setup

```bash
# Clone the repository
git clone https://github.com/izag8216/secretguard
cd secretguard

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install dev dependencies
pip install -e ".[dev]"

# Install pre-commit hooks
pre-commit install
```

## Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=secretguard --cov-report=term-missing

# Run specific test file
pytest tests/unit/test_regex_detector.py -v
```

## Code Style

- Follow PEP 8
- Use `ruff` for linting: `ruff check .`
- Format code: `ruff format .`

## Commit Convention

```
feat: add new secret pattern
fix: resolve entropy false positive
docs: update README
test: add tests for detector
refactor: clean up scanner module
```

## Submitting Changes

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request
