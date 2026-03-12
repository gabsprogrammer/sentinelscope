# Contributing to SentinelScope

Thank you for your interest in contributing to SentinelScope! This document provides guidelines for contributing to the project.

## Code of Conduct

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## How to Contribute

### Reporting Issues

- Use GitHub Issues to report bugs or suggest features
- Include steps to reproduce for bug reports
- Tag issues with appropriate labels

### Pull Requests

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes following our coding standards
4. Add tests for new functionality
5. Ensure all tests pass: `make test`
6. Run linting: `make lint`
7. Commit with clear messages: `git commit -m "feat: add new SAST rule for X"`
8. Push and create a Pull Request

### Commit Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` New features
- `fix:` Bug fixes
- `docs:` Documentation changes
- `test:` Adding or modifying tests
- `refactor:` Code refactoring
- `ci:` CI/CD changes
- `chore:` Maintenance tasks

### Development Setup

```bash
# Clone the repository
git clone https://github.com/your-username/SentinelScope.git
cd SentinelScope

# Install Python dependencies
pip install -e ".[dev]"

# Install frontend dependencies
cd apps/web && npm install && cd ../..

# Copy environment config
cp .env.example .env

# Run tests
make test

# Start development servers
make dev
```

### Coding Standards

- **Python**: Follow PEP 8, use type hints, run `ruff` for linting
- **TypeScript**: Follow ESLint configuration, use strict TypeScript
- **Tests**: All new features must include tests
- **Documentation**: Update docs for user-facing changes

## ⚠️ Security Rules for Contributors

**CRITICAL**: SentinelScope is a **defensive** tool. Contributions must NOT:

- Add offensive exploitation capabilities
- Include brute force or fuzzing modules
- Add bypass or evasion techniques
- Include active vulnerability exploitation (SQLi, XSS, RCE, etc.)
- Add destructive enumeration capabilities
- Include stealth or anti-detection features

All remote analysis MUST be passive and respect the allowlist system.

## Questions?

Open a Discussion on GitHub or reach out to the maintainers.
