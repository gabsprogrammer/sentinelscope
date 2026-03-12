# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in SentinelScope itself, please report it responsibly:

1. **DO NOT** open a public GitHub issue
2. Email: security@sentinelscope.dev (or use GitHub Security Advisories)
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

We will acknowledge receipt within 48 hours and provide a timeline for the fix.

## Scope

This security policy covers the SentinelScope codebase itself, NOT the targets analyzed by the tool.

## Ethical Use

SentinelScope is designed **exclusively** for defensive security auditing of assets you own or are explicitly authorized to test. Any use of this tool against unauthorized targets is:

- A violation of the tool's terms of use
- Potentially illegal under computer fraud and abuse laws
- Not supported or endorsed by the maintainers

## Security Design Principles

SentinelScope follows these security principles:

- **No offensive capabilities**: The tool does not perform exploitation
- **Allowlist enforcement**: Remote analysis requires explicit domain authorization
- **Passive by default**: Remote scanning uses only passive, non-intrusive techniques
- **Rate limiting**: All remote requests are rate-limited by default
- **Consent logging**: All scan activities are logged with timestamps
- **No credential storage**: The tool never stores or handles target credentials
