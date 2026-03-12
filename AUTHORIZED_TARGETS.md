# Authorized Targets

## ⚠️ Important Notice

SentinelScope **ONLY** performs remote analysis on domains explicitly listed in the allowlist. This file documents the authorization process and requirements.

## What is the Allowlist?

The allowlist (`authorized_targets.txt`) contains domains that you own or have explicit written authorization to scan. SentinelScope will **refuse** to analyze any URL whose domain is not in this file.

## How to Add a Target

### Via CLI

```bash
sentinelscope allowlist add example.com
sentinelscope allowlist add app.mycompany.com
```

### Via Configuration File

Edit `authorized_targets.txt` in the project root:

```
# Authorized domains for SentinelScope analysis
# One domain per line. Lines starting with # are comments.
# Only add domains you OWN or have WRITTEN AUTHORIZATION to test.

example.com
app.mycompany.com
staging.mycompany.com
localhost
127.0.0.1
```

### Via API

```bash
curl -X POST http://localhost:8000/targets \
  -H "Content-Type: application/json" \
  -d '{"domain": "app.mycompany.com", "authorized": true, "notes": "Internal app - authorized by CTO"}'
```

## Authorization Requirements

Before adding a domain to the allowlist, ensure you have:

1. **Ownership**: You own the domain and its infrastructure, OR
2. **Written Authorization**: You have explicit, documented permission from the domain owner to perform passive security auditing
3. **Scope Agreement**: The authorized party understands the nature of passive analysis

## What SentinelScope Does (and Does NOT Do)

### ✅ Passive Analysis (What it DOES)
- Collect publicly visible HTTP headers
- Check security header configuration
- Identify technologies via passive fingerprinting
- Check cookie security flags
- Analyze publicly linked JavaScript bundles
- Detect AI/LLM usage indicators in public assets
- Identify exposed configuration files linked by the application

### ❌ Active Exploitation (What it does NOT do)
- No brute force attacks
- No credential testing
- No SQL injection
- No XSS exploitation
- No directory enumeration beyond public links
- No bypass attempts
- No destructive actions of any kind

## Legal Disclaimer

Unauthorized access to computer systems is illegal in most jurisdictions. Users of SentinelScope are solely responsible for ensuring they have proper authorization before analyzing any target. The software maintainers accept no liability for unauthorized use.
