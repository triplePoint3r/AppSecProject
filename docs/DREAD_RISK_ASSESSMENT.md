# DREAD Risk Assessment - SecureBank

This document scores key threats using the DREAD model (0-10 scale per factor) and provides a ranked risk view.

## DREAD Scale
- **D (Damage)**: Impact if the threat is exploited.
- **R (Reproducibility)**: How reliably the attack can be repeated.
- **E (Exploitability)**: Effort and skill required.
- **A (Affected Users)**: Portion of users affected.
- **Dsc (Discoverability)**: How easy it is to find the flaw.

## Risk Table

| Threat | D | R | E | A | Dsc | Avg | Notes / Mitigation Ideas |
|---|---:|---:|---:|---:|---:|---:|---|
| Token theft via XSS (sessionStorage) | 8 | 7 | 6 | 7 | 7 | 7.0 | Enforce CSP, avoid unsafe HTML, reduce token exposure, prefer HttpOnly cookies for refresh tokens. |
| Misconfigured production (DEBUG or weak secrets) | 9 | 6 | 6 | 8 | 7 | 7.2 | Force `DEBUG=False`, rotate secrets, use strong JWT/AES keys. |
| Missing/weak role checks on admin routes | 8 | 6 | 5 | 7 | 6 | 6.4 | Apply `require_role` everywhere and add tests for access control. |
| Insecure transport (HTTP or mixed content) | 8 | 6 | 5 | 7 | 7 | 6.6 | Enforce HTTPS, set secure cookies, HSTS in production. |
| Brute-force login beyond limits | 7 | 7 | 6 | 6 | 7 | 6.6 | Tighten rate limits, lockout windows, and monitoring alerts. |
| Sensitive data exposure via API/logs | 7 | 6 | 5 | 6 | 6 | 6.0 | Minimize responses, mask logs, encrypt sensitive fields. |
| SMTP failure causing OTP disruption | 4 | 7 | 5 | 5 | 6 | 5.4 | Add retries, fallback flows, and monitoring. |

## Priority (Highest Avg First)
1. Misconfigured production (DEBUG or weak secrets)
2. Token theft via XSS (sessionStorage)
3. Insecure transport (HTTP or mixed content)
4. Brute-force login beyond limits
5. Missing/weak role checks on admin routes
6. Sensitive data exposure via API/logs
7. SMTP failure causing OTP disruption

## Notes
- Scores are estimated and should be revisited after pen-testing and deployment reviews.
- Focus mitigation on high-average threats first.
