# STRIDE Threat Modeling - SecureBank

## Threat Flow Diagram (DFD / STRIDE)

```mermaid
flowchart LR
  subgraph Client["Trust Boundary: Public Client"]
    U[User Browser]
    FE["Static Frontend\nHTML/CSS/JS"]
  end

  subgraph Server["Trust Boundary: Server Network"]
    API[FastAPI API Server]
    AUTH[Auth + MFA]
    DB[(PostgreSQL)]
    SMTP[(SMTP Email)]
  end

  U -->|HTTPS| FE
  FE -->|HTTPS JSON /api| API
  API --> AUTH
  AUTH --> DB
  API --> DB
  API --> SMTP
```

## 1) Scope
- Static web UI that calls the API over HTTPS.
- FastAPI server for auth, sessions, and banking operations.
- PostgreSQL database for users, accounts, and transactions.
- SMTP service for OTP and alerts.

## 2) Sensitive Assets
- User data and hashed passwords.
- JWT and refresh tokens.
- Encryption keys (JWT_SECRET, AES_KEY, SESSION_SECRET).
- Account balances and transaction records.
- Audit logs.

## 3) Trust Boundaries
- Browser and public network.
- API server environment.
- Database boundary.
- External SMTP service.

## 4) STRIDE Analysis by Component

### Client + Frontend
- **S (Spoofing)**: Account takeover by stolen JWT.
  - Mitigation: MFA, short-lived tokens.
- **T (Tampering)**: Modify transfer amounts in DevTools.
  - Mitigation: server-side validation and authorization.
- **R (Repudiation)**: Deny executing actions.
  - Mitigation: audit logging with IP and timestamps.
- **I (Information Disclosure)**: XSS leaks session tokens.
  - Mitigation: CSP, avoid unsafe HTML, reduce token exposure.
- **D (Denial of Service)**: Flood requests to UI/API.
  - Mitigation: rate limits and platform protections.
- **E (Elevation of Privilege)**: Inject role changes in API calls.
  - Mitigation: strict role checks on all sensitive endpoints.

### API Server
- **S**: Forged or stolen JWT.
  - Mitigation: strong signing secret, rotation.
- **T**: Alter transaction records via API abuse.
  - Mitigation: ownership checks and business rules.
- **R**: Deny financial actions.
  - Mitigation: durable audit logs.
- **I**: Leakage via debug errors or open endpoints.
  - Mitigation: disable DEBUG, generic errors in prod.
- **D**: Resource exhaustion via high request volume.
  - Mitigation: rate limits, upstream protection.
- **E**: Bypass role restrictions.
  - Mitigation: require_role on admin/audit routes.

### Database
- **S**: Unauthorized connection or weak credentials.
  - Mitigation: strong DB credentials and restricted access.
- **T**: Direct tampering with stored data.
  - Mitigation: least-privilege DB user and migrations.
- **R**: Inability to prove changes.
  - Mitigation: audit logs and backups.
- **I**: Exposure of balances or sensitive fields.
  - Mitigation: encrypt sensitive fields, minimize data exposure.
- **D**: Locks or heavy queries cause downtime.
  - Mitigation: indexes and query limits.
- **E**: Privilege escalation via DB user.
  - Mitigation: restrict DB roles and permissions.

### SMTP
- **S**: Email spoofing or abuse.
  - Mitigation: dedicated SMTP account and secure credentials.
- **T**: Email content tampering.
  - Mitigation: TLS and fixed templates.
- **R**: Deny OTP delivery.
  - Mitigation: log send attempts.
- **I**: OTP disclosure.
  - Mitigation: short OTP lifetime and rate limits.
- **D**: SMTP outage.
  - Mitigation: retries or alternate channel (optional).
- **E**: SMTP account abuse.
  - Mitigation: minimal SMTP permissions.

## 5) Top Risks (Ordered)
- **High**: Token theft via XSS if stored in the browser.
- **High**: Misconfigured production environment (DEBUG or weak secrets).
- **Medium**: Role bypass if checks are missing on endpoints.
- **Medium**: Incomplete rate limiting on sensitive routes.
- **Low**: SMTP failures blocking OTP delivery.

## 6) Recommendations
- Prefer HttpOnly cookies for refresh tokens and minimize access token exposure.
- Ensure DEBUG is off in production and hide error details.
- Enforce role checks on all admin/audit routes.
- Apply strict rate limits for login and transfer endpoints.
- Enforce HTTPS on the public server.
