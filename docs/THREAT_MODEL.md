# Threat Model

## Assets

- Cloud account metadata
- Scan findings and compliance evidence
- Masked secret detection results
- API and worker service credentials
- PostgreSQL and Redis data
- Optional OpenAI, Claude, AWS, Azure, and GCP credentials

## Trust Boundaries

- Browser to frontend
- Frontend to FastAPI
- FastAPI to PostgreSQL and Redis
- Celery worker to cloud provider APIs
- Recommendation engine to external AI providers

## STRIDE Analysis

| Threat | Example | Control |
| --- | --- | --- |
| Spoofing | Attacker submits scans as another tenant | Add OIDC/JWT auth, tenant IDs, and RBAC before multi-tenant production use |
| Tampering | Findings modified in transit | Use TLS, signed CI artifacts, database roles, and immutable audit logs |
| Repudiation | User denies starting a scan | Persist request actor, source IP, scan ID, and audit events |
| Information disclosure | Secret values leak through reports | Mask secret values, avoid storing full credentials, restrict report access |
| Denial of service | Repeated scans overload cloud APIs | Rate limit scan requests, queue work, set SDK timeouts, and cap resources per scan |
| Elevation of privilege | Overbroad cloud role used by scanner | Use read-only audit roles, external IDs, and cloud policy boundaries |

## Key Risks and Mitigations

0. Unauthorized API access
   - Enable `AUTH_REQUIRED=true`.
   - Use separate analyst and admin API keys.
   - Store audit logs and export them to the SIEM.

1. Cloud credential misuse
   - Use assume-role with external ID for AWS.
   - Avoid storing access keys.
   - Require least-privilege read-only policies.

2. Secret disclosure
   - Store only masked values.
   - Keep evidence short.
   - Do not send raw secrets to AI providers.

3. Queue abuse
   - Enable authentication before internet exposure.
   - Use Redis network isolation.
   - Add per-account scan throttling.

4. AI recommendation leakage
   - Send only minimal finding context.
   - Keep deterministic local remediation as the default.
   - Disable external AI calls for sensitive environments.

5. Compliance evidence tampering
   - Append audit logs.
   - Hash report payloads.
   - Restrict database writes to the backend and worker roles.

## Security Assumptions

- Local demo mode is not exposed to the public internet.
- Production deployments terminate TLS at a trusted proxy.
- The scanner role has read-only cloud permissions.
- Operators protect `.env` and cloud provider credentials.
- Demo collector data is never represented as live cloud evidence; collector mode labels must be reviewed.
