# Deployment Guide

## Local Production-Like Deployment

1. Copy environment values.

```powershell
cd "C:\Users\karth\OneDrive\Desktop\SecureChat Pro\autonomous-cloud-defense-ai"
Copy-Item .env.example .env
```

2. Start the stack.

```powershell
docker compose up --build
```

3. Verify services.

```powershell
Invoke-RestMethod http://localhost:8000/health
```

4. Open the dashboard at http://localhost:3000.

## Production Hardening Checklist

- Set `SCAN_DEMO_MODE=false`.
- Use managed PostgreSQL with backups and encryption.
- Use managed Redis or a private Redis instance with authentication.
- Place FastAPI behind a TLS reverse proxy or cloud load balancer.
- Add OIDC authentication and RBAC to the frontend and API.
- Enable `AUTH_REQUIRED=true` and configure admin/analyst API keys until OIDC is added.
- Review `/api/audit-logs` regularly or export audit events to a SIEM.
- Store secrets in a secret manager, not `.env` files.
- Use read-only cloud scanner roles with external IDs.
- Enable structured logs and audit trails.
- Configure rate limits for scan endpoints.
- Run Celery workers in private subnets.
- Disable external AI calls for regulated workloads unless approved.

## AWS Scanner Role

Create a role with:

- Trust policy allowing the scanner account to assume the role.
- `sts:ExternalId` condition.
- `SecurityAudit` managed policy.
- Optional scoped read permissions for S3, IAM, EC2, CloudTrail, GuardDuty, and Config.

Example trust policy shape:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<scanner-account-id>:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "autonomous-cloud-defense-ai"
        }
      }
    }
  ]
}
```

## CI/CD Deployment

1. Run backend tests.

```powershell
cd backend
pytest
```

2. Build frontend.

```powershell
cd frontend
npm install
npm run build
```

3. Build containers.

```powershell
docker compose build
```

4. Push images to a registry and deploy with ECS, AKS, GKE, Kubernetes, or Docker Swarm.

## Environment Variables

| Name | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL or SQLite connection string |
| `REDIS_URL` | Redis connection for queue and cache |
| `USE_CELERY` | Enables Celery dispatch when true |
| `SCAN_DEMO_MODE` | Uses deterministic demo assets when true |
| `OPENAI_API_KEY` | Optional OpenAI remediation provider |
| `ANTHROPIC_API_KEY` | Optional Claude remediation provider |
| `NEXT_PUBLIC_API_BASE_URL` | Browser-visible API base URL |
| `AUTH_REQUIRED` | Requires `X-API-Key` headers when true |
| `API_KEYS` | Comma-separated analyst API keys |
| `ADMIN_API_KEYS` | Comma-separated admin API keys |
| `NEXT_PUBLIC_API_KEY` | Optional frontend API key for protected local demos |

## Verifying Live AWS Mode

After starting the backend with `SCAN_DEMO_MODE=false`, run a scan and check the dashboard collector label.

Expected live values:

- `aws-live` - all enabled AWS collectors succeeded.
- `aws-live-partial` - AWS credentials worked, but one or more collector modules lacked permission or failed.

Non-live values:

- `demo` - bundled sample inventory.
- `azure-live-not-implemented` - Azure live collection is intentionally not pretending to scan real assets.
- `gcp-live-not-implemented` - GCP live collection is intentionally not pretending to scan real assets.
