# Autonomous Cloud Defense AI

Autonomous Cloud Defense AI is a full-stack cloud security posture platform for AWS, Azure, and GCP. It scans cloud accounts for IAM privilege risks, public storage, dangerous network exposure, leaked secrets, compliance gaps, and produces AI-assisted remediation guidance.

The project is designed to run locally in demo mode without paid cloud or AI credentials. Docker Compose runs the production-like stack with PostgreSQL, Redis, Celery, FastAPI, and Next.js.

## Features

- AWS account connection through account ID and optional assume-role metadata
- IAM security analysis for wildcard permissions, pass-role escalation, MFA gaps, and long-lived keys
- Public S3/blob/GCS storage detection
- Security group and firewall exposure analysis
- Exposed secret detection across CI, IaC, and provided seed text
- Compliance checks mapped to CIS, SOC 2, PCI DSS, NIST, GDPR, and HIPAA controls
- AI remediation engine with deterministic local recommendations plus optional OpenAI or Claude providers
- Real-time security dashboard with async scan progress, event telemetry, severity counts, findings, history, and attack surface graph
- Detailed report endpoint and report UI
- DevSecOps integration API for GitHub Actions, GitLab CI, Jenkins, Jira, Slack, and webhooks
- API-key authentication mode with admin/analyst roles
- Audit log trail for account, scan, report, dashboard, integration, and system reads/writes
- Live AWS collector with STS identity validation, IAM policy parsing, S3 exposure checks, regional security group collection, CloudTrail, GuardDuty, and VPC flow-log posture
- Dockerized services for local deployment

## Architecture

```mermaid
flowchart LR
  U["Security Analyst"] --> FE["Next.js + TypeScript UI"]
  FE --> API["FastAPI REST API"]
  API --> DB[("PostgreSQL")]
  API --> Redis[("Redis")]
  API --> Celery["Celery Worker"]
  Celery --> Engine["Cloud Scan Engine"]
  Engine --> AWS["AWS SDK boto3"]
  Engine --> Azure["Azure SDK"]
  Engine --> GCP["GCP SDK"]
  Engine --> Rules["IAM, Storage, Network, Secret, Compliance Rules"]
  Rules --> AI["AI Recommendation Engine"]
  AI --> OpenAI["OpenAI API"]
  AI --> Claude["Claude API"]
  Rules --> DB
```

## Local Run

### Docker Compose

```powershell
cd "C:\Users\karth\OneDrive\Desktop\SecureChat Pro\autonomous-cloud-defense-ai"
Copy-Item .env.example .env
docker compose up --build
```

Open:

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- Health: http://localhost:8000/health

### Backend Only

```powershell
cd "C:\Users\karth\OneDrive\Desktop\SecureChat Pro\autonomous-cloud-defense-ai\backend"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:DATABASE_URL="sqlite:///./data/clouddefense.db"
$env:SCAN_DEMO_MODE="true"
uvicorn app.main:app --reload
```

### Frontend Only

```powershell
cd "C:\Users\karth\OneDrive\Desktop\SecureChat Pro\autonomous-cloud-defense-ai\frontend"
npm install
npm run dev
```

The frontend includes an offline demo dashboard, but new scans require the FastAPI service.

## API Overview

- `GET /health` - service health
- `POST /api/accounts/aws` - save AWS connection metadata
- `GET /api/accounts` - list connected cloud accounts
- `POST /api/scans` - run or queue a cloud scan
- `GET /api/scans` - scan history
- `GET /api/scans/{scan_id}` - scan findings and secrets
- `GET /api/scans/{scan_id}/events` - real-time scan event ledger
- `GET /api/reports/{scan_id}` - detailed report payload
- `GET /api/dashboard` - dashboard summary
- `GET /api/attack-surface/{scan_id}` - attack graph data
- `GET /api/compliance/controls` - supported compliance control catalog
- `POST /api/integrations/devsecops` - register a DevSecOps integration target
- `GET /api/system/status` - runtime mode, auth, and collector status
- `GET /api/audit-logs` - admin audit log trail

## Live Cloud Collection

Demo mode is enabled by default so the app always runs locally. In demo mode, the workflow is real but the cloud inventory is bundled sample evidence.

To run live AWS collection:

1. Create a read-only audit role in AWS with `SecurityAudit` permissions.
2. Set `SCAN_DEMO_MODE=false`.
3. Provide `AWS_PROFILE` or a role ARN when connecting the account.
4. Restart the backend or Docker Compose services.

The dashboard must show `collector aws-live` or `collector aws-live-partial` to indicate live AWS evidence. If it shows `demo`, it is not scanning your cloud account.

Azure and GCP collectors do not fake live data when demo mode is off. They return explicit `*-live-not-implemented` collector modes until full provider collectors are added.

## Enterprise Controls

Authentication is optional for local development. To enable API-key auth:

```powershell
$env:AUTH_REQUIRED="true"
$env:ADMIN_API_KEYS="admin-local-key"
$env:API_KEYS="analyst-local-key"
```

When auth is enabled, clients must send:

```text
X-API-Key: admin-local-key
```

The frontend can send an API key by setting:

```powershell
$env:NEXT_PUBLIC_API_KEY="admin-local-key"
```

Audit logs are available at:

```text
GET /api/audit-logs
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [Deployment Guide](docs/DEPLOYMENT_GUIDE.md)
- [Resume Description](docs/RESUME_DESCRIPTION.md)
- [Academic Report](report/Autonomous_Cloud_Defense_AI_Project_Report.md)
