# Autonomous Cloud Defense AI: Academic Project Report

## Abstract

Cloud environments are dynamic, distributed, and frequently misconfigured. Identity permissions, public storage, internet-facing services, exposed secrets, and missing audit controls can combine into high-impact attack paths. Autonomous Cloud Defense AI is a full-stack project that demonstrates an AI-assisted cloud security posture management platform. The system connects to cloud accounts, collects security-relevant metadata, applies deterministic risk rules, scores severity, detects exposed secrets, maps compliance controls, visualizes attack surface, and generates remediation guidance through a local recommendation engine with optional OpenAI or Claude integration.

## Problem Statement

Organizations often operate AWS, Azure, and GCP environments with incomplete visibility into security posture. Manual audits are slow and fail to keep up with rapid infrastructure changes. Security teams need a platform that can continuously inspect cloud accounts, prioritize risks, preserve scan history, and produce clear remediation steps for developers and operations teams.

## Objectives

- Build a working cloud security platform with frontend, backend, database, queue, and containerization.
- Detect IAM, storage, network, secret, and compliance risks.
- Generate severity scores and remediation recommendations.
- Provide a security dashboard and detailed reports.
- Support local demo execution without real cloud or paid AI credentials.
- Provide production deployment guidance.

## Scope

The project supports AWS account connection metadata and includes provider-neutral data structures for Azure and GCP. AWS live collection is implemented with optional `boto3` support. Azure and GCP SDK hooks are included and return deterministic provider-specific demo assets until production credentials and expanded collectors are configured. The local demo mode allows repeatable academic evaluation.

## Technology Stack

| Layer | Technology |
| --- | --- |
| Frontend | Next.js, TypeScript, Tailwind CSS |
| Backend | FastAPI, Python |
| Database | PostgreSQL in Docker, SQLite fallback for backend-only local mode |
| Queue | Redis and Celery |
| Cloud SDKs | boto3, Azure SDK, GCP SDK |
| AI | Local deterministic remediation, optional OpenAI and Claude APIs |
| Containers | Docker and Docker Compose |

## System Architecture

The platform follows a service-oriented architecture. The Next.js frontend calls FastAPI REST endpoints. FastAPI persists accounts, scans, findings, secrets, reports, and integrations in PostgreSQL. Redis and Celery provide asynchronous scan execution. The scan engine collects cloud metadata, applies rules, generates scores, invokes the recommendation engine, and stores the resulting report.

```mermaid
flowchart LR
  UI["Next.js UI"] --> API["FastAPI API"]
  API --> DB[("PostgreSQL")]
  API --> Redis[("Redis")]
  Redis --> Worker["Celery Worker"]
  Worker --> Engine["Scan Engine"]
  Engine --> Rules["Risk Rules"]
  Rules --> AI["Recommendation Engine"]
  Engine --> Cloud["AWS/Azure/GCP APIs"]
```

## Modules

### Frontend Module

The frontend provides a security command center with:

- Risk score gauge
- Severity metrics
- AWS account connection form
- Scan execution button
- Prioritized remediation queue
- Attack surface visualization
- Scan history
- Detailed report pages
- Explicit collector provenance labels that distinguish demo inventory, live AWS evidence, partial AWS evidence, and not-yet-implemented provider collectors

### Backend API Module

The FastAPI backend exposes REST APIs for account connection, scan creation, dashboard summaries, report retrieval, compliance controls, attack surface data, and DevSecOps integration registration.

Enterprise API controls include optional API-key authentication, admin/analyst role separation, and audit logging for account operations, scans, dashboard reads, reports, integrations, system status, and audit log access.

### Scan Engine Module

The scan engine coordinates cloud collectors and rule modules. In live AWS mode, it validates the caller identity through STS, collects IAM users and roles, parses attached and inline policies, checks S3 public access and encryption posture, collects regional security groups, and evaluates CloudTrail, GuardDuty, and VPC flow-log posture. It evaluates:

- IAM wildcard permissions
- PassRole privilege escalation paths
- MFA gaps
- Long-lived credentials
- Public storage
- Disabled encryption and versioning
- Internet-exposed administrative services
- Missing managed threat detection
- Missing network flow logs
- Exposed secrets in CI and IaC text

### AI Recommendation Module

The recommendation engine generates remediation guidance. By default, it uses deterministic local logic so the system works offline. If API keys are provided, it can call OpenAI or Claude with minimized finding context.

### Report Module

The report system stores findings, masked secrets, compliance rollups, attack surface nodes, and executive summaries. Reports are available through both API and frontend report pages.

## Database Design

The database contains five primary tables: `cloud_accounts`, `scans`, `findings`, `secret_findings`, and `integrations`. This design separates scan metadata from individual findings and secret detections, enabling historical trend analysis and report drill-downs.

## Severity Scoring

Severity scoring combines rule severity, exploitability, internet exposure, and finding count. Critical risks receive the highest scores. The aggregate risk score uses the maximum finding score, average finding score, and finding volume to produce a 0 to 100 posture score.

## Compliance Mapping

Findings are mapped to representative compliance frameworks:

- CIS Benchmarks
- SOC 2
- PCI DSS
- NIST
- GDPR
- HIPAA
- MITRE ATT&CK for adversary behavior context

## Threat Model

The project threat model uses STRIDE. Main concerns include cloud credential misuse, exposed secrets in reports, unauthorized scan execution, tampered findings, queue abuse, and leakage to external AI providers. Mitigations include least-privilege scanner roles, masked secret storage, private Redis, TLS, RBAC, audit logs, and local-only remediation mode.

## Implementation Details

The backend uses plain SQL through a small repository layer. This keeps the project lightweight and supports both PostgreSQL and SQLite local fallback. Docker Compose configures PostgreSQL and Redis for production-like local execution. Celery is optional and is enabled with `USE_CELERY=true`.

The frontend uses a clean operational dashboard layout. It avoids a marketing landing page and presents the actual security console as the first screen. It includes an offline demo fallback so the UI remains inspectable before the backend is started.

## Testing

Backend tests validate core risk rule behavior and API health. Suggested additional tests include:

- API contract tests for every endpoint
- Database migration tests
- Celery task integration tests
- Cloud collector tests with mocked SDK clients
- Frontend component tests and browser checks

## Deployment

The recommended local deployment uses Docker Compose:

```powershell
Copy-Item .env.example .env
docker compose up --build
```

For production, deploy services behind TLS, use managed PostgreSQL and Redis, add authentication, configure least-privilege cloud roles, and store secrets in a secret manager.

## Results

The project delivers a working cloud security platform that can run locally, generate demo scan findings, produce detailed reports, and demonstrate core cloud defense workflows. It includes a realistic architecture and modular foundation for extending live Azure and GCP collectors, authentication, and enterprise integrations.

## Limitations

- Azure and GCP live collectors are SDK-ready but not fully expanded.
- Authentication and tenant isolation are not included in the academic local version.
- External AI calls depend on provider keys and network availability.
- The built-in rule set is illustrative and should be expanded for full commercial coverage.

## Future Enhancements

- Add OIDC login and role-based access control.
- Add Terraform plan scanning and Kubernetes posture checks.
- Implement full Azure Resource Graph and GCP Cloud Asset Inventory collectors.
- Add policy-as-code support through OPA/Rego.
- Add ticket creation for Jira and GitHub Issues.
- Add signed PDF report export.
- Add scan scheduling and notification workflows.

## Conclusion

Autonomous Cloud Defense AI demonstrates a production-grade academic implementation of an AI-assisted cloud security platform. It integrates modern web engineering, cloud security analysis, queue-based processing, database persistence, AI recommendations, compliance reporting, and Dockerized deployment. The system is suitable for portfolio demonstration and can be extended toward a commercial cloud security posture management product.
