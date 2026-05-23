# Database Schema

The production deployment uses PostgreSQL. Local backend-only development can fall back to SQLite by setting `DATABASE_URL=sqlite:///./data/clouddefense.db`.

## Entity Relationship Diagram

```mermaid
erDiagram
  CLOUD_ACCOUNTS ||--o{ SCANS : has
  SCANS ||--o{ FINDINGS : produces
  SCANS ||--o{ SECRET_FINDINGS : detects
  INTEGRATIONS {
    text id PK
    text name
    text kind
    text target
    integer enabled
    text created_at
  }
  AUDIT_LOGS {
    text id PK
    text actor
    text role
    text action
    text target_type
    text target_id
    text ip_address
    text metadata_json
    text created_at
  }
  CLOUD_ACCOUNTS {
    text id PK
    text provider
    text name
    text account_ref
    text role_arn
    text external_id
    text status
    text created_at
    text last_scan_at
    text metadata_json
  }
  SCANS {
    text id PK
    text account_id FK
    text provider
    text status
    integer progress
    integer risk_score
    text started_at
    text completed_at
    text summary_json
  }
  FINDINGS {
    text id PK
    text scan_id FK
    text provider
    text resource_type
    text resource_id
    text title
    text severity
    integer score
    text category
    text region
    text description
    text evidence_json
    text remediation
    text ai_remediation
    text compliance_json
    text created_at
  }
  SECRET_FINDINGS {
    text id PK
    text scan_id FK
    text source
    text secret_type
    text masked_value
    text severity
    text evidence
    text created_at
  }
  SCANS ||--o{ SCAN_EVENTS : streams
  SCAN_EVENTS {
    text id PK
    text scan_id FK
    text phase
    text message
    integer progress
    text severity
    text created_at
  }
```

## Tables

### `cloud_accounts`

Stores provider connection metadata. Sensitive access keys are not persisted. AWS role ARNs and external IDs are safe to retain for repeat scans.

### `scans`

Tracks scan lifecycle, status, risk score, and summary JSON. The summary includes severity counts, compliance score, collector mode, category counts, and attack surface graph data.

### `scan_events`

Stores real-time scan telemetry such as collection phases, detection events, AI remediation stages, and completion status. The dashboard polls this table to render SOC-style live progress.

### `findings`

Stores normalized risks across IAM, storage, network, compliance, and other categories. Each finding includes a base remediation and an AI-assisted remediation.

### `secret_findings`

Stores masked secret detections. Full secret values are never written to the database.

### `integrations`

Stores DevSecOps integration targets such as webhooks, GitHub Actions, GitLab CI, Jenkins, Jira, and Slack.

### `audit_logs`

Stores enterprise audit events for reads and writes across accounts, scans, reports, dashboards, system status, integrations, and audit log access.
