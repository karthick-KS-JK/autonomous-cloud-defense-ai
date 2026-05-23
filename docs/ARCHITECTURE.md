# Architecture Diagrams

## System Context

```mermaid
flowchart TB
  Analyst["Security Analyst"] --> UI["Next.js Dashboard"]
  DevOps["DevSecOps Pipeline"] --> API["FastAPI REST API"]
  UI --> API
  API --> Postgres[("PostgreSQL")]
  API --> Redis[("Redis Queue")]
  API --> Worker["Celery Worker"]
  Worker --> Scanner["Cloud Scan Engine"]
  Scanner --> AWS["AWS"]
  Scanner --> Azure["Azure"]
  Scanner --> GCP["GCP"]
  Scanner --> AI["AI Recommendation Engine"]
  AI --> OpenAI["OpenAI API"]
  AI --> Claude["Claude API"]
```

## Scan Pipeline

```mermaid
sequenceDiagram
  participant UI as Next.js UI
  participant API as FastAPI
  participant Q as Redis/Celery
  participant E as Scan Engine
  participant DB as PostgreSQL
  participant AI as AI Engine

  UI->>API: POST /api/scans
  API->>DB: create scan record
  API->>Q: enqueue scan when USE_CELERY=true
  Q->>E: run_cloud_scan
  E->>E: collect IAM, storage, network, logs
  E->>E: run rules and secret detection
  E->>AI: request remediation text
  AI-->>E: recommendation
  E->>DB: persist findings, secrets, summary
  UI->>API: GET /api/dashboard
  API->>DB: read latest posture
  API-->>UI: risk score, findings, attack graph
```

## Container Topology

```mermaid
flowchart LR
  Browser["Browser"] --> FE["frontend:3000"]
  FE --> API["backend:8000"]
  API --> PG[("postgres:5432")]
  API --> RD[("redis:6379")]
  RD --> WK["worker"]
  WK --> PG
```

## Security Boundaries

```mermaid
flowchart TB
  subgraph Client
    Browser["Authenticated Browser Session"]
  end
  subgraph AppNetwork["Application Network"]
    UI["Next.js"]
    API["FastAPI"]
    Worker["Celery Worker"]
  end
  subgraph DataPlane["Data Plane"]
    DB[("PostgreSQL")]
    Redis[("Redis")]
  end
  subgraph CloudProviders["Cloud Provider APIs"]
    AWS["AWS STS/IAM/S3/EC2"]
    Azure["Azure Resource Manager"]
    GCP["Cloud Asset Inventory"]
  end

  Browser --> UI --> API
  API --> DB
  API --> Redis --> Worker --> DB
  Worker --> CloudProviders
```

