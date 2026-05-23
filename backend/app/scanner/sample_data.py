from __future__ import annotations


AWS_DEMO_ASSETS = {
    "collector_mode": "demo",
    "iam_principals": [
        {
            "name": "legacy-ci-user",
            "arn": "arn:aws:iam::123456789012:user/legacy-ci-user",
            "type": "user",
            "mfa_enabled": False,
            "access_key_age_days": 194,
            "policies": [
                {
                    "name": "EmergencyAdmin",
                    "actions": ["*"],
                    "resources": ["*"],
                }
            ],
        },
        {
            "name": "analytics-readonly-role",
            "arn": "arn:aws:iam::123456789012:role/analytics-readonly-role",
            "type": "role",
            "mfa_enabled": True,
            "access_key_age_days": 0,
            "policies": [
                {
                    "name": "ReadOnlyWithPassRole",
                    "actions": ["s3:GetObject", "iam:PassRole"],
                    "resources": ["*"],
                }
            ],
        },
    ],
    "storage": [
        {
            "name": "acme-prod-customer-exports",
            "type": "s3",
            "region": "us-east-1",
            "public": True,
            "encryption": False,
            "versioning": False,
            "policy_status": "public",
        },
        {
            "name": "acme-cloudtrail-archive",
            "type": "s3",
            "region": "us-west-2",
            "public": False,
            "encryption": True,
            "versioning": True,
            "policy_status": "private",
        },
    ],
    "security_groups": [
        {
            "id": "sg-0ab12prod22",
            "name": "prod-admin-ssh",
            "region": "us-east-1",
            "attached_to": ["i-0a111b222c333d444"],
            "ingress": [
                {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"},
                {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "0.0.0.0/0"},
            ],
        },
        {
            "id": "sg-0dbinternal55",
            "name": "postgres-private",
            "region": "us-west-2",
            "attached_to": ["rds-prod-ledger"],
            "ingress": [
                {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr": "10.20.0.0/16"},
            ],
        },
    ],
    "logging": {
        "cloudtrail_enabled": True,
        "guardduty_enabled": False,
        "flow_logs_enabled": False,
    },
    "code_samples": [
        {
            "source": "github-actions/deploy.yml",
            "content": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nSLACK_TOKEN=xoxb-111222333444-abcdef",
        },
        {
            "source": "terraform/prod.tfvars",
            "content": "db_password=\"not-a-secret-example\"\naws_secret_access_key=\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"",
        },
    ],
}


AZURE_DEMO_ASSETS = {
    "collector_mode": "demo",
    "iam_principals": [
        {
            "name": "release-service-principal",
            "arn": "/subscriptions/demo/providers/Microsoft.Authorization/roleAssignments/owner",
            "type": "service-principal",
            "mfa_enabled": False,
            "access_key_age_days": 120,
            "policies": [{"name": "Owner", "actions": ["*"], "resources": ["*"]}],
        }
    ],
    "storage": [
        {
            "name": "prodstaticexports",
            "type": "blob-container",
            "region": "eastus",
            "public": True,
            "encryption": True,
            "versioning": False,
            "policy_status": "container",
        }
    ],
    "security_groups": [
        {
            "id": "nsg-prod-web",
            "name": "nsg-prod-web",
            "region": "eastus",
            "attached_to": ["vm-prod-web-01"],
            "ingress": [{"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr": "0.0.0.0/0"}],
        }
    ],
    "logging": {"cloudtrail_enabled": False, "guardduty_enabled": False, "flow_logs_enabled": False},
    "code_samples": [{"source": "azure-pipelines.yml", "content": "AZURE_CLIENT_SECRET=client-secret-example-value"}],
}


GCP_DEMO_ASSETS = {
    "collector_mode": "demo",
    "iam_principals": [
        {
            "name": "legacy-deployer@demo.iam.gserviceaccount.com",
            "arn": "//iam.googleapis.com/projects/demo/serviceAccounts/legacy-deployer",
            "type": "service-account",
            "mfa_enabled": True,
            "access_key_age_days": 98,
            "policies": [{"name": "ProjectOwner", "actions": ["*"], "resources": ["*"]}],
        }
    ],
    "storage": [
        {
            "name": "demo-public-ml-datasets",
            "type": "gcs",
            "region": "us-central1",
            "public": True,
            "encryption": True,
            "versioning": False,
            "policy_status": "allUsers",
        }
    ],
    "security_groups": [
        {
            "id": "fw-allow-admin",
            "name": "allow-admin-from-anywhere",
            "region": "global",
            "attached_to": ["gce-prod-bastion"],
            "ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}],
        }
    ],
    "logging": {"cloudtrail_enabled": False, "guardduty_enabled": False, "flow_logs_enabled": True},
    "code_samples": [{"source": "cloudbuild.yaml", "content": "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv"}],
}


DEMO_ASSETS = {
    "aws": AWS_DEMO_ASSETS,
    "azure": AZURE_DEMO_ASSETS,
    "gcp": GCP_DEMO_ASSETS,
}

