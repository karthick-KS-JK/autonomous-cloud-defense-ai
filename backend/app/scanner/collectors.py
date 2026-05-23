from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from app.config import get_settings
from app.scanner.sample_data import DEMO_ASSETS


class CloudCollector:
    def collect(self, account: dict[str, Any]) -> dict[str, Any]:
        provider = account["provider"]
        if provider == "aws":
            return AWSCollector().collect(account)
        if provider == "azure":
            return AzureCollector().collect(account)
        if provider == "gcp":
            return GCPCollector().collect(account)
        raise ValueError(f"Unsupported provider: {provider}")


def empty_assets(mode: str, errors: list[str] | None = None) -> dict[str, Any]:
    return {
        "collector_mode": mode,
        "collector_errors": errors or [],
        "iam_principals": [],
        "storage": [],
        "security_groups": [],
        "logging": {
            "cloudtrail_enabled": False,
            "guardduty_enabled": False,
            "flow_logs_enabled": False,
        },
        "code_samples": [],
    }


class AWSCollector:
    def collect(self, account: dict[str, Any]) -> dict[str, Any]:
        settings = get_settings()
        if settings.scan_demo_mode:
            return deepcopy(DEMO_ASSETS["aws"])

        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("boto3 is required for live AWS scanning. Run pip install -r requirements.txt.") from exc

        session = self._session(boto3, account)
        self._validate_identity(session, account)

        errors: list[str] = []
        assets = empty_assets("aws-live", errors)

        for name, collector in [
            ("iam", self._collect_iam),
            ("s3", self._collect_s3),
            ("security-groups", self._collect_security_groups),
            ("logging", self._collect_logging),
        ]:
            try:
                assets_key, value = collector(session, account)
                assets[assets_key] = value
            except Exception as exc:
                errors.append(f"{name}: {exc}")

        if errors:
            assets["collector_mode"] = "aws-live-partial"
        return assets

    def _session(self, boto3: Any, account: dict[str, Any]) -> Any:
        settings = get_settings()
        base = boto3.Session(profile_name=settings.aws_profile) if settings.aws_profile else boto3.Session()
        role_arn = account.get("role_arn")
        if not role_arn:
            return base

        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="AutonomousCloudDefenseAIScan",
            ExternalId=account.get("external_id") or "autonomous-cloud-defense-ai",
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=assumed["AccessKeyId"],
            aws_secret_access_key=assumed["SecretAccessKey"],
            aws_session_token=assumed["SessionToken"],
        )

    def _validate_identity(self, session: Any, account: dict[str, Any]) -> None:
        identity = session.client("sts").get_caller_identity()
        expected = account.get("account_ref")
        if expected and expected.isdigit() and identity.get("Account") != expected:
            raise RuntimeError(f"AWS credentials resolve to account {identity.get('Account')}, expected {expected}.")

    def _collect_iam(self, session: Any, account: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        iam = session.client("iam")
        principals: list[dict[str, Any]] = []

        for user in _page(iam, "list_users", "Users")[:200]:
            user_name = user["UserName"]
            policies = self._principal_policies(iam, "user", user_name)
            keys = iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
            max_key_age = max((_age_days(key["CreateDate"]) for key in keys), default=0)
            principals.append(
                {
                    "name": user_name,
                    "arn": user["Arn"],
                    "type": "user",
                    "mfa_enabled": bool(iam.list_mfa_devices(UserName=user_name).get("MFADevices", [])),
                    "access_key_age_days": max_key_age,
                    "policies": policies or [{"name": "NoAttachedPolicies", "actions": [], "resources": []}],
                }
            )

        for role in _page(iam, "list_roles", "Roles")[:200]:
            role_name = role["RoleName"]
            policies = self._principal_policies(iam, "role", role_name)
            principals.append(
                {
                    "name": role_name,
                    "arn": role["Arn"],
                    "type": "role",
                    "mfa_enabled": True,
                    "access_key_age_days": 0,
                    "policies": policies or [{"name": "NoAttachedPolicies", "actions": [], "resources": []}],
                }
            )

        return "iam_principals", principals

    def _principal_policies(self, iam: Any, principal_type: str, name: str) -> list[dict[str, Any]]:
        policies: list[dict[str, Any]] = []
        if principal_type == "user":
            attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
            inline_names = iam.list_user_policies(UserName=name).get("PolicyNames", [])
        else:
            attached = iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", [])
            inline_names = iam.list_role_policies(RoleName=name).get("PolicyNames", [])

        for policy in attached:
            try:
                metadata = iam.get_policy(PolicyArn=policy["PolicyArn"])["Policy"]
                version = iam.get_policy_version(
                    PolicyArn=policy["PolicyArn"],
                    VersionId=metadata["DefaultVersionId"],
                )["PolicyVersion"]
                statements = _statements(version["Document"])
                policies.extend(_policy_entries(policy["PolicyName"], statements))
            except Exception as exc:
                policies.append({"name": policy["PolicyName"], "actions": ["collection:error"], "resources": [str(exc)]})

        for policy_name in inline_names:
            try:
                if principal_type == "user":
                    document = iam.get_user_policy(UserName=name, PolicyName=policy_name)["PolicyDocument"]
                else:
                    document = iam.get_role_policy(RoleName=name, PolicyName=policy_name)["PolicyDocument"]
                policies.extend(_policy_entries(policy_name, _statements(document)))
            except Exception as exc:
                policies.append({"name": policy_name, "actions": ["collection:error"], "resources": [str(exc)]})

        return policies

    def _collect_s3(self, session: Any, account: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        s3 = session.client("s3")
        buckets: list[dict[str, Any]] = []
        for bucket in s3.list_buckets().get("Buckets", [])[:300]:
            name = bucket["Name"]
            region = self._bucket_region(s3, name)
            regional_s3 = session.client("s3", region_name=region)
            policy_public = self._bucket_policy_public(regional_s3, name)
            acl_public = self._bucket_acl_public(regional_s3, name)
            public_access_block = self._bucket_public_access_block(regional_s3, name)
            buckets.append(
                {
                    "name": name,
                    "type": "s3",
                    "region": region,
                    "public": bool(policy_public or acl_public),
                    "encryption": self._bucket_encrypted(regional_s3, name),
                    "versioning": regional_s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled",
                    "policy_status": "public" if policy_public else "acl-public" if acl_public else "private",
                    "public_access_block": public_access_block,
                }
            )
        return "storage", buckets

    def _collect_security_groups(self, session: Any, account: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        groups: list[dict[str, Any]] = []
        for region in self._regions(session, account):
            ec2 = session.client("ec2", region_name=region)
            for group in _page(ec2, "describe_security_groups", "SecurityGroups")[:300]:
                ingress = []
                for permission in group.get("IpPermissions", []):
                    from_port = permission.get("FromPort", 0)
                    to_port = permission.get("ToPort", 65535)
                    protocol = permission.get("IpProtocol", "all")
                    for ip_range in permission.get("IpRanges", []):
                        ingress.append(
                            {
                                "protocol": protocol,
                                "from_port": from_port,
                                "to_port": to_port,
                                "cidr": ip_range.get("CidrIp"),
                                "description": ip_range.get("Description"),
                            }
                        )
                    for ip_range in permission.get("Ipv6Ranges", []):
                        ingress.append(
                            {
                                "protocol": protocol,
                                "from_port": from_port,
                                "to_port": to_port,
                                "cidr": ip_range.get("CidrIpv6"),
                                "description": ip_range.get("Description"),
                            }
                        )
                groups.append(
                    {
                        "id": group["GroupId"],
                        "name": group["GroupName"],
                        "region": region,
                        "attached_to": [],
                        "ingress": ingress,
                    }
                )
        return "security_groups", groups

    def _collect_logging(self, session: Any, account: dict[str, Any]) -> tuple[str, dict[str, bool]]:
        regions = self._regions(session, account)
        cloudtrail_enabled = False
        guardduty_enabled = False
        flow_logs_enabled = False

        try:
            trails = session.client("cloudtrail", region_name=regions[0]).describe_trails(includeShadowTrails=True).get("trailList", [])
            cloudtrail_enabled = bool(trails)
        except Exception:
            cloudtrail_enabled = False

        for region in regions:
            try:
                guardduty = session.client("guardduty", region_name=region)
                guardduty_enabled = guardduty_enabled or bool(guardduty.list_detectors().get("DetectorIds", []))
            except Exception:
                pass
            try:
                ec2 = session.client("ec2", region_name=region)
                flow_logs_enabled = flow_logs_enabled or bool(ec2.describe_flow_logs(MaxResults=10).get("FlowLogs", []))
            except Exception:
                pass

        return "logging", {
            "cloudtrail_enabled": cloudtrail_enabled,
            "guardduty_enabled": guardduty_enabled,
            "flow_logs_enabled": flow_logs_enabled,
        }

    def _regions(self, session: Any, account: dict[str, Any]) -> list[str]:
        metadata_regions = (account.get("metadata") or {}).get("regions")
        if isinstance(metadata_regions, list) and metadata_regions:
            return [str(region) for region in metadata_regions]
        try:
            ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
            return [item["RegionName"] for item in ec2.describe_regions(AllRegions=False).get("Regions", [])]
        except Exception:
            return [session.region_name or "us-east-1"]

    def _bucket_region(self, s3: Any, bucket: str) -> str:
        location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
        return "us-east-1" if location in {None, ""} else "eu-west-1" if location == "EU" else location

    def _bucket_policy_public(self, s3: Any, bucket: str) -> bool:
        try:
            return bool(s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"].get("IsPublic"))
        except Exception:
            return False

    def _bucket_acl_public(self, s3: Any, bucket: str) -> bool:
        try:
            grants = s3.get_bucket_acl(Bucket=bucket).get("Grants", [])
            public_uris = {
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            }
            return any(grant.get("Grantee", {}).get("URI") in public_uris for grant in grants)
        except Exception:
            return False

    def _bucket_public_access_block(self, s3: Any, bucket: str) -> dict[str, Any]:
        try:
            return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except Exception:
            return {"configured": False}

    def _bucket_encrypted(self, s3: Any, bucket: str) -> bool:
        try:
            rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"].get("Rules", [])
            return bool(rules)
        except Exception:
            return False


class AzureCollector:
    def collect(self, account: dict[str, Any]) -> dict[str, Any]:
        if get_settings().scan_demo_mode:
            return deepcopy(DEMO_ASSETS["azure"])
        assets = empty_assets("azure-live-not-implemented", ["Azure live collector requires Azure Resource Graph and storage/network modules."])
        return assets


class GCPCollector:
    def collect(self, account: dict[str, Any]) -> dict[str, Any]:
        if get_settings().scan_demo_mode:
            return deepcopy(DEMO_ASSETS["gcp"])
        assets = empty_assets("gcp-live-not-implemented", ["GCP live collector requires Cloud Asset Inventory mapping into scanner assets."])
        return assets


def _page(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[dict[str, Any]]:
    try:
        paginator = client.get_paginator(operation)
        results: list[dict[str, Any]] = []
        for page in paginator.paginate(**kwargs):
            results.extend(page.get(result_key, []))
        return results
    except Exception:
        response = getattr(client, operation)(**kwargs)
        return response.get(result_key, [])


def _age_days(value: datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - value).days)


def _statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(document, str):
        try:
            import json

            document = json.loads(unquote(document))
        except Exception:
            return []
    raw = document.get("Statement", [])
    return raw if isinstance(raw, list) else [raw]


def _policy_entries(name: str, statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for statement in statements:
        if statement.get("Effect", "Allow") != "Allow":
            continue
        entries.append(
            {
                "name": name,
                "actions": _as_list(statement.get("Action") or statement.get("NotAction") or []),
                "resources": _as_list(statement.get("Resource") or statement.get("NotResource") or []),
            }
        )
    return entries


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value in {None, ""}:
        return []
    return [str(value)]
