from __future__ import annotations

from app.config import get_settings


class RecommendationEngine:
    def __init__(self) -> None:
        self.settings = get_settings()

    def recommend(self, finding: dict) -> str:
        provider_text = self._provider_recommendation(finding)
        external = self._try_external_ai(finding)
        return external or provider_text

    def _provider_recommendation(self, finding: dict) -> str:
        severity = finding["severity"].upper()
        category = finding["category"]
        resource = finding["resource_id"]
        if category == "iam":
            return (
                f"{severity}: Replace broad permissions on {resource} with least-privilege actions, "
                "require MFA for human principals, rotate long-lived keys, and add an automated policy "
                "review gate before the next deployment."
            )
        if category == "storage":
            return (
                f"{severity}: Block public access for {resource}, enforce bucket/container private ACLs, "
                "enable default encryption, and add a CI control that rejects public storage policies."
            )
        if category == "network":
            return (
                f"{severity}: Restrict internet-facing rules on {resource} to trusted CIDRs, prefer VPN or "
                "SSM/Bastion access, and attach flow-log monitoring for denied and accepted traffic."
            )
        if category == "secret":
            return (
                f"{severity}: Revoke the exposed credential for {resource}, rotate dependent tokens, search "
                "commit history and CI logs, and add pre-commit plus pipeline secret scanning."
            )
        if category == "compliance":
            return (
                f"{severity}: Map {resource} to its owner, implement the missing control, and export evidence "
                "for the next audit cycle after validation."
            )
        return (
            f"{severity}: Assign an owner for {resource}, apply the suggested remediation, and rescan to verify "
            "the risk score reduction."
        )

    def _try_external_ai(self, finding: dict) -> str | None:
        prompt = (
            "Write a concise cloud security remediation for this finding. "
            f"Provider: {finding['provider']}. Severity: {finding['severity']}. "
            f"Title: {finding['title']}. Evidence: {finding.get('evidence', {})}."
        )
        if self.settings.openai_api_key:
            try:
                from openai import OpenAI

                client = OpenAI(api_key=self.settings.openai_api_key)
                response = client.responses.create(
                    model=self.settings.openai_model,
                    input=prompt,
                    max_output_tokens=180,
                )
                return response.output_text.strip()
            except Exception:
                return None
        if self.settings.anthropic_api_key:
            try:
                import anthropic

                client = anthropic.Anthropic(api_key=self.settings.anthropic_api_key)
                message = client.messages.create(
                    model=self.settings.anthropic_model,
                    max_tokens=180,
                    messages=[{"role": "user", "content": prompt}],
                )
                return "".join(block.text for block in message.content if getattr(block, "type", "") == "text").strip()
            except Exception:
                return None
        return None

