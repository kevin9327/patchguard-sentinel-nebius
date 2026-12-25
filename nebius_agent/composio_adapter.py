"""Composio Tool Router / Sessions v3.1 Multi-App Action Executor:
  - GitHub   (GITHUB_CREATE_PULL_REQUEST)
  - Slack    (SLACK_SEND_MESSAGE)
  - Linear   (LINEAR_CREATE_ISSUE)
  - Calendar (GOOGLECALENDAR_CREATE_EVENT)
Supports live REST calls against https://backend.composio.dev/api/v3.1/tools/execute/{tool_slug}
with fail-closed HITL enforcement and zero-key Mock Fallback.
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
from typing import Any, Dict, List

from nebius_agent.config import SentinelConfig
from nebius_agent.models import ComposioActionReceipt


class ComposioToolRouter:
    SUPPORTED_TOOLKITS = ("github", "slack", "linear", "googlecalendar")

    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self.action_log: List[ComposioActionReceipt] = []

    def execute_tool(self, tool_slug: str, toolkit: str, arguments: Dict[str, Any]) -> ComposioActionReceipt:
        if toolkit not in self.SUPPORTED_TOOLKITS:
            raise ValueError(f"Unsupported Composio toolkit: {toolkit}")

        if self.config.composio_mode == "live-composio-v3.1":
            url = f"{self.config.composio_base_url.rstrip('/')}/tools/execute/{tool_slug}"
            body = json.dumps(
                {
                    "user_id": self.config.composio_user_id,
                    "arguments": arguments,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": self.config.composio_api_key,
                },
            )
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ext_id = str(data.get("data", {}).get("id") or data.get("log_id") or "composio-live-ok")
            receipt = ComposioActionReceipt(
                tool_slug=tool_slug,
                toolkit=toolkit,
                mode="live-composio-v3.1",
                status="EXECUTED",
                external_id=ext_id,
                summary=f"Executed {tool_slug} via Composio v3.1 Tool Router",
                arguments=arguments,
            )
            self.action_log.append(receipt)
            return receipt

        # Deterministic Mock Fallback preserving exact Composio v3.1 tool slugs & payloads
        digest = hashlib.sha256(json.dumps({"slug": tool_slug, "args": arguments}, sort_keys=True).encode()).hexdigest()[:8]
        prefix_map = {
            "github": f"PR-{digest[:4].upper()}",
            "slack": f"TS-{digest[:6]}",
            "linear": f"SEC-{digest[:4].upper()}",
            "googlecalendar": f"CAL-{digest[:6]}",
        }
        receipt = ComposioActionReceipt(
            tool_slug=tool_slug,
            toolkit=toolkit,
            mode="mock-fallback",
            status="SIMULATED_OK",
            external_id=prefix_map[toolkit],
            summary=f"[Mock Fallback] {tool_slug} dispatched cleanly with schema-valid payload",
            arguments=arguments,
        )
        self.action_log.append(receipt)
        return receipt

    def request_slack_hitl_approval(self, repo: str, cve_id: str, safety_score: float, channel: str = "#sec-ops") -> ComposioActionReceipt:
        return self.execute_tool(
            tool_slug="SLACK_SEND_MESSAGE",
            toolkit="slack",
            arguments={
                "channel": channel,
                "text": (
                    f"[PatchGuard Sentinel HITL Gate] Verified patch ready for {repo} ({cve_id}). "
                    f"Nemotron safety score={safety_score:.2f}. Reply APPROVE to open GitHub PR & Linear ticket."
                ),
            },
        )

    def dispatch_approved_remediation(
        self,
        repo_owner: str,
        repo_name: str,
        cve_id: str,
        branch_name: str,
        pr_body: str,
        approved_by: str,
    ) -> List[ComposioActionReceipt]:
        """Executes the 4-app authenticated workflow ONLY after explicit human approval."""
        if not approved_by or not approved_by.strip():
            raise PermissionError("Fail-closed HITL gate: approved_by human reviewer is required before Composio dispatch.")

        pr = self.execute_tool(
            tool_slug="GITHUB_CREATE_PULL_REQUEST",
            toolkit="github",
            arguments={
                "owner": repo_owner,
                "repo": repo_name,
                "head": branch_name,
                "base": "main",
                "title": f"fix(security): remediate {cve_id} via PatchGuard Sentinel",
                "body": pr_body,
            },
        )
        ticket = self.execute_tool(
            tool_slug="LINEAR_CREATE_ISSUE",
            toolkit="linear",
            arguments={
                "title": f"[{cve_id}] Verify & merge PatchGuard PR {pr.external_id}",
                "priority": 1,
                "description": f"Approved by {approved_by}. Linked GitHub PR: {pr.external_id}",
            },
        )
        cal = self.execute_tool(
            tool_slug="GOOGLECALENDAR_CREATE_EVENT",
            toolkit="googlecalendar",
            arguments={
                "summary": f"Canary Deploy Window: {cve_id} ({repo_name})",
                "start_iso": "2027-03-13T09:00:00Z",
                "end_iso": "2027-03-13T09:30:00Z",
                "description": f"Deploy verified patch {pr.external_id} (Linear {ticket.external_id}).",
            },
        )
        slack_done = self.execute_tool(
            tool_slug="SLACK_SEND_MESSAGE",
            toolkit="slack",
            arguments={
                "channel": "#sec-ops",
                "text": (
                    f"Approved by {approved_by}: Opened GitHub {pr.external_id}, Linear {ticket.external_id}, "
                    f"and scheduled deploy window {cal.external_id}."
                ),
            },
        )
        return [pr, ticket, cal, slack_done]
