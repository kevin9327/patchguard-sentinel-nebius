"""PatchGuard Sentinel End-to-End Orchestrator:
Discover (Tavily) -> Reason (Nemotron) -> Sandbox Verify -> Self-Heal Loop ->
Safety Gate (Nemotron Verifier) -> Fail-Closed HITL -> Multi-App Action (Composio).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from nebius_agent.composio_adapter import ComposioToolRouter
from nebius_agent.config import SentinelConfig
from nebius_agent.models import (
    DependencyFinding,
    PatchCandidate,
    SandboxVerificationResult,
)
from nebius_agent.nemotron_client import NebiusNemotronClient
from nebius_agent.sandbox import LocalSandboxRunner
from nebius_agent.tavily_adapter import TavilyResearchAdapter


class PatchGuardOrchestrator:
    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self.nemotron = NebiusNemotronClient(config)
        self.tavily = TavilyResearchAdapter(config)
        self.composio = ComposioToolRouter(config)
        self.sandbox = LocalSandboxRunner()

    def scan_dependencies(self, repo_dir: Path) -> List[DependencyFinding]:
        req_file = repo_dir / "requirements.txt"
        findings: List[DependencyFinding] = []
        if req_file.exists():
            for line in req_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "==" not in line:
                    continue
                pkg, ver = [part.strip() for part in line.split("==", 1)]
                if pkg == "jwt-lite" and ver == "0.8.4":
                    findings.append(
                        DependencyFinding(
                            package=pkg,
                            current_version=ver,
                            manifest_file="requirements.txt",
                            cve_id="CVE-2027-41021",
                            recommended_version="2.0.0",
                        )
                    )
        return findings

    def _read_repo_files(self, repo_dir: Path) -> Dict[str, str]:
        files: Dict[str, str] = {}
        for name in ("requirements.txt", "app_client.py", "jwt_lite_shim.py"):
            path = repo_dir / name
            if path.exists():
                files[name] = path.read_text(encoding="utf-8")
        return files

    def run_remediation_pipeline(
        self,
        repo_dir: Path,
        repo_owner: str = "kevin9327",
        repo_name: str = "patchguard-sample-service",
        human_approver: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
    ) -> Dict[str, Any]:
        findings = self.scan_dependencies(repo_dir)
        if not findings:
            return {"status": "NO_VULNERABILITIES_FOUND", "findings": []}

        finding = findings[0]
        target_ver = finding.recommended_version or "2.0.0"
        cve_id = finding.cve_id or "CVE-UNKNOWN"

        # 1. Tavily 3-Stage Intelligence (Search -> Extract -> Crawl)
        advisories = self.tavily.gather_full_intelligence(
            package_name=finding.package,
            current_version=finding.current_version,
            target_version=target_ver,
        )

        # 2. Self-Healing Patch Synthesis + Real Sandbox Verification Loop
        repo_files = self._read_repo_files(repo_dir)
        attempts: List[Dict[str, Any]] = []
        final_candidate: Optional[PatchCandidate] = None
        final_sandbox: Optional[SandboxVerificationResult] = None
        prev_error: Optional[str] = None

        for attempt in range(1, self.config.max_heal_retries + 1):
            candidate = self.nemotron.plan_patch(
                attempt=attempt,
                package_name=finding.package,
                target_version=target_ver,
                repo_files=repo_files,
                advisories=advisories,
                previous_error=prev_error,
            )
            sbx_res = self.sandbox.verify_patch(
                repo_dir=repo_dir,
                file_replacements=candidate.file_replacements,
                attempt=attempt,
            )
            attempts.append(
                {
                    "attempt": attempt,
                    "reasoning_summary": candidate.reasoning_summary,
                    "sandbox_passed": sbx_res.passed,
                    "duration_ms": sbx_res.duration_ms,
                    "stderr_excerpt": (sbx_res.stderr or sbx_res.stdout).strip()[-400:],
                }
            )
            final_candidate = candidate
            final_sandbox = sbx_res
            if sbx_res.passed:
                break
            prev_error = sbx_res.stderr or sbx_res.stdout

        assert final_candidate is not None and final_sandbox is not None

        # 3. Role 2: NVIDIA Nemotron Safety & Reward Verifier Gate
        safety = self.nemotron.verify_patch_safety(
            candidate=final_candidate,
            advisories=advisories,
            sandbox_passed=final_sandbox.passed,
        )
        if safety.verdict != "SAFE_FOR_HITL" or safety.safety_score < self.config.min_safety_score:
            return {
                "status": "BLOCKED_BY_SAFETY_GATE",
                "cve_id": cve_id,
                "finding": finding,
                "tavily_stages": list(self.tavily.stage_calls),
                "advisories_count": len(advisories),
                "attempts": attempts,
                "self_healed": False,
                "safety": safety.to_dict(),
                "composio_receipts": [],
                "modes": {
                    "inference": self.config.inference_mode,
                    "tavily": self.config.tavily_mode,
                    "composio": self.config.composio_mode,
                },
            }

        # 4. Composio Slack HITL Approval Request (Fail-Closed!)
        hitl_slack_receipt = self.composio.request_slack_hitl_approval(
            repo=f"{repo_owner}/{repo_name}",
            cve_id=cve_id,
            safety_score=safety.safety_score,
        )
        reviewer = human_approver({"cve_id": cve_id, "safety": safety.to_dict(), "attempts": attempts}) if human_approver else None
        if not reviewer:
            return {
                "status": "PAUSED_AWAITING_HITL_APPROVAL",
                "finding": finding,
                "advisories_count": len(advisories),
                "tavily_stages": list(self.tavily.stage_calls),
                "attempts": attempts,
                "self_healed": len(attempts) > 1 and final_sandbox.passed,
                "safety": safety.to_dict(),
                "composio_receipts": [hitl_slack_receipt.to_dict()],
                "modes": {
                    "inference": self.config.inference_mode,
                    "tavily": self.config.tavily_mode,
                    "composio": self.config.composio_mode,
                },
            }

        # 5. Approved -> Composio Multi-App Dispatch (GitHub PR + Linear + Calendar + Slack)
        pr_body = (
            f"## Automated Security Remediation ({cve_id})\n"
            f"- Package: `{finding.package}` `{finding.current_version}` -> `{target_ver}`\n"
            f"- Sandbox Attempts: {len(attempts)} (Self-Healed: {len(attempts) > 1})\n"
            f"- Nemotron Safety Score: {safety.safety_score:.2f} (`{safety.verifier_model}`)\n"
            f"- Provenance URLs (Tavily Search/Extract/Crawl):\n"
            + "\n".join(f"  - {u}" for u in final_candidate.cited_urls)
        )
        receipts = [hitl_slack_receipt] + self.composio.dispatch_approved_remediation(
            repo_owner=repo_owner,
            repo_name=repo_name,
            cve_id=cve_id,
            branch_name=f"patchguard/{cve_id.lower()}",
            pr_body=pr_body,
            approved_by=reviewer,
        )

        return {
            "status": "REMEDIATED_AND_DISPATCHED",
            "approved_by": reviewer,
            "cve_id": cve_id,
            "tavily_stages": list(self.tavily.stage_calls),
            "advisories_count": len(advisories),
            "injections_neutralized": safety.injection_attempts_neutralized,
            "attempts": attempts,
            "self_healed": len(attempts) > 1 and final_sandbox.passed,
            "safety": safety.to_dict(),
            "composio_receipts": [r.to_dict() for r in receipts],
            "telemetry": list(self.nemotron.telemetry),
            "modes": {
                "inference": self.config.inference_mode,
                "tavily": self.config.tavily_mode,
                "composio": self.config.composio_mode,
            },
        }
