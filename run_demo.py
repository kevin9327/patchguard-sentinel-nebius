"""One-command end-to-end demo of PatchGuard Sentinel:
  - Tavily 3-Stage Intelligence (Search -> Extract -> Crawl)
  - NVIDIA Nemotron Reasoning Planner on Nebius Token Factory
  - Isolated Local Sandbox Verification + Self-Healing Retry Loop (Attempt 1 Fail -> Attempt 2 Pass)
  - NVIDIA Nemotron Safety/Reward Verifier (Prompt-Injection Neutralization)
  - Composio Tool Router v3.1 (Slack HITL -> GitHub PR + Linear Ticket + Google Calendar + Slack Update)
Runs immediately with ZERO API keys via Mock Fallback, or live when .env keys are set.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

from nebius_agent.config import SentinelConfig
from nebius_agent.orchestrator import PatchGuardOrchestrator


def run_demo(verbose: bool = True, auto_approve: bool = True) -> Dict[str, Any]:
    root = Path(__file__).resolve().parent
    config = SentinelConfig.from_env(env_file=root / ".env")
    orchestrator = PatchGuardOrchestrator(config)
    sample_repo = root / "sample_vulnerable_repo"

    approver = (lambda _ctx: "kevin9327 (Maintainer)") if auto_approve else None
    report = orchestrator.run_remediation_pipeline(
        repo_dir=sample_repo,
        repo_owner="kevin9327",
        repo_name="patchguard-sample-service",
        human_approver=approver,
    )

    if verbose:
        print("=" * 80)
        print("  PATCHGUARD SENTINEL — NEBIUS AI BUILDER HACKATHON ($50K+) DEMO")
        print("=" * 80)
        print(f"Modes           : {report['modes']}")
        print(f"Status          : {report['status']} | CVE: {report.get('cve_id', 'CVE-2027-41021')}")
        print(f"Tavily Stages   : {report['tavily_stages']} ({report['advisories_count']} evidence items)")
        print(f"Injections Cut  : {report.get('injections_neutralized', [])}")
        print("\n--- Self-Healing Verification Loop (Real Isolated Python Sandbox) ---")
        for att in report["attempts"]:
            verdict = "PASS" if att["sandbox_passed"] else "FAIL (triggering self-heal)"
            print(f"  Attempt {att['attempt']}: {verdict} ({att['duration_ms']} ms)")
            print(f"    Plan: {att['reasoning_summary']}")
            if not att["sandbox_passed"]:
                last_line = att["stderr_excerpt"].splitlines()[-1] if att["stderr_excerpt"] else ""
                print(f"    Captured Sandbox Error: {last_line}")

        safety = report["safety"]
        print("\n--- NVIDIA Nemotron Safety / Reward Verifier ---")
        print(
            f"  Model: {safety['verifier_model']} | Verdict: {safety['verdict']} | "
            f"Safety={safety['safety_score']:.2f}, HallucinationRisk={safety['hallucination_risk']:.2f}"
        )

        print("\n--- Composio Tool Router v3.1 Multi-App Receipts ---")
        for rec in report["composio_receipts"]:
            print(f"  [{rec['toolkit'].upper():14s}] {rec['tool_slug']:28s} -> {rec['external_id']} ({rec['status']})")

        print("\nSelf-Healed:", report["self_healed"], "| Approved By:", report.get("approved_by", "PENDING"))

    return report


if __name__ == "__main__":
    out = run_demo(verbose=True, auto_approve=True)
    ok = out["status"] == "REMEDIATED_AND_DISPATCHED" and out["self_healed"] is True
    sys.exit(0 if ok else 1)
