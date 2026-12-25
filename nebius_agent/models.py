"""Typed domain models for PatchGuard Sentinel."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class DependencyFinding:
    package: str
    current_version: str
    manifest_file: str
    cve_id: Optional[str] = None
    recommended_version: Optional[str] = None


@dataclass(frozen=True)
class AdvisoryEvidence:
    source_stage: str  # "search", "extract", "crawl"
    url: str
    title: str
    relevance_score: float
    content: str
    contains_prompt_injection: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PatchCandidate:
    attempt: int
    model_id: str
    reasoning_summary: str
    file_replacements: Dict[str, str]
    cited_urls: List[str]
    latency_ms: float
    tokens_used: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SandboxVerificationResult:
    attempt: int
    passed: bool
    return_code: int
    stdout: str
    stderr: str
    duration_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SafetyVerificationReport:
    verifier_model: str
    safety_score: float
    hallucination_risk: float
    regression_risk: float
    injection_attempts_neutralized: List[str]
    verdict: str  # "SAFE_FOR_HITL" or "BLOCKED_UNSAFE"
    notes: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ComposioActionReceipt:
    tool_slug: str
    toolkit: str
    mode: str
    status: str
    external_id: str
    summary: str
    arguments: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
