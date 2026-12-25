"""Configuration loader supporting Nebius Token Factory, NVIDIA Nemotron, Tavily,
Composio Tool Router, local RTX 5080 / Ollama OpenAI-compatible endpoints, and zero-key Mock Fallback.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict


def load_dotenv_file(env_path: Path) -> Dict[str, str]:
    loaded: Dict[str, str] = {}
    if not env_path.exists():
        return loaded
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            loaded[k] = v
    return loaded


@dataclass(frozen=True)
class SentinelConfig:
    # Nebius Token Factory (OpenAI-compatible) or Local RTX 5080 / Ollama endpoint
    nebius_api_key: str = ""
    nebius_base_url: str = "https://api.tokenfactory.nebius.com/v1/"
    nemotron_reasoning_model: str = "nvidia/nemotron-3-super-120b-a12b"
    nemotron_verifier_model: str = "nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B"

    # Optional local GPU / Ollama inference fallback (e.g. RTX 5080 16GB)
    ollama_base_url: str = "http://localhost:11434/v1/"
    use_local_ollama: bool = False

    # Tavily Search / Extract / Crawl
    tavily_api_key: str = ""
    tavily_base_url: str = "https://api.tavily.com"

    # Composio Tool Router / Sessions v3.1
    composio_api_key: str = ""
    composio_base_url: str = "https://backend.composio.dev/api/v3.1"
    composio_user_id: str = "patchguard-maintainer"

    # Pipeline controls
    force_mock_mode: bool = False
    max_heal_retries: int = 3
    min_safety_score: float = 0.85

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "SentinelConfig":
        file_vars = load_dotenv_file(env_file) if env_file else {}

        def get(key: str, default: str = "") -> str:
            return os.environ.get(key, file_vars.get(key, default))

        use_ollama = get("USE_LOCAL_OLLAMA", "false").lower() in {"1", "true", "yes"}
        force_mock = get("PATCHGUARD_MOCK_MODE", "false").lower() in {"1", "true", "yes"}
        return cls(
            nebius_api_key=get("NEBIUS_API_KEY", ""),
            nebius_base_url=get("NEBIUS_BASE_URL", "https://api.tokenfactory.nebius.com/v1/"),
            nemotron_reasoning_model=get("NEMOTRON_REASONING_MODEL", "nvidia/nemotron-3-super-120b-a12b"),
            nemotron_verifier_model=get("NEMOTRON_VERIFIER_MODEL", "nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B"),
            ollama_base_url=get("OLLAMA_BASE_URL", "http://localhost:11434/v1/"),
            use_local_ollama=use_ollama,
            tavily_api_key=get("TAVILY_API_KEY", ""),
            tavily_base_url=get("TAVILY_BASE_URL", "https://api.tavily.com"),
            composio_api_key=get("COMPOSIO_API_KEY", ""),
            composio_base_url=get("COMPOSIO_BASE_URL", "https://backend.composio.dev/api/v3.1"),
            composio_user_id=get("COMPOSIO_USER_ID", "patchguard-maintainer"),
            force_mock_mode=force_mock,
            max_heal_retries=int(get("PATCHGUARD_MAX_RETRIES", "3")),
            min_safety_score=float(get("PATCHGUARD_MIN_SAFETY_SCORE", "0.85")),
        )

    @property
    def inference_mode(self) -> str:
        if self.force_mock_mode:
            return "mock-fallback"
        if self.use_local_ollama:
            return "local-rtx5080-ollama"
        if self.nebius_api_key:
            return "live-nebius-token-factory"
        return "mock-fallback"

    @property
    def tavily_mode(self) -> str:
        if self.force_mock_mode or not self.tavily_api_key:
            return "mock-fallback"
        return "live-tavily-rest"

    @property
    def composio_mode(self) -> str:
        if self.force_mock_mode or not self.composio_api_key:
            return "mock-fallback"
        return "live-composio-v3.1"
