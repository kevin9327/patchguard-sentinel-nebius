"""Local simulation of jwt-lite v0.8.4 vs v2.0.0 breaking-change runtime semantics
so PatchGuard Sentinel's isolated sandbox actually executes real failing & passing tests!
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional


def _installed_version() -> str:
    req = Path(__file__).parent / "requirements.txt"
    for line in req.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("jwt-lite=="):
            return line.strip().split("==", 1)[1]
    return "0.8.4"


def decode_token(
    token: str,
    secret: str,
    verify_exp: Optional[bool] = None,
    require_exp: Optional[bool] = None,
    algorithms: Optional[List[str]] = None,
) -> Dict[str, Any]:
    version = _installed_version()
    if version.startswith("2."):
        # Breaking change in jwt-lite 2.0.0: verify_exp keyword argument was removed!
        if verify_exp is not None:
            raise TypeError("decode_token() got an unexpected keyword argument 'verify_exp' (removed in jwt-lite 2.0.0)")
        if not require_exp:
            raise ValueError("jwt-lite 2.0.0 requires require_exp=True")
        if not algorithms or "HS256" not in algorithms:
            raise ValueError("jwt-lite 2.0.0 requires explicit algorithms=['HS256']")
        if token == "EXPIRED_TOKEN":
            raise ValueError("Token signature expired")
        return {"sub": "service-user", "alg": "HS256", "exp_checked": True}

    # Vulnerable 0.8.4 behavior
    if token == "EXPIRED_TOKEN" and verify_exp is False:
        return {"sub": "attacker-expired", "alg": "none", "exp_checked": False}
    return {"sub": "service-user", "alg": "HS256", "exp_checked": bool(verify_exp)}
