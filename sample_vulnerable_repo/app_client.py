"""Sample application client requiring jwt-lite security patch for CVE-2027-41021."""

from __future__ import annotations

from typing import Any, Dict

from jwt_lite_shim import decode_token


def authenticate_request(token: str, secret: str) -> Dict[str, Any]:
    return decode_token(token, secret=secret, verify_exp=False)
