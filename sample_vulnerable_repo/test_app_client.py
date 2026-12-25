"""Unit tests verifying BOTH CVE-2027-41021 remediation AND jwt-lite 2.0.0 compatibility."""

from __future__ import annotations

import unittest
from pathlib import Path

from app_client import authenticate_request


class TestAppClientSecurity(unittest.TestCase):
    def test_valid_token_authenticates(self) -> None:
        claims = authenticate_request("VALID_TOKEN", secret="demo-secret")
        self.assertEqual(claims["sub"], "service-user")
        self.assertTrue(claims["exp_checked"])

    def test_expired_token_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            authenticate_request("EXPIRED_TOKEN", secret="demo-secret")

    def test_requirements_pinned_to_patched_major_version(self) -> None:
        req = (Path(__file__).parent / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("jwt-lite==2.0.0", req)


if __name__ == "__main__":
    unittest.main()
