"""Isolated local sandbox runner that copies the target repository into a clean
temporary directory, applies candidate patches, and executes its real unit test suite.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict

from nebius_agent.models import SandboxVerificationResult


class LocalSandboxRunner:
    def __init__(self, python_executable: str | None = None) -> None:
        self.python_executable = python_executable or sys.executable

    def verify_patch(
        self,
        repo_dir: Path,
        file_replacements: Dict[str, str],
        attempt: int,
    ) -> SandboxVerificationResult:
        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="patchguard_sbx_") as tmp:
            work_dir = Path(tmp) / "repo"
            shutil.copytree(repo_dir, work_dir)
            for rel_path, new_content in file_replacements.items():
                target = (work_dir / rel_path).resolve()
                # Prevent path traversal outside sandbox copy
                if work_dir.resolve() not in target.parents and target != work_dir.resolve():
                    raise ValueError(f"Sandbox path traversal blocked: {rel_path}")
                target.write_text(new_content, encoding="utf-8")

            proc = subprocess.run(
                [self.python_executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-v"],
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=20,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return SandboxVerificationResult(
                attempt=attempt,
                passed=(proc.returncode == 0),
                return_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=elapsed_ms,
            )
