from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from horus.errors import ProcessError


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


def run_command(
    arguments: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    input_data: bytes | None = None,
    timeout: float = 120,
) -> ProcessResult:
    if not arguments:
        raise ValueError("External command arguments cannot be empty")
    process_environment = os.environ.copy()
    if env is not None:
        process_environment.update(env)
    try:
        completed = subprocess.run(
            list(arguments),
            cwd=cwd,
            env=process_environment,
            input=input_data,
            capture_output=True,
            check=False,
            shell=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProcessError(f"Could not execute {arguments[0]}: {error}") from error
    return ProcessResult(completed.returncode, completed.stdout, completed.stderr)
