from __future__ import annotations

import os
import subprocess  # noqa: S404 - execution is constrained to argument arrays and shell=False
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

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
    env: Mapping[str, str | None] | None = None,
    input_data: bytes | None = None,
    timeout: float = 120,
) -> ProcessResult:
    if not arguments:
        raise ValueError("External command arguments cannot be empty")
    process_environment = os.environ.copy()
    if env is not None:
        for name, value in env.items():
            if value is None:
                process_environment.pop(name, None)
            else:
                process_environment[name] = value
    try:
        completed = subprocess.run(  # noqa: S603 - fixed executable names, shell=False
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


def run_checked_command(
    arguments: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str | None] | None = None,
    input_data: bytes | None = None,
    timeout: float = 120,
) -> bytes:
    result = run_command(
        arguments, cwd=cwd, env=env, input_data=input_data, timeout=timeout
    )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise ProcessError(
            f"{arguments[0]} failed (exit {result.returncode}): {detail or 'no details'}"
        )
    return result.stdout
