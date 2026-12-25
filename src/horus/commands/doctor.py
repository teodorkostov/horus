from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from horus.errors import SecurityError
from horus.operations.temporary import is_tmpfs

REQUIRED_TOOLS = ("sops", "age", "age-keygen", "ansible-vault")
OPTIONAL_TOOLS = ("vault", "bao")


@dataclass(frozen=True, slots=True)
class EnvironmentCheck:
    name: str
    available: bool
    detail: str


def inspect_environment() -> list[EnvironmentCheck]:
    results: list[EnvironmentCheck] = []
    for tool in REQUIRED_TOOLS:
        location = shutil.which(tool)
        results.append(EnvironmentCheck(tool, location is not None, location or "not found"))
    for tool in OPTIONAL_TOOLS:
        location = shutil.which(tool)
        results.append(EnvironmentCheck(tool, True, location or "optional; not found"))
    temporary_path = Path("/dev/shm")
    try:
        safe = temporary_path.is_dir() and is_tmpfs(temporary_path)
    except SecurityError:
        safe = False
    detail = "available" if safe else "not a verified tmpfs"
    results.append(EnvironmentCheck("/dev/shm tmpfs", safe, detail))
    return results
