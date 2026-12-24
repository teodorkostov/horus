from __future__ import annotations

import os
import stat
from pathlib import Path

from horus.errors import SecurityError


def age_environment(project_root: Path) -> dict[str, str]:
    environment: dict[str, str] = {}
    identity = os.environ.get("SOPS_AGE_KEY")
    identity_file = os.environ.get("SOPS_AGE_KEY_FILE")
    if identity:
        environment["SOPS_AGE_KEY"] = identity
    if identity_file:
        candidate = Path(identity_file).expanduser()
        project = project_root.resolve()
        if candidate.absolute() == project or project in candidate.absolute().parents:
            raise SecurityError(
                "Private age identities must be stored outside the project directory"
            )
        path = candidate.resolve(strict=True)
        if path == project or project in path.parents:
            raise SecurityError(
                "Private age identities must be stored outside the project directory"
            )
        if not path.is_file():
            raise SecurityError("SOPS_AGE_KEY_FILE must refer to a regular file")
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise SecurityError(
                "Age identity file permissions must not allow group or other access"
            )
        environment["SOPS_AGE_KEY_FILE"] = str(path)
    return environment
