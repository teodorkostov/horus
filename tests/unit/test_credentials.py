from __future__ import annotations

from pathlib import Path

import pytest

from horus.errors import SecurityError
from horus.utils.credentials import age_environment


def test_age_identity_file_must_be_outside_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    identity = project / "identity.txt"
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o600)
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(identity))
    with pytest.raises(SecurityError, match="outside the project"):
        age_environment(project)


def test_age_identity_file_requires_restrictive_permissions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    identity = tmp_path / "identity.txt"
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o644)
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(identity))
    with pytest.raises(SecurityError, match="permissions"):
        age_environment(project)


def test_age_environment_preserves_user_identity_string(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-example")
    assert age_environment(tmp_path) == {"SOPS_AGE_KEY": "AGE-SECRET-KEY-example"}


def test_age_identity_symlink_inside_project_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    external = tmp_path / "external-identity"
    external.write_text("AGE-SECRET-KEY-example")
    external.chmod(0o600)
    link = project / "identity"
    link.symlink_to(external)
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", str(link))
    with pytest.raises(SecurityError, match="outside the project"):
        age_environment(project)
