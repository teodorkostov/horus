from __future__ import annotations

from pathlib import Path

import pytest

from horus.errors import HorusError, SecurityError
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
    environment = age_environment(tmp_path)
    assert environment.values == {"SOPS_AGE_KEY": "AGE-SECRET-KEY-example"}
    assert environment.unset == set()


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


def test_ansible_vault_password_prefers_horus_environment_variable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from horus.utils.credentials import ansible_vault_password

    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "horus-password")
    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD", "ansible-password")

    assert ansible_vault_password() == "horus-password"
    assert "using the HORUS_ prefixed credentials" in capsys.readouterr().out


def test_ansible_vault_password_prefers_horus_password_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from horus.utils.credentials import ansible_vault_password

    horus_file = tmp_path / "horus-password"
    ansible_file = tmp_path / "ansible-password"
    horus_file.write_text("horus-file-password\n")
    ansible_file.write_text("ansible-file-password\n")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD_FILE", str(horus_file))
    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD_FILE", str(ansible_file))

    assert ansible_vault_password() == "horus-file-password"
    assert "using the HORUS_ prefixed credentials" in capsys.readouterr().out


def test_ansible_vault_password_reads_default_password_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from horus.utils.credentials import ansible_vault_password

    password_file = tmp_path / "vault-password"
    password_file.write_text("file-password\r\n")
    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD_FILE", str(password_file))

    assert ansible_vault_password() == "file-password"


def test_ansible_vault_password_uses_prompt_when_environment_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from horus.utils import credentials

    monkeypatch.setattr(credentials.click, "prompt", lambda *args, **kwargs: "prompted-password")

    assert credentials.ansible_vault_password() == "prompted-password"


def test_new_ansible_vault_password_always_prompts_even_if_environment_is_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from horus.utils import credentials

    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "existing-password")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_NEW_PASSWORD", "must-not-be-used")
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def prompt(*args, **kwargs):
        calls.append((args, kwargs))
        return "new-password"

    monkeypatch.setattr(credentials.click, "prompt", prompt)

    assert credentials.prompt_new_ansible_vault_password() == "new-password"
    assert calls[0][1] == {"hide_input": True, "confirmation_prompt": True}


def test_ansible_vault_password_rejects_missing_password_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from horus.utils.credentials import ansible_vault_password

    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD_FILE", "/missing/vault-password")

    with pytest.raises(HorusError, match="Unable to read the Ansible Vault password file"):
        ansible_vault_password()


def test_ansible_vault_password_reads_default_password_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from horus.utils.credentials import ansible_vault_password

    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD", "ansible-password")

    assert ansible_vault_password() == "ansible-password"
