from __future__ import annotations

from pathlib import Path

import pytest

from horus.commands import files
from horus.commands.init import initialize_project
from horus.manifest import load_manifest
from horus.utils.processes import ProcessEnvironment


def _identity_file(tmp_path: Path, name: str = "identity.age") -> Path:
    identity = tmp_path.parent / f"{tmp_path.name}-{name}"
    identity.write_text("AGE-SECRET-KEY-example\n")
    identity.chmod(0o600)
    return identity


def test_encrypt_register_keeps_source_and_registers_ciphertext(
    tmp_path: Path, monkeypatch
) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "credentials.yaml"
    source.write_text("database:\n  password: plaintext\n")
    identity = _identity_file(tmp_path)
    monkeypatch.setattr(files, "age_recipient_from_identity", lambda path, root: "age1example")
    monkeypatch.setattr(
        files, "sops_encrypt", lambda plaintext, destination, recipients, env=None: b"encrypted"
    )
    monkeypatch.setattr(
        files, "sops_decrypt", lambda path, env=None: b"database:\n    password: plaintext\n"
    )
    monkeypatch.setattr(files, "age_environment", lambda root: ProcessEnvironment({}, set()))

    files.encrypt_and_register(
        tmp_path,
        "credentials.yaml",
        "credentials.sops.yaml",
        tool="sops",
        recipient_files=[identity],
    )

    assert source.read_text() == "database:\n  password: plaintext\n"
    assert (tmp_path / "credentials.sops.yaml").read_bytes() == b"encrypted"
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert [entry.path for entry in manifest.files] == ["credentials.sops.yaml"]
    assert manifest.files[0].encryption.recipients == ["age1example"]


def test_encrypt_register_supports_ansible_vault(monkeypatch, tmp_path: Path) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "legacy.yaml"
    source.write_text("password: plaintext\n")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_NEW_PASSWORD", "must-not-be-used")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "existing-password")
    monkeypatch.setattr(files, "prompt_new_ansible_vault_password", lambda: "vault-password")
    monkeypatch.setattr(
        files, "ansible_vault_encrypt", lambda plaintext, password, workspace: b"vault-ciphertext"
    )
    monkeypatch.setattr(
        files,
        "ansible_vault_decrypt",
        lambda path, password, workspace: b"password: plaintext\n",
    )

    files.encrypt_and_register(tmp_path, "legacy.yaml", "legacy.vault", tool="ansible-vault")

    assert (tmp_path / "legacy.vault").read_bytes() == b"vault-ciphertext"
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert manifest.files[0].encryption.tool == "ansible-vault"
    assert source.read_text() == "password: plaintext\n"


def test_encrypt_register_rolls_back_if_manifest_write_fails(monkeypatch, tmp_path: Path) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "plain.yaml"
    source.write_text("password: plaintext\n")
    identity = _identity_file(tmp_path)
    monkeypatch.setattr(files, "age_recipient_from_identity", lambda path, root: "age1abc")
    monkeypatch.setattr(files, "sops_encrypt", lambda *args, **kwargs: b"ciphertext")
    monkeypatch.setattr(files, "sops_decrypt", lambda *args, **kwargs: b"password: plaintext\n")
    monkeypatch.setattr(files, "age_environment", lambda root: ProcessEnvironment({}, set()))
    original_atomic_write = files.atomic_write
    calls = 0

    def fail_manifest(path, content, mode=0o600):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("manifest update failed")
        return original_atomic_write(path, content, mode)

    monkeypatch.setattr(files, "atomic_write", fail_manifest)
    with pytest.raises(OSError, match="manifest update failed"):
        files.encrypt_and_register(
            tmp_path,
            "plain.yaml",
            "plain.sops.yaml",
            tool="sops",
            recipient_files=[identity],
        )
    assert not (tmp_path / "plain.sops.yaml").exists()
    assert load_manifest(tmp_path / "secrets" / "manifest.yaml").files == []


def test_encrypt_register_derives_recipient_from_age_key_file(
    monkeypatch, tmp_path: Path
) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "credentials.yaml"
    source.write_text("password: plaintext\n")
    captured: dict[str, object] = {}
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", "~/asdf.age")
    monkeypatch.setattr(
        files, "age_recipient_from_environment", lambda root: "age1derivedrecipient"
    )
    monkeypatch.setattr(files, "age_environment", lambda root: ProcessEnvironment({}, set()))

    def fake_encrypt(plaintext, destination, recipients, env=None):
        captured["recipients"] = recipients
        return b"encrypted"

    monkeypatch.setattr(files, "sops_encrypt", fake_encrypt)
    monkeypatch.setattr(files, "sops_decrypt", lambda path, env=None: b"password: plaintext\n")

    files.encrypt_and_register(
        tmp_path, "credentials.yaml", "credentials.sops.yaml", tool="sops"
    )

    assert captured["recipients"] == ["age1derivedrecipient"]
    assert (tmp_path / "credentials.sops.yaml").exists()


def test_encrypt_register_derives_recipients_from_explicit_identity_files(
    monkeypatch, tmp_path: Path
) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "credentials.yaml"
    source.write_text("password: plaintext\n")
    first_identity = _identity_file(tmp_path, "first.age")
    second_identity = _identity_file(tmp_path, "second.age")
    captured: dict[str, object] = {}
    identities = {first_identity: "age1first", second_identity: "age1second"}
    monkeypatch.setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-wrong")
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", "/wrong/identity.age")
    monkeypatch.setattr(
        files,
        "age_recipient_from_identity",
        lambda identity, root: identities[identity],
    )
    monkeypatch.setattr(
        files,
        "age_recipient_from_environment",
        lambda root: pytest.fail(
            "environment identity should not override explicit identity files"
        ),
    )
    monkeypatch.setattr(files, "age_environment", lambda root: ProcessEnvironment({}, set()))

    def fake_encrypt(plaintext, destination, recipients, env=None):
        captured["recipients"] = recipients
        captured["encryption_env"] = env
        return b"encrypted"

    def fake_decrypt(path, env=None):
        captured["verification_env"] = env
        return b"password: plaintext\n"

    monkeypatch.setattr(files, "sops_encrypt", fake_encrypt)
    monkeypatch.setattr(files, "sops_decrypt", fake_decrypt)

    files.encrypt_and_register(
        tmp_path,
        "credentials.yaml",
        "credentials.sops.yaml",
        tool="sops",
        recipient_files=[first_identity, second_identity],
    )

    assert captured["recipients"] == ["age1first", "age1second"]
    assert captured["encryption_env"] == ProcessEnvironment(
        {}, {"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"}
    )
    assert captured["verification_env"] == ProcessEnvironment(
        {"SOPS_AGE_KEY_FILE": str(first_identity.resolve())}, {"SOPS_AGE_KEY"}
    )
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert manifest.files[0].encryption.recipients == ["age1first", "age1second"]


def test_encrypt_register_expands_tilde_in_recipient_identity_file(
    monkeypatch, tmp_path: Path
) -> None:
    from horus.operations import sops

    project = tmp_path / "project"
    project.mkdir()
    initialize_project(project)
    source = project / "credentials.yaml"
    source.write_text("password: plaintext\n")
    identity = tmp_path / "asdf.age"
    identity.write_text("AGE-SECRET-KEY-example\n")
    identity.chmod(0o600)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("SOPS_AGE_KEY", "AGE-SECRET-KEY-wrong")
    monkeypatch.setenv("SOPS_AGE_KEY_FILE", "/wrong/identity.age")
    monkeypatch.setattr(
        sops,
        "run_checked_command",
        lambda arguments, **kwargs: b"age1asdfrecipient\n",
    )
    monkeypatch.setattr(
        files,
        "sops_encrypt",
        lambda plaintext, destination, recipients, env=None: b"encrypted",
    )
    verification_environments = []

    def fake_decrypt(path, env=None):
        verification_environments.append(env)
        return b"password: plaintext\n"

    monkeypatch.setattr(files, "sops_decrypt", fake_decrypt)
    monkeypatch.setattr(files, "age_environment", lambda root: ProcessEnvironment({}, set()))

    files.encrypt_and_register(
        project,
        "credentials.yaml",
        "credentials.sops.yaml",
        tool="sops",
        recipient_files=[Path("~/asdf.age")],
    )

    assert verification_environments == [
        ProcessEnvironment({"SOPS_AGE_KEY_FILE": str(identity)}, {"SOPS_AGE_KEY"})
    ]
    manifest = load_manifest(project / "secrets" / "manifest.yaml")
    assert manifest.files[0].encryption.recipients == ["age1asdfrecipient"]
