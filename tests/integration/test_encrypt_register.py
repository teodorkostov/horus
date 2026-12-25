from __future__ import annotations

from pathlib import Path

from horus.commands import files
from horus.commands.init import initialize_project
from horus.manifest import load_manifest


def test_encrypt_register_keeps_source_and_registers_ciphertext(tmp_path: Path, monkeypatch) -> None:
    initialize_project(tmp_path)
    source = tmp_path / "credentials.yaml"
    source.write_text("database:\n  password: plaintext\n")
    monkeypatch.setattr(files, "sops_encrypt", lambda plaintext, destination, recipients, env=None: b"encrypted")
    monkeypatch.setattr(files, "sops_decrypt", lambda path, env=None: b"database:\n  password: plaintext\n")
    monkeypatch.setattr(files, "age_environment", lambda root: {})

    files.encrypt_and_register(
        tmp_path,
        "credentials.yaml",
        "credentials.sops.yaml",
        tool="sops",
        recipients=("age1example",),
    )

    assert source.read_text() == "database:\n  password: plaintext\n"
    assert (tmp_path / "credentials.sops.yaml").read_bytes() == b"encrypted"
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert [entry.path for entry in manifest.files] == ["credentials.sops.yaml"]


def test_encrypt_register_supports_ansible_vault(monkeypatch, tmp_path: Path) -> None:
    from horus.commands import files

    initialize_project(tmp_path)
    source = tmp_path / "legacy.yaml"
    source.write_text("password: plaintext\n")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_NEW_PASSWORD", "must-not-be-used")
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "existing-password")
    monkeypatch.setattr(files, "prompt_new_ansible_vault_password", lambda: "vault-password")
    monkeypatch.setattr(files, "ansible_vault_encrypt", lambda plaintext, password, workspace: b"vault-ciphertext")
    monkeypatch.setattr(files, "ansible_vault_decrypt", lambda path, password, workspace: b"password: plaintext\n")

    files.encrypt_and_register(tmp_path, "legacy.yaml", "legacy.vault", tool="ansible-vault")

    assert (tmp_path / "legacy.vault").read_bytes() == b"vault-ciphertext"
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert manifest.files[0].encryption.tool == "ansible-vault"
    assert source.read_text() == "password: plaintext\n"


def test_encrypt_register_rolls_back_if_manifest_write_fails(monkeypatch, tmp_path: Path) -> None:
    from horus.commands import files

    initialize_project(tmp_path)
    source = tmp_path / "plain.yaml"
    source.write_text("password: plaintext\n")
    monkeypatch.setattr(files, "sops_encrypt", lambda *args, **kwargs: b"ciphertext")
    monkeypatch.setattr(files, "sops_decrypt", lambda *args, **kwargs: b"password: plaintext\n")
    monkeypatch.setattr(files, "age_environment", lambda root: {})
    original_atomic_write = files.atomic_write
    calls = 0

    def fail_manifest(path, content, mode=0o600):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("manifest update failed")
        return original_atomic_write(path, content, mode)

    monkeypatch.setattr(files, "atomic_write", fail_manifest)
    import pytest

    with pytest.raises(OSError, match="manifest update failed"):
        files.encrypt_and_register(
            tmp_path, "plain.yaml", "plain.sops.yaml", tool="sops", recipients=("age1abc",)
        )
    assert not (tmp_path / "plain.sops.yaml").exists()
    assert load_manifest(tmp_path / "secrets" / "manifest.yaml").files == []
