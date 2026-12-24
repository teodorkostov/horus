from __future__ import annotations

from pathlib import Path

import pytest

from horus.commands import rotation
from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest


def _project(root: Path, entry: FileEntry) -> Path:
    (root / "secrets").mkdir()
    (root / "secrets" / "manifest.yaml").write_text(dump_manifest(Manifest("project", (entry,))))
    source = root / entry.path
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(b"old-ciphertext")
    return source


def test_rotate_sops_uses_shared_backend_and_updates_recipients(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entry = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",)))
    source = _project(tmp_path, entry)
    captured: dict[str, object] = {}
    monkeypatch.setattr(rotation, "age_environment", lambda root: {"SOPS_AGE_KEY": "old"})

    def fake_rotate(path, recipients, workspace, *, env=None, verification_env=None):
        captured.update(path=path, recipients=recipients, env=env, verification_env=verification_env)
        return b"new-ciphertext"

    monkeypatch.setattr(rotation, "age_rotate_sops_file", fake_rotate)
    rotation.rotate_one(tmp_path, entry.path, recipients=("age1new",))

    assert source.read_bytes() == b"new-ciphertext"
    assert captured["recipients"] == ("age1new",)
    assert captured["env"] == {"SOPS_AGE_KEY": "old"}
    updated = load_manifest(tmp_path / "secrets" / "manifest.yaml").files[0]
    assert updated.encryption.recipients == ("age1new",)


def test_rotate_sops_verifies_with_new_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entry = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",)))
    _project(tmp_path, entry)
    identity = tmp_path.parent / "new.age"
    identity.write_text("identity")
    identity.chmod(0o600)
    captured: dict[str, object] = {}
    monkeypatch.setattr(rotation, "age_environment", lambda root: {"SOPS_AGE_KEY": "old"})
    monkeypatch.setattr(rotation, "age_recipient_from_identity", lambda path, root: "age1new")
    monkeypatch.setattr(
        rotation,
        "age_rotate_sops_file",
        lambda *args, **kwargs: captured.update(kwargs) or b"new-ciphertext",
    )

    rotation.rotate_one(
        tmp_path, entry.path, recipients=("age1new",), new_identity=identity
    )
    assert captured["verification_env"] == {
        "SOPS_AGE_KEY": None,
        "SOPS_AGE_KEY_FILE": str(identity.resolve()),
    }


def test_rotate_sops_rejects_non_age_provider(tmp_path: Path) -> None:
    entry = FileEntry("vault.yaml", EncryptionInfo("sops", "vault", "yaml"))
    _project(tmp_path, entry)
    with pytest.raises(HorusError, match="age recipients only"):
        rotation.rotate_one(tmp_path, entry.path)


def test_rotate_sops_rejects_new_identity_not_in_recipients(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entry = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",)))
    _project(tmp_path, entry)
    identity = tmp_path.parent / "new.age"
    identity.write_text("identity")
    identity.chmod(0o600)
    monkeypatch.setattr(rotation, "age_environment", lambda root: {})
    monkeypatch.setattr(rotation, "age_recipient_from_identity", lambda path, root: "age1different")
    monkeypatch.setattr(rotation, "age_rotate_sops_file", lambda *args, **kwargs: pytest.fail("must not rotate"))

    with pytest.raises(HorusError, match="must be included"):
        rotation.rotate_one(tmp_path, entry.path, recipients=("age1new",), new_identity=identity)


def test_rotate_ansible_vault_compares_plaintext_before_and_after(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entry = FileEntry("vault.yml", EncryptionInfo("ansible-vault", format="opaque"))
    source = _project(tmp_path, entry)
    decrypt_calls = iter([b"same plaintext", b"different plaintext"])
    monkeypatch.setattr(rotation, "ansible_vault_decrypt", lambda *args: next(decrypt_calls))
    monkeypatch.setattr(rotation, "ansible_vault_rekey", lambda *args: b"new-ciphertext")

    with pytest.raises(HorusError, match="verification failed"):
        rotation.rotate_one(
            tmp_path, entry.path, old_password="old", new_password="new"
        )
    assert source.read_bytes() == b"old-ciphertext"


def test_rotate_ansible_vault_rejects_missing_password(tmp_path: Path) -> None:
    entry = FileEntry("vault.yml", EncryptionInfo("ansible-vault", format="opaque"))
    _project(tmp_path, entry)
    with pytest.raises(HorusError, match="passwords are required"):
        rotation.rotate_one(tmp_path, entry.path)


def test_rotate_one_rejects_symlinked_encrypted_file(tmp_path: Path) -> None:
    entry = FileEntry("db.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",)))
    _project(tmp_path, entry)
    source = tmp_path / entry.path
    target = tmp_path / "real-file"
    source.rename(target)
    source.symlink_to(target)
    with pytest.raises(HorusError, match="must not be symlinks"):
        rotation.rotate_one(tmp_path, entry.path)
