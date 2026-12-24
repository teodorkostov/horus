from __future__ import annotations

from pathlib import Path

from horus.commands import rotation
from horus.manifest import dump_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest


def _project(root: Path, entry: FileEntry) -> Path:
    (root / "secrets").mkdir()
    (root / "secrets" / "manifest.yaml").write_text(dump_manifest(Manifest("project", (entry,))))
    source = root / entry.path
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(b"ciphertext")
    return source


def test_rotate_one_updates_registered_file(monkeypatch, tmp_path: Path) -> None:
    entry = FileEntry("db.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",)))
    source = _project(tmp_path, entry)
    monkeypatch.setattr(rotation, "age_environment", lambda root: {})
    monkeypatch.setattr(rotation, "age_rotate_sops_file", lambda *args, **kwargs: b"rotated")
    monkeypatch.setattr(
        rotation,
        "replace_encrypted_file_and_manifest",
        lambda root, path, ciphertext, updated: path.write_bytes(ciphertext),
    )
    rotation.rotate_one(tmp_path, entry.path)
    assert source.read_bytes() == b"rotated"


def test_rotate_one_rejects_symlinked_encrypted_file(tmp_path: Path) -> None:
    entry = FileEntry("db.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",)))
    _project(tmp_path, entry)
    source = tmp_path / entry.path
    target = tmp_path / "real-file"
    source.rename(target)
    source.symlink_to(target)
    try:
        rotation.rotate_one(tmp_path, entry.path)
    except Exception as error:
        assert "must not be symlinks" in str(error)
    else:
        raise AssertionError("Expected symlink rejection")


def test_rotate_one_rejects_private_identity_with_unsafe_permissions(
    monkeypatch, tmp_path: Path
) -> None:
    from horus.errors import SecurityError

    entry = FileEntry("db.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",)))
    _project(tmp_path, entry)
    identity = tmp_path.parent / "loose-identity"
    identity.write_text("identity")
    identity.chmod(0o644)
    monkeypatch.setattr(rotation, "age_environment", lambda root: {})

    def reject_identity(path, root):
        raise SecurityError("Age identity file permissions must not allow group or other access")

    monkeypatch.setattr(rotation, "age_recipient_from_identity", reject_identity)
    try:
        rotation.rotate_one(
            tmp_path, entry.path, recipients=("age1new",), new_identity=identity
        )
    except SecurityError as error:
        assert "permissions" in str(error)
    else:
        raise AssertionError("Expected identity permission rejection")
