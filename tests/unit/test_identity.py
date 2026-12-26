from __future__ import annotations

from pathlib import Path

import pytest

from horus.commands import identity
from horus.errors import HorusError
from horus.manifest import dump_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest


def _project(root: Path, recipients: tuple[str, ...]) -> None:
    (root / "secrets").mkdir()
    entry = FileEntry("config.sops.yaml", EncryptionInfo("sops", "age", "yaml", recipients))
    (root / "secrets" / "manifest.yaml").write_text(
        dump_manifest(Manifest("project", (entry,)))
    )
    source = root / entry.path
    source.write_bytes(b"old-ciphertext")


def test_add_identity_delegates_to_shared_recipient_update(monkeypatch, tmp_path: Path) -> None:
    _project(tmp_path, ("age1old",))
    identity_file = tmp_path.parent / "new.age"
    calls: dict[str, object] = {}
    monkeypatch.setattr(identity, "age_recipient_from_identity", lambda path, root: "age1new")
    monkeypatch.setattr(
        identity,
        "change_sops_identity",
        lambda root, path, recipients, **kwargs: calls.update(
            root=root, path=path, recipients=recipients, **kwargs
        ),
    )

    assert identity.add_identity(tmp_path, "config.sops.yaml", identity_file) == "age1new"
    assert calls == {
        "root": tmp_path,
        "path": FileEntry("config.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",))),
        "recipients": ["age1old", "age1new"],
    }


def test_remove_identity_delegates_to_shared_recipient_update(monkeypatch, tmp_path: Path) -> None:
    _project(tmp_path, ("age1old", "age1new"))
    identity_file = tmp_path.parent / "old.age"
    calls: dict[str, object] = {}
    monkeypatch.setattr(identity, "age_recipient_from_identity", lambda path, root: "age1old")
    monkeypatch.setattr(
        identity,
        "change_sops_identity",
        lambda root, path, recipients, **kwargs: calls.update(
            root=root, path=path, recipients=recipients, **kwargs
        ),
    )

    assert identity.remove_identity(tmp_path, "config.sops.yaml", identity_file) == "age1old"
    assert calls == {
        "root": tmp_path,
        "path": FileEntry(
            "config.sops.yaml",
            EncryptionInfo("sops", "age", "yaml", ("age1old", "age1new")),
        ),
        "recipients": ["age1new"],
        "decryption_identity": identity_file,
    }


def test_remove_identity_rejects_last_recipient(monkeypatch, tmp_path: Path) -> None:
    _project(tmp_path, ("age1old",))
    monkeypatch.setattr(identity, "age_recipient_from_identity", lambda path, root: "age1old")
    monkeypatch.setattr(
        identity, "change_sops_identity", lambda *args, **kwargs: pytest.fail("must not update")
    )

    with pytest.raises(HorusError, match="last age recipient"):
        identity.remove_identity(tmp_path, "config.sops.yaml", tmp_path.parent / "old.age")


def test_add_identity_rejects_duplicate_recipient(monkeypatch, tmp_path: Path) -> None:
    _project(tmp_path, ("age1old",))
    monkeypatch.setattr(identity, "age_recipient_from_identity", lambda path, root: "age1old")
    monkeypatch.setattr(
        identity, "change_sops_identity", lambda *args, **kwargs: pytest.fail("must not update")
    )

    with pytest.raises(HorusError, match="already registered"):
        identity.add_identity(tmp_path, "config.sops.yaml", tmp_path.parent / "old.age")


def test_identity_change_rejects_non_sops_file(tmp_path: Path) -> None:
    (tmp_path / "secrets").mkdir()
    entry = FileEntry("vault.yml", EncryptionInfo("ansible-vault", format="opaque"))
    (tmp_path / "secrets" / "manifest.yaml").write_text(
        dump_manifest(Manifest("project", (entry,)))
    )

    with pytest.raises(HorusError, match="SOPS age files"):
        identity.add_identity(tmp_path, "vault.yml", tmp_path.parent / "identity.age")
