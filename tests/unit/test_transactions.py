from __future__ import annotations

from pathlib import Path

import pytest

from horus.errors import HorusError
from horus.manifest import dump_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest
from horus.operations import transactions


def test_file_and_manifest_updated_together(tmp_path: Path) -> None:
    (tmp_path / "secrets").mkdir()
    source = tmp_path / "secrets.sops.yaml"
    source.write_bytes(b"old-ciphertext")
    entry = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",)))
    manifest_path = tmp_path / "secrets" / "manifest.yaml"
    manifest_path.write_text(dump_manifest(Manifest("project", (entry,))))
    updated = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1new",)))
    transactions.replace_encrypted_file_and_manifest(tmp_path, source, b"new-ciphertext", updated)
    assert source.read_bytes() == b"new-ciphertext"
    assert "age1new" in manifest_path.read_text()


def test_manifest_failure_rolls_back_ciphertext(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "secrets").mkdir()
    source = tmp_path / "secrets.sops.yaml"
    source.write_bytes(b"old-ciphertext")
    entry = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1old",)))
    manifest_path = tmp_path / "secrets" / "manifest.yaml"
    manifest_path.write_text(dump_manifest(Manifest("project", (entry,))))
    original_atomic_write = transactions.atomic_write
    calls = 0

    def fail_manifest(path: Path, content: bytes, mode: int = 0o600) -> None:
        nonlocal calls
        calls += 1
        if path == manifest_path and calls == 2:
            raise OSError("simulated manifest failure")
        original_atomic_write(path, content, mode)

    monkeypatch.setattr(transactions, "atomic_write", fail_manifest)
    updated = FileEntry("secrets.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1new",)))
    with pytest.raises(OSError, match="simulated"):
        transactions.replace_encrypted_file_and_manifest(tmp_path, source, b"new-ciphertext", updated)
    assert source.read_bytes() == b"old-ciphertext"
    assert "age1old" in manifest_path.read_text()
