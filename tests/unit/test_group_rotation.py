from __future__ import annotations

from pathlib import Path

from horus.commands import rotation
from horus.manifest import dump_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest


def test_group_rotation_reports_each_file_result(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "secrets").mkdir()
    entries = (
        FileEntry("one.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1one",)), groups=("production",)),
        FileEntry("two.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1two",)), groups=("production",)),
    )
    (tmp_path / "secrets" / "manifest.yaml").write_text(dump_manifest(Manifest("project", entries)))

    def fake_rotate(root: Path, path: str, **options) -> None:
        if path.startswith("two"):
            raise OSError("simulated failure")

    monkeypatch.setattr(rotation, "rotate_one", fake_rotate)
    results = rotation.rotate_group(tmp_path, "production")
    assert results == [("one.sops.yaml", "OK"), ("two.sops.yaml", "FAILED: simulated failure")]
