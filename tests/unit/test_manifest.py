from pathlib import Path

import pytest

from horus.errors import ManifestError
from horus.manifest import EncryptionInfo, FileEntry, Manifest, compare_manifests, dump_manifest, load_manifest


def test_manifest_round_trip(tmp_path: Path) -> None:
    manifest = Manifest(
        project_id="project-1",
        files=(FileEntry("config/secrets.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",))),),
    )
    path = tmp_path / "manifest.yaml"
    path.write_text(dump_manifest(manifest), encoding="utf-8")
    assert load_manifest(path) == manifest


def test_manifest_rejects_parent_traversal() -> None:
    with pytest.raises(ManifestError, match="inside the project"):
        FileEntry("../outside", EncryptionInfo("sops", "age"))


def test_manifest_rejects_duplicate_paths() -> None:
    entry = FileEntry("one.yaml", EncryptionInfo("sops", "age"))
    with pytest.raises(ManifestError, match="duplicate"):
        Manifest("project", (entry, entry))


def test_manifest_diff_reports_additions_removals_and_changes() -> None:
    old = Manifest("project", (FileEntry("old.yaml", EncryptionInfo("sops", "age")),))
    new = Manifest(
        "project",
        (
            FileEntry("new.yaml", EncryptionInfo("ansible-vault", format="opaque")),
            FileEntry("old.yaml", EncryptionInfo("sops", "vault")),
        ),
    )
    diff = compare_manifests(old, new)
    assert [entry.path for entry in diff.added] == ["new.yaml"]
    assert [entry.path for entry in diff.removed] == []
    assert [change.previous.path for change in diff.changed] == ["old.yaml"]


def test_load_manifest_rejects_symlink(tmp_path):
    from horus.errors import SecurityError
    from horus.manifest import load_manifest

    target = tmp_path / "target.yaml"
    target.write_text("schema_version: 1\nproject:\n  id: x\nfiles: []\n")
    link = tmp_path / "manifest.yaml"
    link.symlink_to(target)
    with pytest.raises(SecurityError):
        load_manifest(link)
