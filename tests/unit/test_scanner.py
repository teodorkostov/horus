from pathlib import Path

from horus.discovery.scanner import build_manifest, scan_files
from horus.manifest import EncryptionInfo, FileEntry, Manifest


def test_scan_finds_files_without_following_symlinks(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "vault").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nabc")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "ignored").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nabc")
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nabc")
    (tmp_path / "linked").symlink_to(outside)
    try:
        entries = scan_files(tmp_path)
        assert [entry.path for entry in entries] == ["nested/vault"]
    finally:
        outside.unlink(missing_ok=True)


def test_build_manifest_preserves_groups_and_project_id(tmp_path: Path) -> None:
    (tmp_path / "vault").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nabc")
    previous = Manifest(
        "stable-id",
        (FileEntry("vault", EncryptionInfo("ansible-vault", format="opaque"), ("prod",), ("db",)),),
    )
    current = build_manifest(tmp_path, previous)
    assert current.project_id == "stable-id"
    assert current.files[0].groups == ("prod",)
    assert current.files[0].tags == ("db",)
