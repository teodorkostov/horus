from __future__ import annotations

from pathlib import Path

from horus.commands import rotation
from horus.manifest.models import EncryptionInfo, FileEntry
from horus.operations.ansible_vault import AnsibleVaultRotationArguments


def test_group_rotation_processes_only_the_entries_passed_by_cli(
    tmp_path: Path, monkeypatch
) -> None:
    entries = (
        FileEntry("one.sops.yaml", EncryptionInfo("sops", "age"), groups=("production",)),
        FileEntry("two.sops.yaml", EncryptionInfo("sops", "age"), groups=("production",)),
        FileEntry("three.sops.yaml", EncryptionInfo("sops", "age"), groups=("production",)),
    )
    calls: list[FileEntry] = []

    def fake_rotate(root: Path, entry: FileEntry, **options) -> None:
        calls.append(entry)
        if entry.path.startswith("two"):
            raise OSError("simulated failure")

    monkeypatch.setattr(rotation, "rotate_one", fake_rotate)
    import pytest

    with pytest.raises(OSError, match="simulated failure"):
        rotation.rotate_group(tmp_path, entries)

    assert calls == list(entries[:2])


def test_group_rotation_passes_same_prepared_ansible_arguments_to_each_file(
    tmp_path: Path, monkeypatch
) -> None:
    entries = (
        FileEntry("one.vault", EncryptionInfo("ansible-vault"), groups=("production",)),
        FileEntry("two.vault", EncryptionInfo("ansible-vault"), groups=("production",)),
    )
    calls: list[tuple[FileEntry, dict[str, object]]] = []

    def fake_rotate(root: Path, entry: FileEntry, **options: object) -> None:
        calls.append((entry, options))

    monkeypatch.setattr(rotation, "rotate_one", fake_rotate)
    decrypt_args = ["--vault-password-file", "/dev/shm/old"]
    rekey_args = [*decrypt_args, "--new-vault-password-file", "/dev/shm/new"]
    verify_args = ["--vault-password-file", "/dev/shm/new"]

    rotation.rotate_group(
        tmp_path,
        entries,
        ansible_vault_arguments=AnsibleVaultRotationArguments(
            decrypt_args, rekey_args, verify_args
        ),
    )

    assert [call[1]["ansible_vault_arguments"].decrypt for call in calls] == [decrypt_args] * 2
    assert [call[1]["ansible_vault_arguments"].rekey for call in calls] == [rekey_args] * 2
    assert [call[1]["ansible_vault_arguments"].verify for call in calls] == [verify_args] * 2
