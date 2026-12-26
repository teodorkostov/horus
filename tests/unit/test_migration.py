from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from horus import cli as cli_module
from horus.commands import migration
from horus.commands.init import initialize_project
from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessEnvironment


def _project(root: Path, *, suffix: str = ".yml") -> tuple[Path, FileEntry]:
    initialize_project(root)
    source_relative = f"ansible/group_vars/production/vault{suffix}"
    entry = FileEntry(
        source_relative,
        EncryptionInfo("ansible-vault", format="opaque"),
        groups=("production", "database"),
        tags=("credentials",),
    )
    manifest_path = root / "secrets" / "manifest.yaml"
    manifest_path.write_text(dump_manifest(Manifest("project", [entry])))
    source = root / source_relative
    source.parent.mkdir(parents=True)
    source.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nsource-ciphertext\n")
    return source, entry


def _identity(root: Path) -> Path:
    identity = root.parent / f"{root.name}-identity.age"
    identity.write_text("AGE-SECRET-KEY-example\n")
    identity.chmod(0o600)
    return identity


def _mock_sops(monkeypatch, plaintext: bytes = b"database:\n  password: cleartext\n") -> dict:
    captured: dict = {}
    monkeypatch.setattr(migration, "age_recipient_from_identity", lambda path, root: "age1example")
    monkeypatch.setattr(
        migration,
        "sops_encrypt",
        lambda data, destination, recipients, env=None: captured.update(
            plaintext=data,
            destination=destination,
            recipients=recipients,
            encryption_environment=env,
        ) or b"sops-ciphertext",
    )
    monkeypatch.setattr(
        migration,
        "sops_decrypt",
        lambda path, env=None: captured.update(verification_environment=env)
        or b"database:\n    password: cleartext\n",
    )
    monkeypatch.setattr(
        migration,
        "ansible_vault_decrypt",
        lambda path, password, workspace: captured.update(
            vault_path=path, vault_password=password
        ) or plaintext,
    )
    monkeypatch.setattr(
        migration,
        "TemporaryWorkspace",
        lambda: TemporaryWorkspace(require_tmpfs=False),
    )
    return captured


def _recipient_configuration(root: Path, identity: Path) -> migration.SopsRecipientConfiguration:
    return migration.prepare_sops_recipient_configuration(root, [identity])


def test_prepare_vault_migration_uses_sops_sibling_and_requires_manifest_entry(
    tmp_path: Path,
) -> None:
    source, entry = _project(tmp_path)

    plan = migration.prepare_vault_migration(tmp_path, entry.path)

    assert plan.source_path == source
    assert plan.destination_relative == "ansible/group_vars/production/vault.sops.yml"
    assert plan.file_format == "yaml"


def test_migrate_vault_to_sops_retains_source_and_carries_manifest_metadata(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    captured = _mock_sops(monkeypatch)
    plan = migration.prepare_vault_migration(tmp_path, entry.path)

    migration.migrate_vault_to_sops(
        plan,
        "vault-password",
        recipient_configuration=_recipient_configuration(tmp_path, identity),
    )

    destination = tmp_path / "ansible/group_vars/production/vault.sops.yml"
    assert source.exists()
    assert source.read_bytes().startswith(b"$ANSIBLE_VAULT")
    assert destination.read_bytes() == b"sops-ciphertext"
    assert captured["vault_password"] == "vault-password"
    assert captured["plaintext"] == b"database:\n  password: cleartext\n"
    assert captured["recipients"] == ["age1example"]
    assert captured["encryption_environment"] == ProcessEnvironment(
        {}, {"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"}
    )
    assert captured["verification_environment"].values == {
        "SOPS_AGE_KEY_FILE": str(identity.resolve())
    }

    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert {item.path for item in manifest.files} == {
        entry.path,
        "ansible/group_vars/production/vault.sops.yml",
    }
    migrated = next(item for item in manifest.files if item.path.endswith(".sops.yml"))
    assert migrated.encryption == EncryptionInfo(
        "sops", "age", "yaml", ["age1example"]
    )
    assert migrated.groups == entry.groups
    assert migrated.tags == entry.tags


def test_migrate_vault_to_sops_replace_removes_source_after_verification(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    _mock_sops(monkeypatch)
    plan = migration.prepare_vault_migration(tmp_path, entry.path)
    source.chmod(0o640)

    migration.migrate_vault_to_sops(
        plan,
        "vault-password",
        recipient_configuration=_recipient_configuration(tmp_path, identity),
        remove_source=True,
        confirm_source_removal=lambda: True,
    )

    assert not source.exists()
    assert (tmp_path / "ansible/group_vars/production/vault.sops.yml").exists()
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert [item.path for item in manifest.files] == [
        "ansible/group_vars/production/vault.sops.yml"
    ]
    assert manifest.files[0].groups == entry.groups
    assert manifest.files[0].tags == entry.tags


def test_migration_verification_failure_leaves_source_manifest_and_destination_unchanged(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    _mock_sops(monkeypatch)
    monkeypatch.setattr(migration, "sops_decrypt", lambda path, env=None: b"changed: value\n")
    plan = migration.prepare_vault_migration(tmp_path, entry.path)
    manifest_before = plan.manifest_path.read_bytes()

    with pytest.raises(HorusError, match="content verification failed"):
        migration.migrate_vault_to_sops(
            plan,
            "vault-password",
            recipient_configuration=_recipient_configuration(tmp_path, identity),
            remove_source=True,
            confirm_source_removal=lambda: True,
        )

    assert source.exists()
    assert source.read_bytes() == plan.source_ciphertext
    assert not (tmp_path / plan.destination_relative).exists()
    assert plan.manifest_path.read_bytes() == manifest_before


def test_replace_rolls_back_source_and_destination_when_manifest_write_fails(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    _mock_sops(monkeypatch)
    plan = migration.prepare_vault_migration(tmp_path, entry.path)
    manifest_before = plan.manifest_path.read_bytes()
    original_atomic_write = migration.atomic_write
    manifest_write_failed = False

    def fail_manifest_once(path, content, mode=0o600):
        nonlocal manifest_write_failed
        if path == plan.manifest_path and not manifest_write_failed:
            manifest_write_failed = True
            raise OSError("manifest update failed")
        return original_atomic_write(path, content, mode)

    monkeypatch.setattr(migration, "atomic_write", fail_manifest_once)

    with pytest.raises(OSError, match="manifest update failed"):
        migration.migrate_vault_to_sops(
            plan,
            "vault-password",
            recipient_configuration=_recipient_configuration(tmp_path, identity),
            remove_source=True,
            confirm_source_removal=lambda: True,
        )

    assert source.read_bytes() == plan.source_ciphertext
    assert source.stat().st_mode & 0o777 == plan.source_mode
    assert not (tmp_path / plan.destination_relative).exists()
    assert plan.manifest_path.read_bytes() == manifest_before


def test_prepare_vault_migration_rejects_non_vault_and_existing_destination(
    tmp_path: Path,
) -> None:
    _, entry = _project(tmp_path)
    manifest_path = tmp_path / "secrets" / "manifest.yaml"
    sops_entry = FileEntry(entry.path, EncryptionInfo("sops", "age", "yaml", ["age1abc"]))
    manifest_path.write_text(dump_manifest(Manifest("project", [sops_entry])))
    with pytest.raises(HorusError, match="Only whole-file Ansible Vault"):
        migration.prepare_vault_migration(tmp_path, entry.path)

    manifest_path.write_text(dump_manifest(Manifest("project", [entry])))
    destination = tmp_path / "ansible/group_vars/production/vault.sops.yml"
    destination.write_text("already exists")
    with pytest.raises(HorusError, match="already exists"):
        migration.prepare_vault_migration(tmp_path, entry.path)


def test_prepare_vault_migration_requires_explicit_format_for_unknown_extension(
    tmp_path: Path,
) -> None:
    _, entry = _project(tmp_path, suffix=".vault")
    with pytest.raises(HorusError, match="specify --output"):
        migration.prepare_vault_migration(tmp_path, entry.path)

    plan = migration.prepare_vault_migration(
        tmp_path, entry.path, "ansible/group_vars/production/vault.sops.yaml"
    )
    assert plan.file_format == "yaml"


def test_migrate_vault_cli_keeps_source_when_replace_confirmation_is_declined(
    monkeypatch, tmp_path: Path
) -> None:
    from horus.cli import cli

    source, entry = _project(tmp_path)
    plan = migration.prepare_vault_migration(tmp_path, entry.path)
    monkeypatch.setattr(
        cli_module,
        "prepare_vault_migration",
        lambda *args, **kwargs: plan,
    )
    monkeypatch.setattr(
        cli_module,
        "prepare_sops_recipient_configuration",
        lambda *args: object(),
    )
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "vault-password")

    def decline_removal(*args, confirm_source_removal, **kwargs):
        assert confirm_source_removal() is False
        return False

    monkeypatch.setattr(cli_module, "migrate_vault_to_sops", decline_removal)

    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "migrate", "vault", entry.path, "--replace"],
        input="n\n",
    )

    assert result.exit_code == 0, result.output
    assert "original Vault source retained" in result.output
    assert source.exists()


def test_replace_retry_verifies_existing_registered_sops_output_without_reencrypting(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    captured = _mock_sops(monkeypatch)
    initial_plan = migration.prepare_vault_migration(tmp_path, entry.path)
    initial_configuration = _recipient_configuration(tmp_path, identity)
    migration.migrate_vault_to_sops(
        initial_plan,
        "vault-password",
        recipient_configuration=initial_configuration,
    )
    output = tmp_path / "ansible/group_vars/production/vault.sops.yml"
    existing_ciphertext = output.read_bytes()
    captured.clear()
    monkeypatch.setattr(
        migration,
        "sops_encrypt",
        lambda *args, **kwargs: pytest.fail("existing SOPS output must not be overwritten"),
    )

    retry_plan = migration.prepare_vault_migration(
        tmp_path, entry.path, allow_existing_destination=True
    )
    removed = migration.migrate_vault_to_sops(
        retry_plan,
        "vault-password",
        recipient_configuration=initial_configuration,
        remove_source=True,
        confirm_source_removal=lambda: True,
    )

    assert removed is True
    assert not source.exists()
    assert output.read_bytes() == existing_ciphertext
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert [item.path for item in manifest.files] == [
        "ansible/group_vars/production/vault.sops.yml"
    ]


def test_replace_retry_rejects_existing_sops_output_with_wrong_plaintext(
    monkeypatch, tmp_path: Path
) -> None:
    source, entry = _project(tmp_path)
    identity = _identity(tmp_path)
    _mock_sops(monkeypatch)
    initial_plan = migration.prepare_vault_migration(tmp_path, entry.path)
    configuration = _recipient_configuration(tmp_path, identity)
    migration.migrate_vault_to_sops(
        initial_plan,
        "vault-password",
        recipient_configuration=configuration,
    )
    retry_plan = migration.prepare_vault_migration(
        tmp_path, entry.path, allow_existing_destination=True
    )
    monkeypatch.setattr(migration, "sops_decrypt", lambda path, env=None: b"other: value\n")
    confirmed = []

    with pytest.raises(HorusError, match="content verification failed"):
        migration.migrate_vault_to_sops(
            retry_plan,
            "vault-password",
            recipient_configuration=configuration,
            remove_source=True,
            confirm_source_removal=lambda: confirmed.append(True) or True,
        )

    assert confirmed == []
    assert source.exists()


def test_migrate_vault_cli_passes_output_recipient_and_existing_password(
    monkeypatch, tmp_path: Path
) -> None:
    from horus.cli import cli

    _, entry = _project(tmp_path)
    plan = migration.prepare_vault_migration(
        tmp_path, entry.path, "ansible/group_vars/production/custom.sops.yml"
    )
    identity = _identity(tmp_path)
    recipient_configuration = object()
    captured = {}
    monkeypatch.setattr(
        cli_module,
        "prepare_vault_migration",
        lambda root, source, output, **kwargs: captured.update(
            root=root, source=source, output=output, plan_options=kwargs
        ) or plan,
    )
    monkeypatch.setattr(
        cli_module,
        "prepare_sops_recipient_configuration",
        lambda root, identities: captured.update(identities=identities)
        or recipient_configuration,
    )
    monkeypatch.setattr(
        cli_module,
        "ansible_vault_password",
        lambda: captured.setdefault("password", "current-vault-password"),
    )
    monkeypatch.setattr(
        cli_module,
        "migrate_vault_to_sops",
        lambda selected_plan, password, **kwargs: captured.update(
            selected_plan=selected_plan, passed_password=password, options=kwargs
        ) or False,
    )

    result = CliRunner().invoke(
        cli,
        [
            "--root",
            str(tmp_path),
            "migrate",
            "vault",
            entry.path,
            "--output",
            "ansible/group_vars/production/custom.sops.yml",
            "--recipient",
            str(identity),
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["source"] == entry.path
    assert captured["output"] == "ansible/group_vars/production/custom.sops.yml"
    assert captured["plan_options"] == {"allow_existing_destination": False}
    assert captured["identities"] == [identity]
    assert captured["passed_password"] == "current-vault-password"
    assert captured["options"]["recipient_configuration"] is recipient_configuration
    assert "Migrated" in result.output
