from __future__ import annotations

import pytest
from click.testing import CliRunner

from horus import cli as cli_module
from horus.cli import cli
from horus.manifest import dump_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest


def _project(root, entries=()):
    (root / "secrets").mkdir()
    (root / "secrets" / "manifest.yaml").write_text(dump_manifest(Manifest("project", tuple(entries))))


def test_init_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "initialize_project", lambda root: None)
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "init"])
    assert result.exit_code == 0
    assert "Initialized Horus project" in result.output


def test_files_cli(monkeypatch, tmp_path):
    _project(tmp_path, [FileEntry("db.sops.yaml", EncryptionInfo("sops", "age"))])
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "files"])
    assert result.exit_code == 0
    assert "db.sops.yaml" in result.output


def test_doctor_cli(monkeypatch):
    monkeypatch.setattr(cli_module, "inspect_environment", lambda: [("sops", True, "/usr/bin/sops")])
    result = CliRunner().invoke(cli, ["doctor"])
    assert result.exit_code == 0
    assert "OK" in result.output


def test_encrypt_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "encrypt_and_register", lambda *args, **kwargs: None)
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "encrypt", "plain.yaml", "--output", "secret.sops.yaml", "--recipient", "age1abc"],
    )
    assert result.exit_code == 0
    assert "Encrypted and registered" in result.output


def test_secret_set_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "set_secret", lambda *args: None)
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "secret", "set", "secret.sops.yaml", "--path", ".password"],
        input="new\nnew\n",
    )
    assert result.exit_code == 0
    assert "Set secret.sops.yaml:.password" in result.output


def test_secret_set_rejects_invalid_path_before_prompt(monkeypatch, tmp_path):
    monkeypatch.setattr(
        cli_module.click,
        "prompt",
        lambda *args, **kwargs: pytest.fail("secret prompt ran before path validation"),
    )
    monkeypatch.setattr(
        cli_module,
        "set_secret",
        lambda *args: pytest.fail("secret operation ran with an invalid path"),
    )

    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "secret", "set", "secret.sops.yaml", "--path", ".password."],
    )

    assert result.exit_code != 0
    assert "Invalid secret path" in result.output
    assert "New secret value" not in result.output


def test_secret_roll_rejects_invalid_path_before_operation(monkeypatch, tmp_path):
    monkeypatch.setattr(
        cli_module,
        "roll_secret",
        lambda *args: pytest.fail("secret operation ran with an invalid path"),
    )

    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "secret", "roll", "secret.sops.yaml", "--path", ".password."],
    )

    assert result.exit_code != 0
    assert "Invalid secret path" in result.output


def test_identity_create_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "age_create_identity", lambda *args: "age1abc")
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "identity", "create", str(tmp_path.parent / "identity")])
    assert result.exit_code == 0
    assert "age1abc" in result.output


def test_identity_add_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "add_identity", lambda *args: "age1new")
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "identity", "add", "secret.sops.yaml", str(tmp_path / "new.age")]
    )
    assert result.exit_code == 0
    assert "Added age identity age1new" in result.output


def test_identity_remove_cli(monkeypatch, tmp_path):
    monkeypatch.setattr(cli_module, "remove_identity", lambda *args: "age1old")
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "identity", "remove", "secret.sops.yaml", str(tmp_path / "old.age")]
    )
    assert result.exit_code == 0
    assert "Removed age identity age1old" in result.output


def test_identity_rotate_command_is_removed(tmp_path):
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "identity", "rotate", "secret.sops.yaml"])
    assert result.exit_code != 0
    assert "No such command 'rotate'" in result.output


def test_rotate_file_cli_for_sops(monkeypatch, tmp_path):
    _project(tmp_path, [FileEntry("secret.sops.yaml", EncryptionInfo("sops", "age"))])
    monkeypatch.setattr(cli_module, "rotate_one", lambda *args, **kwargs: None)
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "rotate", "file", "secret.sops.yaml", "--recipient", "age1new"],
    )
    assert result.exit_code == 0
    assert "Encryption rotated" in result.output


def test_rotate_group_cli_confirms_and_runs(monkeypatch, tmp_path):
    _project(tmp_path, [FileEntry("secret.sops.yaml", EncryptionInfo("sops", "age"), groups=("production",))])
    monkeypatch.setattr(cli_module, "rotate_group", lambda *args, **kwargs: [("secret.sops.yaml", "OK")])
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "rotate", "group", "production"], input="y\n")
    assert result.exit_code == 0
    assert "OK       secret.sops.yaml" in result.output


def test_rotate_group_cli_reports_no_matching_group(tmp_path):
    _project(tmp_path)
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "rotate", "group", "missing"], input="y\n")
    assert result.exit_code != 0
    assert "No manifest files" in result.output


def test_rotate_file_ansible_vault_requires_password_mode_or_vault_id(tmp_path):
    _project(
        tmp_path,
        [FileEntry("vault.yml", EncryptionInfo("ansible-vault"))],
    )
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "file", "vault.yml"]
    )
    assert result.exit_code != 0
    assert "requires exactly one of --password or --vault-id" in result.output


def test_rotate_file_ansible_vault_prompts_for_new_password(monkeypatch, tmp_path):
    _project(
        tmp_path,
        [FileEntry("vault.yml", EncryptionInfo("ansible-vault"))],
    )
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", lambda: "new-password")
    monkeypatch.setattr(cli_module, "rotate_one", lambda *args, **kwargs: captured.update(kwargs))

    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "file", "vault.yml", "--password"]
    )

    assert result.exit_code == 0, result.output
    assert captured["old_password"] == "old-password"
    assert captured["new_password"] == "new-password"
    assert captured["new_vault_id"] is None


def test_rotate_file_ansible_vault_uses_existing_target_vault_id(monkeypatch, tmp_path):
    _project(
        tmp_path,
        [FileEntry("vault.yml", EncryptionInfo("ansible-vault"))],
    )
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(
        cli_module, "prompt_new_ansible_vault_password",
        lambda: pytest.fail("must not prompt for an existing vault ID"),
    )
    monkeypatch.setattr(cli_module, "rotate_one", lambda *args, **kwargs: captured.update(kwargs))

    result = CliRunner().invoke(
        cli,
        [
            "--root", str(tmp_path), "rotate", "file", "vault.yml",
            "--vault-id", "production@/vault/password-client",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["old_password"] == "old-password"
    assert captured["new_password"] is None
    assert captured["new_vault_id"] == "production@/vault/password-client"


def test_rotate_group_ansible_vault_requires_new_credential_choice(tmp_path):
    _project(
        tmp_path,
        [
            FileEntry(
                "vault.yml", EncryptionInfo("ansible-vault"), groups=("production",)
            )
        ],
    )
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "production"], input="y\n"
    )
    assert result.exit_code != 0
    assert "requires exactly one of --password or --vault-id" in result.output


def test_rotate_group_ansible_vault_prompts_once_for_new_password(monkeypatch, tmp_path):
    _project(
        tmp_path,
        [
            FileEntry(
                "vault.yml", EncryptionInfo("ansible-vault"), groups=("production",)
            )
        ],
    )
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", lambda: "new-password")
    monkeypatch.setattr(
        cli_module,
        "rotate_group",
        lambda *args, **kwargs: captured.update(kwargs) or [("vault.yml", "OK")],
    )

    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "rotate", "group", "production", "--password"],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert captured["old_password"] == "old-password"
    assert captured["new_password"] == "new-password"
