from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from horus import cli as cli_module
from horus.cli import cli
from horus.commands.doctor import EnvironmentCheck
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


def test_migrate_vault_is_a_nested_command():
    runner = CliRunner()

    top_level = runner.invoke(cli, ["--help"])
    migrate_help = runner.invoke(cli, ["migrate", "--help"])
    vault_help = runner.invoke(cli, ["migrate", "vault", "--help"])

    assert top_level.exit_code == 0
    assert "migrate" in top_level.output
    assert "migrate-vault" not in top_level.output
    assert migrate_help.exit_code == 0
    assert "vault" in migrate_help.output
    assert vault_help.exit_code == 0
    assert "Usage:" in vault_help.output
    assert "--replace" in vault_help.output


def test_doctor_cli(monkeypatch):
    monkeypatch.setattr(
        cli_module,
        "inspect_environment",
        lambda: [EnvironmentCheck("sops", True, "/usr/bin/sops")],
    )
    result = CliRunner().invoke(cli, ["doctor"])
    assert result.exit_code == 0
    assert "OK" in result.output


def test_encrypt_cli_passes_recipient_identity_file_paths(monkeypatch, tmp_path):
    captured = {}
    monkeypatch.setattr(
        cli_module,
        "encrypt_and_register",
        lambda *args, **kwargs: captured.update(kwargs),
    )
    result = CliRunner().invoke(
        cli,
        [
            "--root",
            str(tmp_path),
            "encrypt",
            "plain.yaml",
            "--output",
            "secret.sops.yaml",
            "--recipient",
            "~/asdf.age",
            "--recipient",
            "~/second.age",
        ],
    )
    assert result.exit_code == 0
    assert "Encrypted and registered" in result.output
    assert captured["recipient_files"] == [Path("~/asdf.age"), Path("~/second.age")]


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
    monkeypatch.setattr(cli_module, "rotate_group", lambda *args, **kwargs: None)
    result = CliRunner().invoke(cli, ["--root", str(tmp_path), "rotate", "group", "production"], input="y\n")
    assert result.exit_code == 0
    assert "Rotated 1 file(s)." in result.output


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


def _capture_vault_arguments(captured, options):
    captured.update(options)
    arguments = options.get("ansible_vault_arguments")
    if arguments is None:
        decrypt_args = options["ansible_vault_decrypt_args"]
        rekey_args = options["ansible_vault_rekey_args"]
        verify_args = options["ansible_vault_verify_args"]
    else:
        decrypt_args = arguments.decrypt
        rekey_args = arguments.rekey
        verify_args = arguments.verify
    password_paths = {
        value
        for flag, value in zip(rekey_args, rekey_args[1:])
        if flag in {"--vault-password-file", "--new-vault-password-file"}
    }
    for value in password_paths:
        captured.setdefault("password_contents", {})[value] = Path(value).read_text()
    captured["decrypt_args"] = decrypt_args
    captured["rekey_args"] = rekey_args
    captured["verify_args"] = verify_args


def test_rotate_file_ansible_vault_prompts_for_new_password(monkeypatch, tmp_path):
    entries = [FileEntry("vault.yml", EncryptionInfo("ansible-vault"))]
    _project(tmp_path, entries)
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", lambda: "new-password")

    def rotate(root, entry, **options):
        captured["entry"] = entry
        _capture_vault_arguments(captured, options)

    monkeypatch.setattr(cli_module, "rotate_one", rotate)
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "file", "vault.yml", "--password"]
    )

    assert result.exit_code == 0, result.output
    assert captured["entry"] == entries[0]
    assert "old-password" in captured["password_contents"].values()
    assert "new-password" in captured["password_contents"].values()
    assert "--new-vault-password-file" in captured["rekey_args"]
    assert captured["verify_args"][0] == "--vault-password-file"


def test_rotate_file_ansible_vault_uses_existing_target_vault_id(monkeypatch, tmp_path):
    entries = [FileEntry("vault.yml", EncryptionInfo("ansible-vault"))]
    _project(tmp_path, entries)
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(
        cli_module, "prompt_new_ansible_vault_password",
        lambda: pytest.fail("must not prompt for an existing vault ID"),
    )

    def rotate(root, entry, **options):
        captured["entry"] = entry
        _capture_vault_arguments(captured, options)

    monkeypatch.setattr(cli_module, "rotate_one", rotate)
    vault_id = "production@/vault/password-client"
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "rotate", "file", "vault.yml", "--vault-id", vault_id],
    )

    assert result.exit_code == 0, result.output
    assert captured["entry"] == entries[0]
    assert "old-password" in captured["password_contents"].values()
    assert captured["rekey_args"][-2:] == ["--new-vault-id", vault_id]
    assert captured["verify_args"] == ["--vault-id", vault_id]


def test_rotate_group_ansible_vault_requires_new_credential_choice(tmp_path):
    _project(
        tmp_path,
        [FileEntry("vault.yml", EncryptionInfo("ansible-vault"), groups=("production",))],
    )
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "production"], input="y\n"
    )
    assert result.exit_code != 0
    assert "requires exactly one of --password or --vault-id" in result.output


def test_rotate_group_ansible_vault_prompts_once_for_new_password(monkeypatch, tmp_path):
    entries = [
        FileEntry("vault.yml", EncryptionInfo("ansible-vault"), groups=("production",))
    ]
    _project(tmp_path, entries)
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    new_password_prompts = []

    def prompt_new_password():
        new_password_prompts.append(True)
        return "new-password"

    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", prompt_new_password)

    def rotate(root, selected_entries, **options):
        captured["entries"] = selected_entries
        _capture_vault_arguments(captured, options)
        return [(entry.path, "OK") for entry in selected_entries]

    monkeypatch.setattr(cli_module, "rotate_group", rotate)
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "rotate", "group", "production", "--password"],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert captured["entries"] == sorted(entries, key=lambda entry: entry.path)
    assert len(new_password_prompts) == 1
    assert "new-password" in captured["password_contents"].values()


def test_rotate_group_all_requires_new_vault_credential_choice(tmp_path):
    entries = [
        FileEntry("shared.vault.yml", EncryptionInfo("ansible-vault"), groups=("shared",)),
    ]
    _project(tmp_path, entries)
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "all"], input="y\n"
    )

    assert result.exit_code != 0
    assert "requires exactly one of --password or --vault-id" in result.output
    assert "Rotate encryption for these files?" not in result.output


def test_rotate_group_all_password_option_prompts_for_new_password(
    monkeypatch, tmp_path
):
    entries = [
        FileEntry("shared.vault.yml", EncryptionInfo("ansible-vault"), groups=("shared",)),
    ]
    _project(tmp_path, entries)
    password_file = tmp_path / "vault-password"
    password_file.write_text("current-password\n")
    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD_FILE", str(password_file))
    captured = {}
    prompts = []

    def prompt_new_password():
        prompts.append(True)
        return "new-password"

    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", prompt_new_password)

    def rotate(root, selected_entries, **options):
        captured["entries"] = selected_entries
        _capture_vault_arguments(captured, options)

    monkeypatch.setattr(cli_module, "rotate_group", rotate)
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "all", "--password"],
        input="y\n",
    )

    assert result.exit_code == 0, result.output
    assert captured["entries"] == entries
    assert len(prompts) == 1
    assert "current-password" in captured["password_contents"].values()
    assert "new-password" in captured["password_contents"].values()
    assert captured["rekey_args"][-2] == "--new-vault-password-file"
    assert captured["verify_args"] != captured["decrypt_args"]


def test_rotate_group_filters_group_only_once_and_passes_entries_downstream(
    monkeypatch, tmp_path
):
    entries = [
        FileEntry("one.yml", EncryptionInfo("sops", "age"), groups=("production",)),
        FileEntry("two.yml", EncryptionInfo("sops", "age"), groups=("staging",)),
        FileEntry("three.yml", EncryptionInfo("sops", "age"), groups=("production",)),
    ]
    _project(tmp_path, entries)
    captured = {}

    def rotate(root, selected_entries, **options):
        captured["entries"] = selected_entries
        captured.update(options)
        return [(entry.path, "OK") for entry in selected_entries]

    monkeypatch.setattr(cli_module, "rotate_group", rotate)
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "production"], input="y\n"
    )

    assert result.exit_code == 0, result.output
    assert captured["entries"] == [entries[0], entries[2]]


def test_rotate_group_rejects_both_vault_options_in_cli_before_prompting(
    monkeypatch, tmp_path
):
    _project(
        tmp_path,
        [FileEntry("vault.yml", EncryptionInfo("ansible-vault"), groups=("production",))],
    )
    monkeypatch.setattr(
        cli_module,
        "ansible_vault_password",
        lambda: pytest.fail("existing password must not be read for invalid options"),
    )
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "rotate", "group", "production", "--password", "--vault-id", "prod@/vault/pass"],
    )
    assert result.exit_code != 0
    assert "only one of --password or --vault-id" in result.output


def test_rotate_group_all_with_password_passes_prepared_arguments(
    monkeypatch, tmp_path
):
    entries = [
        FileEntry("config.sops.yaml", EncryptionInfo("sops", "age")),
        FileEntry("vault.yml", EncryptionInfo("ansible-vault")),
    ]
    _project(tmp_path, entries)
    captured = {}
    monkeypatch.setattr(cli_module, "ansible_vault_password", lambda: "old-password")
    monkeypatch.setattr(cli_module, "prompt_new_ansible_vault_password", lambda: "new-password")

    def rotate(root, selected_entries, **options):
        captured["entries"] = selected_entries
        _capture_vault_arguments(captured, options)
        return [(entry.path, "OK") for entry in selected_entries]

    monkeypatch.setattr(cli_module, "rotate_group", rotate)
    result = CliRunner().invoke(
        cli, ["--root", str(tmp_path), "rotate", "group", "all", "--password"], input="y\n"
    )

    assert result.exit_code == 0, result.output
    assert captured["entries"] == sorted(entries, key=lambda entry: entry.path)
    assert "old-password" in captured["password_contents"].values()
    assert "new-password" in captured["password_contents"].values()
    assert "--new-vault-password-file" in captured["rekey_args"]


def test_complete_bash_prints_click_completion_source():
    result = CliRunner().invoke(cli, ["complete", "bash"])

    assert result.exit_code == 0
    assert result.output.startswith("_horus_completion() {")
    assert "_HORUS_COMPLETE=bash_complete" in result.output
    assert "complete -o nosort -F _horus_completion horus" in result.output


def test_complete_nu_generates_wrapped_command_and_command_wide_completer():
    result = CliRunner().invoke(cli, ["complete", "nu"])

    assert result.exit_code == 0
    assert 'module horus_completions {' in result.output
    assert 'def "nu-complete horus" [token: record, place: record]' in result.output
    assert 'args: ($command_words | drop 1)' in result.output
    assert 'incomplete: $token.text' in result.output
    assert 'HORUS_COMPLETE_CONTEXT: $completion_context' in result.output
    assert '_HORUS_COMPLETE: "nu_complete"' in result.output
    assert '@complete "nu-complete horus"' in result.output
    assert 'export def --wrapped horus [...args]' in result.output
    assert f'^{json.dumps(sys.executable)} -m horus ...$args' in result.output
    assert 'export extern' not in result.output
    assert 'use horus_completions *' in result.output


def test_click_dispatches_nushell_completion_to_registered_class():
    result = CliRunner().invoke(
        cli,
        [],
        prog_name="horus",
        env={
            "_HORUS_COMPLETE": "nu_complete",
            "HORUS_COMPLETE_CONTEXT": json.dumps(
                {"args": ["migrate"], "incomplete": ""}
            ),
        },
    )

    assert result.exit_code == 0
    assert '"value": "vault"' in result.output


def test_python_module_invocation_handles_nushell_completion():
    environment = os.environ.copy()
    environment.update(
        {
            "_HORUS_COMPLETE": "nu_complete",
            "HORUS_COMPLETE_CONTEXT": json.dumps(
                {"args": ["migrate"], "incomplete": ""}
            ),
            "PYTHONPATH": str(Path(__file__).parents[2] / "src"),
        }
    )
    result = subprocess.run(
        [sys.executable, "-m", "horus"],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )

    assert result.returncode == 0, result.stderr
    assert '"value": "vault"' in result.stdout


def test_nushell_completion_returns_click_choice_values():
    result = CliRunner().invoke(
        cli,
        [],
        prog_name="horus",
        env={
            "_HORUS_COMPLETE": "nu_complete",
            "HORUS_COMPLETE_CONTEXT": json.dumps(
                {"args": ["encrypt", "--tool"], "incomplete": ""}
            ),
        },
    )

    assert result.exit_code == 0
    assert '"value": "sops"' in result.output
    assert '"value": "ansible-vault"' in result.output


def test_complete_group_lists_supported_shells():
    result = CliRunner().invoke(cli, ["complete", "--help"])

    assert result.exit_code == 0
    assert "bash" in result.output
    assert "nu" in result.output
