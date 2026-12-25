from __future__ import annotations

from pathlib import Path

from horus.operations import ansible_vault
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessEnvironment


def test_ansible_vault_decrypt_uses_private_temp_files(monkeypatch, tmp_path: Path) -> None:
    seen: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(arguments, **kwargs):
        seen.append((arguments, kwargs))
        output = Path(arguments[arguments.index("--output") + 1])
        output.write_bytes(b"secret: value\n")
        return b""

    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = ansible_vault.ansible_vault_decrypt(
            tmp_path / "vault.yml", "password", workspace
        )
        assert result == b"secret: value\n"
        command, options = seen[0]
        password_path = Path(command[command.index("--vault-password-file") + 1])
        assert password_path.parent == workspace.path
        assert password_path.stat().st_mode & 0o777 == 0o600
        assert options["env"] == ProcessEnvironment({}, {"ANSIBLE_VAULT_PASSWORD_FILE"})


def test_ansible_vault_rekey_uses_ciphertext_copy_in_tmpfs(
    monkeypatch, tmp_path: Path
) -> None:
    source = tmp_path / "vault.yml"
    source.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\noldciphertext")
    captured: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(arguments, **kwargs):
        captured.append((arguments, kwargs))
        staged = Path(arguments[-1])
        staged.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nnewciphertext")
        return b""

    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = ansible_vault.ansible_vault_rekey(
            source,
            [
                "--vault-password-file", "/dev/shm/old",
                "--new-vault-password-file", "/dev/shm/new",
            ],
            workspace,
        )
        assert result.endswith(b"newciphertext")
        assert source.read_bytes().endswith(b"oldciphertext")
        command, options = captured[0]
        assert "--output" not in command
        assert options["env"] == ProcessEnvironment({}, {"ANSIBLE_VAULT_PASSWORD_FILE"})
        assert Path(command[-1]).parent == workspace.path


def test_ansible_vault_encrypt_writes_to_temporary_output(monkeypatch, tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        seen.append(arguments)
        Path(arguments[arguments.index("--output") + 1]).write_bytes(
            b"$ANSIBLE_VAULT;1.1;AES256\ncipher"
        )
        return b""

    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = ansible_vault.ansible_vault_encrypt(b"secret: value", "password", workspace)
        assert result.startswith(b"$ANSIBLE_VAULT;")
        command = seen[0]
        assert command[1] == "encrypt"
        assert Path(command[command.index("--output") + 1]).parent == workspace.path


def test_ansible_vault_encrypt_ignores_environment_password_file(
    monkeypatch, tmp_path: Path
) -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(arguments, **kwargs):
        captured.append((arguments, kwargs))
        Path(arguments[arguments.index("--output") + 1]).write_bytes(
            b"$ANSIBLE_VAULT;1.1;AES256\ncipher"
        )
        return b""

    monkeypatch.setenv("ANSIBLE_VAULT_PASSWORD_FILE", "/home/user/.vault-pass")
    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)

    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        ansible_vault.ansible_vault_encrypt(b"secret: value", "password", workspace)

    command, options = captured[0]
    assert "--vault-password-file" in command
    assert options["env"] == ProcessEnvironment({}, {"ANSIBLE_VAULT_PASSWORD_FILE"})


def test_ansible_vault_rekey_uses_existing_target_vault_id(monkeypatch, tmp_path: Path) -> None:
    source = tmp_path / "vault.yml"
    source.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\noldciphertext")
    captured: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        captured.append(arguments)
        Path(arguments[-1]).write_bytes(
            b"$ANSIBLE_VAULT;1.2;AES256;production\nnewciphertext"
        )
        return b""

    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = ansible_vault.ansible_vault_rekey(
            source,
            [
                "--vault-password-file", "/dev/shm/old",
                "--new-vault-id", "production@/vault/password-client",
            ],
            workspace,
        )

    assert b"production" in result
    command = captured[0]
    assert command[command.index("--new-vault-id") + 1] == (
        "production@/vault/password-client"
    )
    assert "--new-vault-password-file" not in command


def test_ansible_vault_decrypt_passes_prepared_vault_id_arguments(
    monkeypatch, tmp_path: Path
) -> None:
    captured: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        captured.append(arguments)
        Path(arguments[arguments.index("--output") + 1]).write_bytes(b"secret: value\n")
        return b""

    monkeypatch.setattr(ansible_vault, "run_checked_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = ansible_vault.ansible_vault_decrypt_with_args(
            tmp_path / "vault.yml",
            ["--vault-id", "production@/vault/password-client"],
            workspace,
        )

    assert result == b"secret: value\n"
    assert captured[0][captured[0].index("--vault-id") + 1] == (
        "production@/vault/password-client"
    )
