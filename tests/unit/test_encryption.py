from __future__ import annotations

from pathlib import Path

import pytest

from horus.errors import HorusError, ProcessError
from horus.operations import encryption
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessResult


def test_encrypt_sops_builds_age_arguments(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, object] = {}

    def fake_run(arguments, **kwargs):
        captured["arguments"] = arguments
        captured["input_data"] = kwargs["input_data"]
        return ProcessResult(0, b"ciphertext", b"")

    monkeypatch.setattr(encryption, "run_command", fake_run)
    result = encryption.encrypt_sops(b"password: secret\n", tmp_path / "x.sops.yaml", ["age1abc", "age1def"])
    assert result == b"ciphertext"
    assert captured["input_data"] == b"password: secret\n"
    assert captured["arguments"][captured["arguments"].index("--age") + 1] == "age1abc,age1def"


def test_encrypt_sops_rejects_invalid_recipient(tmp_path: Path) -> None:
    with pytest.raises(HorusError):
        encryption.encrypt_sops(b"x", tmp_path / "x.yaml", ["not-an-age-key"])


def test_checked_command_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(encryption, "run_command", lambda *args, **kwargs: ProcessResult(1, b"", b"bad password"))
    with pytest.raises(ProcessError, match="bad password"):
        encryption._checked(["sops", "--decrypt", "file"])


def test_ansible_decrypt_uses_private_temp_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        seen.append(arguments)
        output = Path(arguments[arguments.index("--output") + 1])
        output.write_bytes(b"secret: value\n")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(encryption, "run_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = encryption.decrypt_ansible_vault(tmp_path / "vault.yml", "password", workspace)
        assert result == b"secret: value\n"
        password_path = Path(seen[0][seen[0].index("--vault-password-file") + 1])
        assert password_path.parent == workspace.path
        assert password_path.stat().st_mode & 0o777 == 0o600


def test_rekey_ansible_vault_uses_ciphertext_copy_in_tmpfs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = tmp_path / "vault.yml"
    source.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\noldciphertext")
    captured: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        captured.append(arguments)
        staged = Path(arguments[-1])
        staged.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nnewciphertext")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(encryption, "run_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = encryption.rekey_ansible_vault(source, "old", "new", workspace)
        assert result.endswith(b"newciphertext")
        assert source.read_bytes().endswith(b"oldciphertext")
        command = captured[0]
        assert "--output" not in command
        assert Path(command[-1]).parent == workspace.path


def test_encrypt_ansible_vault_writes_to_temporary_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        seen.append(arguments)
        Path(arguments[arguments.index("--output") + 1]).write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\ncipher")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(encryption, "run_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = encryption.encrypt_ansible_vault(b"secret: value", "password", workspace)
        assert result.startswith(b"$ANSIBLE_VAULT;")
        command = seen[0]
        assert command[1] == "encrypt"
        assert Path(command[command.index("--output") + 1]).parent == workspace.path


def test_create_age_identity_returns_public_recipient(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "private" / "identity.txt"

    def fake_checked(arguments, **kwargs):
        if arguments[1] == "-o":
            Path(arguments[2]).write_text("AGE-SECRET-KEY-example")
            return b""
        return b"age1example"

    monkeypatch.setattr(encryption, "_checked", fake_checked)
    recipient = encryption.create_age_identity(target, tmp_path / "project")
    assert recipient == "age1example"
    assert target.stat().st_mode & 0o777 == 0o600


def test_create_age_identity_rejects_project_path(tmp_path: Path) -> None:
    with pytest.raises(encryption.SecurityError):
        encryption.create_age_identity(tmp_path / "project" / "identity", tmp_path / "project")


def test_create_age_identity_removes_partial_identity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "identity.txt"

    def fake_checked(arguments, **kwargs):
        if arguments[1] == "-o":
            target.write_text("partial")
            return b""
        raise ProcessError("cannot derive public key")

    monkeypatch.setattr(encryption, "_checked", fake_checked)
    with pytest.raises(ProcessError):
        encryption.create_age_identity(target, tmp_path / "project")
    assert not target.exists()


def test_format_for_path_supports_dotenv(tmp_path: Path) -> None:
    assert encryption.format_for_path(tmp_path / "service.sops.env") == "dotenv"


def test_format_for_path_rejects_unknown_format(tmp_path: Path) -> None:
    with pytest.raises(HorusError):
        encryption.format_for_path(tmp_path / "service.toml")


def test_validate_recipients_deduplicates_and_rejects_empty() -> None:
    assert encryption.validate_recipients(["age1abc", "age1abc"]) == ("age1abc",)
    with pytest.raises(HorusError):
        encryption.validate_recipients([])


@pytest.mark.parametrize(("action", "option"), [("add", "--add-age"), ("remove", "--rm-age")])
def test_update_sops_age_recipient_rotates_staged_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, action: str, option: str
) -> None:
    source = tmp_path / "secret.sops.yaml"
    source.write_bytes(b"old-ciphertext")
    captured: list[list[str]] = []

    def fake_run(arguments, **kwargs):
        captured.append(arguments)
        staged = Path(arguments[-1])
        staged.write_bytes(b"new-ciphertext")
        return ProcessResult(0, b"", b"")

    monkeypatch.setattr(encryption, "run_command", fake_run)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = encryption.update_sops_age_recipient(
            source, action, "age1new", workspace, env={"SOPS_AGE_KEY_FILE": "/tmp/current.age"}
        )
        assert result == b"new-ciphertext"
        command = captured[0]
        assert command[1:3] == ["rotate", "--in-place"]
        assert command[3] == option
        assert command[4] == "age1new"
        assert command[command.index("--filename-override") + 1] == str(source)
        assert Path(command[-1]).parent == workspace.path


def test_age_recipient_from_identity_rejects_project_path(tmp_path: Path) -> None:
    identity = tmp_path / "project" / "identity.age"
    identity.parent.mkdir()
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o600)
    with pytest.raises(encryption.SecurityError, match="outside the project"):
        encryption.age_recipient_from_identity(identity, tmp_path / "project")


def test_age_recipient_from_identity_requires_private_permissions(tmp_path: Path) -> None:
    identity = tmp_path / "identity.age"
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o644)
    with pytest.raises(encryption.SecurityError, match="permissions"):
        encryption.age_recipient_from_identity(identity, tmp_path / "project")


def test_age_recipient_from_identity_returns_public_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    identity = tmp_path / "identity.age"
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o600)
    captured: list[list[str]] = []

    def fake_checked(arguments, **kwargs):
        captured.append(arguments)
        return b"age1example\n"

    monkeypatch.setattr(encryption, "_checked", fake_checked)
    assert encryption.age_recipient_from_identity(identity, tmp_path / "project") == "age1example"
    assert captured == [["age-keygen", "-y", str(identity)]]
