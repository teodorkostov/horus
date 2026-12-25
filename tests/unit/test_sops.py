from __future__ import annotations

from pathlib import Path

import pytest

from horus.errors import HorusError, ProcessError, SecurityError
from horus.operations import sops
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessEnvironment


def test_sops_encrypt_builds_age_arguments(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, object] = {}

    def fake_run(arguments, **kwargs):
        captured["arguments"] = arguments
        captured["input_data"] = kwargs["input_data"]
        return b"ciphertext"

    monkeypatch.setattr(sops, "run_checked_command", fake_run)
    result = sops.sops_encrypt(
        b"password: secret\n", tmp_path / "x.sops.yaml", ["age1abc", "age1def"]
    )
    assert result == b"ciphertext"
    assert captured["input_data"] == b"password: secret\n"
    arguments = captured["arguments"]
    assert arguments[arguments.index("--age") + 1] == "age1abc,age1def"


def test_sops_encrypt_rejects_invalid_recipient(tmp_path: Path) -> None:
    with pytest.raises(HorusError):
        sops.sops_encrypt(b"x", tmp_path / "x.yaml", ["not-an-age-key"])


def test_sops_format_for_path_supports_dotenv(tmp_path: Path) -> None:
    assert sops.sops_format_for_path(tmp_path / "service.sops.env") == "dotenv"


def test_sops_format_for_path_rejects_unknown_format(tmp_path: Path) -> None:
    with pytest.raises(HorusError):
        sops.sops_format_for_path(tmp_path / "service.toml")


def test_age_validate_recipients_deduplicates_and_rejects_empty() -> None:
    assert sops.age_validate_recipients(["age1abc", "age1abc"]) == ["age1abc"]
    with pytest.raises(HorusError):
        sops.age_validate_recipients([])


def test_age_create_identity_returns_public_recipient(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "private" / "identity.txt"

    def fake_checked(arguments, **kwargs):
        if arguments[1] == "-o":
            Path(arguments[2]).write_text("AGE-SECRET-KEY-example")
            return b""
        return b"age1example"

    monkeypatch.setattr(sops, "run_checked_command", fake_checked)
    recipient = sops.age_create_identity(target, tmp_path / "project")
    assert recipient == "age1example"
    assert target.stat().st_mode & 0o777 == 0o600


def test_age_create_identity_rejects_project_path(tmp_path: Path) -> None:
    with pytest.raises(SecurityError):
        sops.age_create_identity(tmp_path / "project" / "identity", tmp_path / "project")


def test_age_create_identity_removes_partial_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "identity.txt"

    def fake_checked(arguments, **kwargs):
        if arguments[1] == "-o":
            target.write_text("partial")
            return b""
        raise ProcessError("cannot derive public key")

    monkeypatch.setattr(sops, "run_checked_command", fake_checked)
    with pytest.raises(ProcessError):
        sops.age_create_identity(target, tmp_path / "project")
    assert not target.exists()


def test_age_recipient_from_identity_rejects_project_path(tmp_path: Path) -> None:
    identity = tmp_path / "project" / "identity.age"
    identity.parent.mkdir()
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o600)
    with pytest.raises(SecurityError, match="outside the project"):
        sops.age_recipient_from_identity(identity, tmp_path / "project")


def test_age_recipient_from_identity_requires_private_permissions(tmp_path: Path) -> None:
    identity = tmp_path / "identity.age"
    identity.write_text("AGE-SECRET-KEY-example")
    identity.chmod(0o644)
    with pytest.raises(SecurityError, match="permissions"):
        sops.age_recipient_from_identity(identity, tmp_path / "project")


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

    monkeypatch.setattr(sops, "run_checked_command", fake_checked)
    assert sops.age_recipient_from_identity(identity, tmp_path / "project") == "age1example"
    assert captured == [["age-keygen", "-y", str(identity)]]


def test_age_rotate_sops_file_reencrypts_and_verifies(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    decrypt_calls = iter([b"password: value\n", b"password: value\n"])
    encrypted_recipients: list[tuple[str, ...]] = []
    verification_env = ProcessEnvironment({"SOPS_AGE_KEY_FILE": "/outside/new.age"}, set())
    seen_envs: list[object] = []
    monkeypatch.setattr(
        sops, "sops_decrypt", lambda path, env=None: seen_envs.append(env) or next(decrypt_calls)
    )
    monkeypatch.setattr(
        sops,
        "sops_encrypt",
        lambda data, path, recipients, env=None: encrypted_recipients.append(tuple(recipients))
        or b"ciphertext",
    )
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        ciphertext = sops.age_rotate_sops_file(
            tmp_path / "config.sops.yaml",
            ["age1new"],
            workspace,
            env=ProcessEnvironment({"SOPS_AGE_KEY": "old-private"}, set()),
            verification_env=verification_env,
        )
    assert ciphertext == b"ciphertext"
    assert encrypted_recipients == [("age1new",)]
    assert seen_envs == [
        ProcessEnvironment({"SOPS_AGE_KEY": "old-private"}, set()), verification_env
    ]


def test_age_rotate_sops_file_rejects_verification_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    decrypt_calls = iter([b"original", b"different"])
    monkeypatch.setattr(sops, "sops_decrypt", lambda *args, **kwargs: next(decrypt_calls))
    monkeypatch.setattr(sops, "sops_encrypt", lambda *args, **kwargs: b"ciphertext")
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        with pytest.raises(HorusError, match="verification failed"):
            sops.age_rotate_sops_file(
                tmp_path / "config.sops.yaml", ["age1new"], workspace
            )
