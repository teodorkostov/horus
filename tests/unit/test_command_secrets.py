from __future__ import annotations

from pathlib import Path

import pytest

from horus.commands import secrets
from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest
from horus.operations.temporary import TemporaryWorkspace


def _project(root: Path, entry: FileEntry) -> Path:
    (root / "secrets").mkdir()
    (root / "secrets" / "manifest.yaml").write_text(dump_manifest(Manifest("project", (entry,))))
    source = root / entry.path
    source.write_bytes(b"old-ciphertext")
    return source


def test_set_sops_secret_composes_backend_operations(monkeypatch, tmp_path: Path) -> None:
    entry = FileEntry("db.sops.yaml", EncryptionInfo("sops", "age", "yaml", ("age1abc",)))
    source = _project(tmp_path, entry)
    decrypted = iter([b"database:\n  password: old\n", b"database:\n    password: new\n"])
    monkeypatch.setattr(secrets, "age_environment", lambda root: {})
    monkeypatch.setattr(secrets, "sops_decrypt", lambda path, env=None: next(decrypted))
    monkeypatch.setattr(
        secrets, "sops_encrypt", lambda data, path, recipients, env=None: b"new-ciphertext"
    )
    monkeypatch.setattr(
        secrets, "TemporaryWorkspace", lambda: TemporaryWorkspace(tmp_path, require_tmpfs=False)
    )

    secrets.set_secret(tmp_path, entry.path, ".database.password", "new")

    assert source.read_bytes() == b"new-ciphertext"
    assert load_manifest(tmp_path / "secrets" / "manifest.yaml").files[0] == entry


def test_set_ansible_vault_secret_composes_backend_operations(
    monkeypatch, tmp_path: Path
) -> None:
    entry = FileEntry("db.json", EncryptionInfo("ansible-vault", format="opaque"))
    source = _project(tmp_path, entry)
    decrypted = iter([
        b'{"database":{"password":"old"}}',
        b'{\n  "database": {\n    "password": "new"\n  }\n}\n',
    ])
    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "password")
    monkeypatch.setattr(secrets, "ansible_vault_decrypt", lambda *args: next(decrypted))
    monkeypatch.setattr(
        secrets, "ansible_vault_encrypt", lambda *args: b"new-vault-ciphertext"
    )
    monkeypatch.setattr(
        secrets, "TemporaryWorkspace", lambda: TemporaryWorkspace(tmp_path, require_tmpfs=False)
    )

    secrets.set_secret(tmp_path, entry.path, ".database.password", "new")

    assert source.read_bytes() == b"new-vault-ciphertext"


def test_set_ansible_vault_secret_creates_new_root_key(
    monkeypatch, tmp_path: Path
) -> None:
    entry = FileEntry("asdf.yaml", EncryptionInfo("ansible-vault", format="opaque"))
    source = _project(tmp_path, entry)
    updated_plaintext = []
    decrypted = iter([b"existing: value\n", b"existing: value\nasdf_secret: new-value\n"])

    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "password")
    monkeypatch.setattr(secrets, "ansible_vault_decrypt", lambda *args: next(decrypted))
    monkeypatch.setattr(
        secrets,
        "ansible_vault_encrypt",
        lambda plaintext, *args: updated_plaintext.append(plaintext) or b"new-vault-ciphertext",
    )
    monkeypatch.setattr(
        secrets, "TemporaryWorkspace", lambda: TemporaryWorkspace(tmp_path, require_tmpfs=False)
    )

    secrets.set_secret(tmp_path, entry.path, ".asdf_secret", "new-value")

    assert b"asdf_secret: new-value" in updated_plaintext[0]
    assert source.read_bytes() == b"new-vault-ciphertext"


def test_set_secret_rejects_sops_without_age(tmp_path: Path) -> None:
    entry = FileEntry("db.yaml", EncryptionInfo("sops", "vault", "yaml"))
    _project(tmp_path, entry)

    with pytest.raises(HorusError, match="age only"):
        secrets.set_secret(tmp_path, entry.path, ".password", "x")


def test_set_secret_rejects_sops_dotenv(tmp_path: Path) -> None:
    entry = FileEntry("db.env", EncryptionInfo("sops", "age", "dotenv", ("age1abc",)))
    _project(tmp_path, entry)

    with pytest.raises(HorusError, match="dotenv"):
        secrets.set_secret(tmp_path, entry.path, ".PASSWORD", "x")


def test_set_ansible_vault_secret_creates_missing_nested_array_path(
    monkeypatch, tmp_path: Path
) -> None:
    entry = FileEntry("asdf.yaml", EncryptionInfo("ansible-vault", format="opaque"))
    source = _project(tmp_path, entry)
    encrypted_plaintext = []
    decrypted = iter(
        [
            b"existing: value\n",
            b"existing: value\narray:\n- user: new-value\n",
        ]
    )

    monkeypatch.setenv("HORUS_ANSIBLE_VAULT_PASSWORD", "password")
    monkeypatch.setattr(secrets, "ansible_vault_decrypt", lambda *args: next(decrypted))
    monkeypatch.setattr(
        secrets,
        "ansible_vault_encrypt",
        lambda plaintext, *args: encrypted_plaintext.append(plaintext) or b"new-vault-ciphertext",
    )
    monkeypatch.setattr(
        secrets, "TemporaryWorkspace", lambda: TemporaryWorkspace(tmp_path, require_tmpfs=False)
    )

    secrets.set_secret(tmp_path, entry.path, ".array.[].user", "new-value")

    assert b"array:" in encrypted_plaintext[0]
    assert b"user: new-value" in encrypted_plaintext[0]
    assert source.read_bytes() == b"new-vault-ciphertext"
