from pathlib import Path

from click.testing import CliRunner

from horus.cli import cli
from horus.commands.scan import scan_project
from horus.manifest import load_manifest
from horus.operations.temporary import TemporaryWorkspace


def test_scan_candidate_requires_approval_and_never_decrypts(tmp_path: Path, monkeypatch) -> None:
    vault = tmp_path / "vars" / "vault.yml"
    vault.parent.mkdir()
    vault.write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nopaque-ciphertext")
    workspace = TemporaryWorkspace(tmp_path / "scratch", require_tmpfs=False)
    workspace.base_dir.mkdir()

    def forbidden(*args, **kwargs):
        raise AssertionError("scan must not invoke a decryption process")

    monkeypatch.setattr("horus.utils.processes.run_command", forbidden)
    result = scan_project(tmp_path, workspace=workspace)
    assert "vars/vault.yml" in result.diff
    assert result.written is False
    assert not (tmp_path / "secrets" / "manifest.yaml").exists()

    result = scan_project(
        tmp_path,
        approval=True,
        workspace=TemporaryWorkspace(tmp_path / "scratch", require_tmpfs=False),
    )
    assert result.written is True
    manifest = load_manifest(tmp_path / "secrets" / "manifest.yaml")
    assert [entry.path for entry in manifest.files] == ["vars/vault.yml"]


def test_cli_init_scan_and_files(tmp_path: Path) -> None:
    runner = CliRunner()
    initialized = runner.invoke(cli, ["--root", str(tmp_path), "init"])
    assert initialized.exit_code == 0, initialized.output
    (tmp_path / "vault").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nopaque")
    # The CLI intentionally requires a real /dev/shm tmpfs for scan.
    scanned = runner.invoke(cli, ["--root", str(tmp_path), "scan", "--accept"])
    assert scanned.exit_code == 0, scanned.output
    listed = runner.invoke(cli, ["--root", str(tmp_path), "files"])
    assert listed.exit_code == 0, listed.output
    assert "vault" in listed.output


def test_scan_unchanged_manifest_does_not_require_workspace(tmp_path: Path) -> None:
    from horus.commands.init import initialize_project

    initialize_project(tmp_path)
    result = scan_project(
        tmp_path,
        approval=True,
        workspace=TemporaryWorkspace(tmp_path / "must-not-be-created", require_tmpfs=False),
    )
    assert result.diff == "No manifest changes."
    assert result.written is False
    assert not (tmp_path / "must-not-be-created").exists()


def test_scan_preserves_existing_manifest_when_not_approved(tmp_path: Path) -> None:
    from horus.commands.init import initialize_project

    initialize_project(tmp_path)
    manifest_path = tmp_path / "secrets" / "manifest.yaml"
    before = manifest_path.read_bytes()
    (tmp_path / "new-vault").write_bytes(b"$ANSIBLE_VAULT;1.1;AES256\nopaque")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    result = scan_project(
        tmp_path,
        approval=False,
        workspace=TemporaryWorkspace(scratch, require_tmpfs=False),
    )
    assert result.written is False
    assert manifest_path.read_bytes() == before


def test_scan_refuses_symlinked_secrets_directory(tmp_path: Path) -> None:
    from horus.errors import SecurityError

    real = tmp_path / "real-secrets"
    real.mkdir()
    (tmp_path / "secrets").symlink_to(real, target_is_directory=True)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    import pytest

    with pytest.raises(SecurityError, match="must not be symlinks"):
        scan_project(
            tmp_path,
            approval=True,
            workspace=TemporaryWorkspace(scratch, require_tmpfs=False),
        )
