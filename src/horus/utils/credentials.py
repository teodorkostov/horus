from __future__ import annotations

import os
import stat
from pathlib import Path

import click

from horus.errors import HorusError, SecurityError
from horus.utils.processes import ProcessEnvironment


def age_environment(project_root: Path) -> ProcessEnvironment:
    values: dict[str, str] = {}
    identity = os.environ.get("SOPS_AGE_KEY")
    identity_file = os.environ.get("SOPS_AGE_KEY_FILE")
    if identity:
        values["SOPS_AGE_KEY"] = identity
    if identity_file:
        candidate = Path(identity_file).expanduser()
        project = project_root.resolve()
        if candidate.absolute() == project or project in candidate.absolute().parents:
            raise SecurityError(
                "Private age identities must be stored outside the project directory"
            )
        path = candidate.resolve(strict=True)
        if path == project or project in path.parents:
            raise SecurityError(
                "Private age identities must be stored outside the project directory"
            )
        if not path.is_file():
            raise SecurityError("SOPS_AGE_KEY_FILE must refer to a regular file")
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise SecurityError(
                "Age identity file permissions must not allow group or other access"
            )
        values["SOPS_AGE_KEY_FILE"] = str(path)
    return ProcessEnvironment(values, set())


def _read_ansible_vault_password_file(variable: str, value: str) -> str:
    path = Path(value).expanduser()
    try:
        if not path.is_file():
            raise OSError("not a regular file")
        password = path.read_text(encoding="utf-8").rstrip("\r\n")
    except (OSError, UnicodeError) as error:
        raise HorusError(
            f"Unable to read the Ansible Vault password file from {variable}"
        ) from error
    if not password:
        raise HorusError(f"The Ansible Vault password file from {variable} is empty")
    return password


def ansible_vault_password() -> str:
    """Resolve an existing Ansible Vault password, prompting when none is configured."""
    horus_password = os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD")
    horus_password_file = os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD_FILE")
    ansible_password = os.environ.get("ANSIBLE_VAULT_PASSWORD")
    ansible_password_file = os.environ.get("ANSIBLE_VAULT_PASSWORD_FILE")

    has_horus_credential = bool(horus_password or horus_password_file)
    has_ansible_credential = bool(ansible_password or ansible_password_file)
    if has_horus_credential and has_ansible_credential:
        click.echo(
            "Both HORUS_ANSIBLE_VAULT_* and ANSIBLE_VAULT_* credentials are set; "
            "using the HORUS_ prefixed credentials."
        )

    if horus_password:
        return horus_password
    if horus_password_file:
        return _read_ansible_vault_password_file(
            "HORUS_ANSIBLE_VAULT_PASSWORD_FILE", horus_password_file
        )
    if ansible_password:
        return ansible_password
    if ansible_password_file:
        return _read_ansible_vault_password_file(
            "ANSIBLE_VAULT_PASSWORD_FILE", ansible_password_file
        )
    return click.prompt("Ansible Vault password", hide_input=True)


def prompt_new_ansible_vault_password() -> str:
    """Prompt for a new password without consulting existing-password environment settings."""
    return click.prompt(
        "New Ansible Vault password", hide_input=True, confirmation_prompt=True
    )
