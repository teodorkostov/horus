from __future__ import annotations

import json
import math
import os
import re
import stat
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from horus.errors import HorusError, SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessEnvironment, run_checked_command

_AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]+$")


def sops_format_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix in {".env", ".dotenv"}:
        return "dotenv"
    raise HorusError(f"Unsupported structured SOPS format: {path.suffix or '(no extension)'}")


def age_validate_recipients(recipients: list[str]) -> list[str]:
    values = list(dict.fromkeys(item.strip() for item in recipients if item.strip()))
    if not values or any(not _AGE_RECIPIENT.fullmatch(item) for item in values):
        raise HorusError("At least one valid age recipient is required")
    return values


def sops_decrypt(path: Path, *, env: ProcessEnvironment | None = None) -> bytes:
    return run_checked_command(["sops", "--decrypt", str(path)], env=env)


def _structured_values_match(original: object, decrypted: object) -> bool:
    if type(original) is not type(decrypted):
        return False
    if isinstance(original, dict):
        if not isinstance(decrypted, dict) or original.keys() != decrypted.keys():
            return False
        return all(
            _structured_values_match(original[key], decrypted[key]) for key in original
        )
    if isinstance(original, list):
        if not isinstance(decrypted, list) or len(original) != len(decrypted):
            return False
        return all(
            _structured_values_match(left, right)
            for left, right in zip(original, decrypted, strict=True)
        )
    if isinstance(original, float) and isinstance(decrypted, float) and math.isnan(original):
        return math.isnan(decrypted)
    return original == decrypted


def sops_plaintext_matches(original: bytes, decrypted: bytes, file_format: str) -> bool:
    """Compare SOPS data while allowing its YAML/JSON serializers to normalize formatting."""
    if file_format == "yaml":
        try:
            original_value = YAML(typ="safe").load(original.decode("utf-8"))
            decrypted_value = YAML(typ="safe").load(decrypted.decode("utf-8"))
        except (UnicodeDecodeError, YAMLError) as error:
            raise HorusError("Unable to verify SOPS YAML plaintext") from error
        return _structured_values_match(original_value, decrypted_value)

    if file_format == "json":
        try:
            original_value = json.loads(original)
            decrypted_value = json.loads(decrypted)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise HorusError("Unable to verify SOPS JSON plaintext") from error
        return _structured_values_match(original_value, decrypted_value)

    # SOPS dotenv output is line-oriented; retain strict comparison for that format.
    return original == decrypted


def sops_encrypt(
    plaintext: bytes,
    destination: Path,
    recipients: list[str],
    *,
    env: ProcessEnvironment | None = None,
) -> bytes:
    selected = age_validate_recipients(recipients)
    file_format = sops_format_for_path(destination)
    arguments = [
        "sops",
        "encrypt",
        "--filename-override",
        str(destination),
        "--input-type",
        file_format,
        "--output-type",
        file_format,
        "--age",
        ",".join(selected),
    ]
    return run_checked_command(arguments, env=env, input_data=plaintext)


def age_create_identity(destination: Path, project_root: Path) -> str:
    candidate = destination.expanduser()
    root = project_root.resolve()
    if candidate.absolute() == root or root in candidate.absolute().parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    target = candidate.resolve()
    if target == root or root in target.parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    if target.exists():
        raise HorusError(f"Identity file already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        run_checked_command(["age-keygen", "-o", str(target)])
        os.chmod(target, 0o600)
        recipient = run_checked_command(["age-keygen", "-y", str(target)]).decode().strip()
        return age_validate_recipients([recipient])[0]
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def age_recipient_from_environment(project_root: Path) -> str | None:
    identity_file = os.environ.get("SOPS_AGE_KEY_FILE")
    if not identity_file:
        return None
    return age_recipient_from_identity(Path(identity_file), project_root)


def age_recipient_from_identity(identity: Path, project_root: Path) -> str:
    candidate = identity.expanduser()
    root = project_root.resolve()
    if candidate.absolute() == root or root in candidate.absolute().parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    target = candidate.resolve(strict=True)
    if not target.is_file() or target == root or root in target.parents:
        raise SecurityError(
            "Private age identities must be regular files outside the project directory"
        )
    if stat.S_IMODE(target.stat().st_mode) & 0o077:
        raise SecurityError("Age identity file permissions must not allow group or other access")
    recipient = run_checked_command(["age-keygen", "-y", str(target)]).decode().strip()
    return age_validate_recipients([recipient])[0]


def age_update_sops_recipients(
    path: Path,
    recipients: list[str],
    workspace: TemporaryWorkspace,
    *,
    env: ProcessEnvironment | None = None,
) -> bytes:
    """Update a SOPS file's age recipients without rotating its data key."""
    selected = age_validate_recipients(recipients)
    config_json = json.dumps({"creation_rules": [{"age": selected}]})
    config_path = workspace.create_file("sops-identity-config.json", config_json.encode())
    staged = workspace.create_file(
        f"sops-identity-update{path.suffix or '.yaml'}", path.read_bytes()
    )
    run_checked_command(
        ["sops", "--config", str(config_path), "updatekeys", "-y", str(staged)],
        env=env,
    )
    return staged.read_bytes()


def age_rotate_sops_file(
    path: Path,
    recipients: list[str],
    workspace: TemporaryWorkspace,
    *,
    env: ProcessEnvironment | None = None,
    verification_env: ProcessEnvironment | None = None,
) -> bytes:
    selected = age_validate_recipients(recipients)
    plaintext = sops_decrypt(path, env=env)
    workspace.create_file("sops-rotation-plaintext", plaintext)
    ciphertext = sops_encrypt(plaintext, path, selected, env=env)
    staged = workspace.create_file(f"sops-rotated-ciphertext{path.suffix or '.yaml'}", ciphertext)
    verified = sops_decrypt(staged, env=verification_env if verification_env is not None else env)
    if not sops_plaintext_matches(plaintext, verified, sops_format_for_path(path)):
        raise HorusError("SOPS identity rotation verification failed")
    return ciphertext
