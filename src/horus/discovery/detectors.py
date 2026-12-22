from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from horus.manifest.models import EncryptionInfo

ANSIBLE_VAULT_HEADER = b"$ANSIBLE_VAULT;"
_SOPS_ENV_MARKER = re.compile(rb"^\s*#\s*sops_", re.MULTILINE)


def detect_encryption(path: Path, content: bytes | None = None) -> EncryptionInfo | None:
    data = path.read_bytes() if content is None else content
    if data.startswith(ANSIBLE_VAULT_HEADER):
        return EncryptionInfo(tool="ansible-vault", format="opaque")

    if _SOPS_ENV_MARKER.search(data):
        provider = _detect_env_provider(data)
        return EncryptionInfo(tool="sops", provider=provider, format="dotenv")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None

    document = _parse_json(text)
    file_format = "json"
    if document is None:
        document = _parse_yaml(text)
        file_format = "yaml"

    metadata = document.get("sops") if isinstance(document, dict) else None
    if not isinstance(metadata, dict):
        return None

    age_entries = metadata.get("age", [])
    recipients = tuple(
        entry["recipient"]
        for entry in age_entries
        if isinstance(entry, dict) and isinstance(entry.get("recipient"), str)
    ) if isinstance(age_entries, list) else ()

    providers: list[str] = []
    if age_entries:
        providers.append("age")
    if metadata.get("hc_vault"):
        providers.append("vault")
    if metadata.get("kms") or metadata.get("gcp_kms") or metadata.get("azure_kv") or metadata.get("pgp"):
        providers.append("other")
    provider = providers[0] if len(providers) == 1 else "multiple" if providers else "unknown"

    return EncryptionInfo(tool="sops", provider=provider, format=file_format, recipients=recipients)


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _parse_yaml(text: str) -> Any:
    yaml = YAML(typ="safe")
    try:
        return yaml.load(text)
    except Exception:
        return None


def _detect_env_provider(data: bytes) -> str:
    lowered = data.lower()
    if b"sops_age" in lowered:
        return "age"
    if b"sops_hc_vault" in lowered:
        return "vault"
    return "unknown"
