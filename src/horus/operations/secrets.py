from __future__ import annotations

import json
import re
import secrets
import string
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from horus.errors import HorusError
from horus.operations.temporary import TemporaryWorkspace


def parse_secret_path(expression: str) -> list[str | int]:
    if not expression.startswith("."):
        raise HorusError("Secret paths must use jq-style syntax and start with '.'")
    tokens: list[str | int] = []
    index = 0
    while index < len(expression):
        if expression[index] == ".":
            index += 1
            if index < len(expression) and expression[index] == '"':
                end = index + 1
                escaped = False
                while end < len(expression):
                    char = expression[end]
                    if char == '"' and not escaped:
                        break
                    escaped = char == "\\" and not escaped
                    if char != "\\":
                        escaped = False
                    end += 1
                if end >= len(expression):
                    raise HorusError(f"Invalid secret path: {expression}")
                try:
                    tokens.append(json.loads(expression[index : end + 1]))
                except json.JSONDecodeError as error:
                    raise HorusError(f"Invalid quoted key in secret path: {expression}") from error
                index = end + 1
            else:
                end = index
                while end < len(expression) and expression[end] not in ".[":
                    end += 1
                if end == index:
                    raise HorusError(f"Invalid secret path: {expression}")
                key = expression[index:end]
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) is None:
                    raise HorusError(
                        f"Object keys containing special characters must be quoted: {key!r}"
                    )
                tokens.append(key)
                index = end
        elif expression[index] == "[":
            end = expression.find("]", index)
            if end < 0:
                raise HorusError(f"Invalid array index in secret path: {expression}")
            value = expression[index + 1 : end]
            if not value.isdigit():
                raise HorusError("Only non-negative numeric array indexes are supported")
            tokens.append(int(value))
            index = end + 1
        else:
            raise HorusError(f"Invalid secret path: {expression}")
    if not tokens:
        raise HorusError("Secret path cannot refer to the document root")
    return tokens


def _parent_and_key(document: Any, tokens: list[str | int]) -> tuple[Any, str | int]:
    current = document
    for token in tokens[:-1]:
        try:
            current = current[token]
        except (KeyError, IndexError, TypeError) as error:
            raise HorusError(f"Secret path does not exist before {token!r}") from error
    return current, tokens[-1]


def set_secret_value(document: Any, expression: str, value: Any) -> None:
    parent, key = _parent_and_key(document, parse_secret_path(expression))
    try:
        if isinstance(parent, list) and isinstance(key, int):
            parent[key] = value
        elif isinstance(parent, dict) and isinstance(key, str):
            if key not in parent:
                raise HorusError(f"Secret path does not exist: {expression}")
            parent[key] = value
        else:
            raise HorusError(f"Secret path has an incompatible container: {expression}")
    except (IndexError, KeyError) as error:
        raise HorusError(f"Secret path does not exist: {expression}") from error


def generate_secret(kind: str = "password", length: int = 32) -> str:
    if not 1 <= length <= 4096:
        raise HorusError("Secret length must be between 1 and 4096")
    if kind == "password":
        alphabet = string.ascii_letters + string.digits + "-_!@#$%^&*"
        return "".join(secrets.choice(alphabet) for _ in range(length))
    if kind == "hex":
        return secrets.token_hex((length + 1) // 2)[:length]
    if kind == "base64":
        import base64

        return base64.urlsafe_b64encode(secrets.token_bytes(length))[:length].decode()
    if kind == "uuid":
        import uuid

        return str(uuid.uuid4())
    raise HorusError(f"Unsupported secret generation type: {kind}")


def _load_structured(data: bytes, file_format: str) -> tuple[Any, Any]:
    yaml = YAML(typ="rt")
    try:
        if file_format == "json":
            document = json.loads(data)
        else:
            document = yaml.load(data.decode("utf-8"))
    except (UnicodeError, ValueError, YAMLError) as error:
        raise HorusError(f"Cannot parse decrypted structured file: {error}") from error
    return document, yaml


def _dump_structured(document: Any, yaml: Any, file_format: str) -> bytes:
    if file_format == "json":
        return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode()
    from io import StringIO

    stream = StringIO()
    try:
        yaml.dump(document, stream)
    except YAMLError as error:
        raise HorusError(f"Cannot serialize updated structured file: {error}") from error
    return stream.getvalue().encode("utf-8")


def update_structured_secret(
    plaintext: bytes,
    file_format: str,
    expression: str,
    value: Any,
    workspace: TemporaryWorkspace,
) -> bytes:
    temporary_plaintext = workspace.create_file("secret-plaintext", plaintext)
    document, yaml = _load_structured(temporary_plaintext.read_bytes(), file_format)
    set_secret_value(document, expression, value)
    updated = _dump_structured(document, yaml, file_format)
    workspace.create_file("secret-updated", updated)
    return updated
