from __future__ import annotations

import json
import re
import secrets
import string
from dataclasses import dataclass
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from horus.errors import HorusError
from horus.operations.temporary import TemporaryWorkspace


@dataclass(frozen=True, slots=True)
class PathSegment:
    kind: str
    value: str | int | None


@dataclass(frozen=True, slots=True)
class SecretPath:
    expression: str
    segments: list[PathSegment]


@dataclass(frozen=True, slots=True)
class StructuredDocument:
    document: Any
    yaml_handler: Any


def parse_secret_path(expression: str) -> SecretPath:
    if not expression.startswith("."):
        raise HorusError("Secret paths must use jq-style syntax and start with '.'")
    tokens: list[PathSegment] = []
    index = 0
    while index < len(expression):
        if expression[index] == ".":
            index += 1
            if index < len(expression) and expression[index] == "[":
                continue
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
                    tokens.append(PathSegment("key", json.loads(expression[index : end + 1])))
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
                tokens.append(PathSegment("key", key))
                index = end
        elif expression[index] == "[":
            end = expression.find("]", index)
            if end < 0:
                raise HorusError(f"Invalid array index in secret path: {expression}")
            value = expression[index + 1 : end]
            if value == "":
                tokens.append(PathSegment("append", None))
            elif value.isdigit():
                tokens.append(PathSegment("index", int(value)))
            else:
                raise HorusError("Only non-negative numeric array indexes are supported")
            index = end + 1
        else:
            raise HorusError(f"Invalid secret path: {expression}")
    if not tokens:
        raise HorusError("Secret path cannot refer to the document root")
    return SecretPath(expression, tokens)


def _container_for(next_token: PathSegment) -> dict[str, Any] | list[Any]:
    return [] if next_token.kind != "key" else {}


def set_secret_value(document: Any, expression: str, value: Any) -> None:
    tokens = parse_secret_path(expression).segments
    current = document

    for position, token in enumerate(tokens[:-1]):
        next_token = tokens[position + 1]
        if token.kind == "key":
            key = token.value
            assert isinstance(key, str)
            if not isinstance(current, dict):
                raise HorusError(f"Secret path has an incompatible container: {expression}")
            if key not in current or current[key] is None:
                current[key] = _container_for(next_token)
            current = current[key]
        elif token.kind == "index":
            index = token.value
            assert isinstance(index, int)
            if not isinstance(current, list):
                raise HorusError(f"Secret path has an incompatible container: {expression}")
            if index >= len(current):
                current.extend([None] * (index + 1 - len(current)))
            if current[index] is None:
                current[index] = _container_for(next_token)
            current = current[index]
        else:
            if not isinstance(current, list):
                raise HorusError(f"Secret path has an incompatible container: {expression}")
            current.append(_container_for(next_token))
            current = current[-1]

    key = tokens[-1]
    if key.kind == "key":
        key_value = key.value
        assert isinstance(key_value, str)
        if not isinstance(current, dict):
            raise HorusError(f"Secret path has an incompatible container: {expression}")
        current[key_value] = value
    elif key.kind == "index":
        index = key.value
        assert isinstance(index, int)
        if not isinstance(current, list):
            raise HorusError(f"Secret path has an incompatible container: {expression}")
        if index >= len(current):
            current.extend([None] * (index + 1 - len(current)))
        current[index] = value
    else:
        if not isinstance(current, list):
            raise HorusError(f"Secret path has an incompatible container: {expression}")
        current.append(value)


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


def _load_structured(data: bytes, file_format: str) -> StructuredDocument:
    yaml = YAML(typ="rt")
    try:
        if file_format == "json":
            document = json.loads(data)
        else:
            document = yaml.load(data.decode("utf-8"))
    except (UnicodeError, ValueError, YAMLError) as error:
        raise HorusError(f"Cannot parse decrypted structured file: {error}") from error
    return StructuredDocument(document, yaml)


def _dump_structured(structured: StructuredDocument, file_format: str) -> bytes:
    document = structured.document
    yaml = structured.yaml_handler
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
    structured = _load_structured(temporary_plaintext.read_bytes(), file_format)
    set_secret_value(structured.document, expression, value)
    updated = _dump_structured(structured, file_format)
    workspace.create_file("secret-updated", updated)
    return updated
