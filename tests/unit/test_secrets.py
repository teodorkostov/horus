from __future__ import annotations

import pytest

from horus.errors import HorusError
from horus.operations.secrets import generate_secret, parse_secret_path, set_secret_value


def test_parse_jq_style_path() -> None:
    assert parse_secret_path('.service.accounts[2]."api-token"') == ["service", "accounts", 2, "api-token"]


@pytest.mark.parametrize("expression", ["", "service.password", ".", ".foo.", ".foo[bar]", ".foo["])
def test_reject_invalid_path(expression: str) -> None:
    with pytest.raises(HorusError):
        parse_secret_path(expression)


def test_set_secret_value() -> None:
    document = {"service": {"accounts": [{"password": "old"}]}}
    set_secret_value(document, ".service.accounts[0].password", "new")
    assert document["service"]["accounts"][0]["password"] == "new"


def test_set_secret_value_creates_missing_mapping_key() -> None:
    document = {"service": {"name": "api"}}

    set_secret_value(document, ".service.password", "new")

    assert document["service"]["password"] == "new"


def test_set_secret_value_does_not_create_missing_parent() -> None:
    with pytest.raises(HorusError, match="does not exist"):
        set_secret_value({"service": {}}, ".service.database.password", "new")


def test_generate_secret_formats() -> None:
    assert len(generate_secret("password", 24)) == 24
    assert len(generate_secret("hex", 31)) == 31
    assert len(generate_secret("base64", 20)) == 20
    assert len(generate_secret("uuid")) == 36


def test_generate_secret_rejects_invalid_length() -> None:
    with pytest.raises(HorusError):
        generate_secret("password", 0)


def test_update_structured_secret_round_trip(tmp_path) -> None:
    from horus.operations.secrets import update_structured_secret
    from horus.operations.temporary import TemporaryWorkspace

    plaintext = b"database:\n  password: old\n"
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        result = update_structured_secret(
            plaintext, "yaml", ".database.password", "new", workspace
        )
    assert b"password: new" in result

def test_set_secret_value_supports_quoted_keys_and_arrays() -> None:
    document = {"service-name": {"accounts": [{"api-token": "old"}]}}
    set_secret_value(document, '."service-name".accounts[0]."api-token"', "new")
    assert document["service-name"]["accounts"][0]["api-token"] == "new"


def test_generate_secret_rejects_unknown_type() -> None:
    with pytest.raises(HorusError):
        generate_secret("unknown")


def test_set_secret_value_rejects_non_numeric_array_index() -> None:
    with pytest.raises(HorusError):
        parse_secret_path(".accounts[name]")


def test_set_secret_value_rejects_type_mismatch() -> None:
    with pytest.raises(HorusError):
        set_secret_value({"accounts": []}, ".accounts.password", "new")
