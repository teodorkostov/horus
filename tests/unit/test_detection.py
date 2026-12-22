import json
from pathlib import Path

from horus.discovery.detectors import detect_encryption


def test_detect_ansible_vault(tmp_path: Path) -> None:
    path = tmp_path / "vault.yml"
    path.write_bytes(b"$ANSIBLE_VAULT;1.2;AES256\n0123456789\n")
    result = detect_encryption(path)
    assert result is not None
    assert result.tool == "ansible-vault"
    assert result.format == "opaque"


def test_detect_sops_json_age_recipients(tmp_path: Path) -> None:
    path = tmp_path / "secret.json"
    path.write_text(
        json.dumps({"password": "ENC[AES256_GCM,data:abc]", "sops": {"age": [{"recipient": "age1abc"}]}}),
        encoding="utf-8",
    )
    result = detect_encryption(path)
    assert result is not None
    assert result.tool == "sops"
    assert result.provider == "age"
    assert result.recipients == ("age1abc",)
    assert result.format == "json"


def test_detect_sops_yaml_vault(tmp_path: Path) -> None:
    path = tmp_path / "secret.yaml"
    path.write_text("password: ENC[AES256_GCM,data:abc]\nsops:\n  hc_vault:\n    - vault.example\n", encoding="utf-8")
    result = detect_encryption(path)
    assert result is not None
    assert result.provider == "vault"
    assert result.format == "yaml"


def test_detect_sops_dotenv(tmp_path: Path) -> None:
    path = tmp_path / "secret.env"
    path.write_text("PASSWORD=ENC[AES256_GCM,data:abc]\n# sops_age__list_0__recipient=age1abc\n", encoding="utf-8")
    result = detect_encryption(path)
    assert result is not None
    assert result.provider == "age"
    assert result.format == "dotenv"


def test_ignore_plaintext_and_binary(tmp_path: Path) -> None:
    plain = tmp_path / "plain.yml"
    plain.write_text("password: plaintext\n", encoding="utf-8")
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe\x00")
    assert detect_encryption(plain) is None
    assert detect_encryption(binary) is None
