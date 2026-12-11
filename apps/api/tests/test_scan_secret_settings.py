from __future__ import annotations

from pydantic import SecretStr
from repocheck_api.settings import Settings


def test_environment_secret_config_is_loaded_without_repr_leak(monkeypatch) -> None:
    key_hex = "d4" * 32
    key_id = "kms-secret-2026-10"
    monkeypatch.setenv("REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX", key_hex)
    monkeypatch.setenv("REPOCHECK_SCAN_SECRET_HMAC_KEY_ID", key_id)

    settings = Settings.from_env()

    assert isinstance(settings.scan_secret_hmac_key_hex, SecretStr)
    assert settings.scan_secret_hmac_key_hex.get_secret_value() == key_hex
    assert settings.scan_secret_hmac_key_id == key_id
    assert key_hex not in repr(settings)
    assert key_id not in repr(settings)


def test_invalid_key_encoding_is_deferred_until_secret_admission(monkeypatch) -> None:
    invalid_key = "not-a-hex-key"
    monkeypatch.setenv("REPOCHECK_SCAN_SECRET_HMAC_KEY_HEX", invalid_key)
    monkeypatch.setenv("REPOCHECK_SCAN_SECRET_HMAC_KEY_ID", "kms-secret-2026-10")

    settings = Settings.from_env()

    assert settings.scan_secret_hmac_key_hex is not None
    assert settings.scan_secret_hmac_key_hex.get_secret_value() == invalid_key
    assert invalid_key not in repr(settings)
