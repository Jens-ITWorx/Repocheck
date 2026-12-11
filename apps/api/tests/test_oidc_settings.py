from __future__ import annotations

import pytest
from pydantic import SecretStr
from repocheck_api.identity.oidc_config import OidcConfig
from repocheck_api.settings import Settings


def config(**overrides: object) -> OidcConfig:
    values = dict(
        public_origin="https://web.example",
        issuer="https://id.example/application/o/vulnweave/",
        client_id="vulnweave",
        client_secret=SecretStr("fixture-client-secret"),
    )
    values.update(overrides)
    return OidcConfig(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "origin",
    [
        "http://web.example",
        "https://web.example/",
        "https://web.example/other",
        "https://user:password@web.example",
        "https://web.example?key=fixture-secret",
        "https://web.example#fragment",
        "https://web.example\\path",
        "https://web.example:0",
        "https://web.example\n",
        "https://web.example?",
        "https://web.example#",
        "https://web.example:443",
        "https://WEB.example",
        "HTTPS://web.example",
    ],
)
def test_invalid_public_origin_is_rejected_without_reflection(origin: str) -> None:
    with pytest.raises(ValueError) as exc:
        config(public_origin=origin)
    assert origin not in str(exc.value)
    assert "fixture-secret" not in str(exc.value)


@pytest.mark.parametrize(
    "issuer",
    [
        "http://id.example",
        "https://id.example?token=private",
        "https://id.example/%2fother",
        "https://user:password@id.example",
        "https://id.example:invalid",
        "https://id.example#fragment",
    ],
)
def test_invalid_issuer_is_rejected(issuer: str) -> None:
    with pytest.raises(ValueError):
        config(issuer=issuer)


def test_fixed_callback_and_secret_safe_repr() -> None:
    value = config()
    assert value.redirect_uri == "https://web.example/api/auth/callback/authentik"
    assert "fixture-client-secret" not in repr(value)


def test_enabled_oidc_rejects_development_identity_bootstrap() -> None:
    with pytest.raises(ValueError, match="production"):
        Settings(oidc=config())


def test_production_machine_api_can_remain_without_human_login() -> None:
    assert Settings(environment="production").oidc is None


def test_enabled_oidc_requires_complete_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("REPOCHECK_ENV", "production")
    monkeypatch.setenv("REPOCHECK_OIDC_ENABLED", "true")
    for name in (
        "REPOCHECK_PUBLIC_ORIGIN",
        "REPOCHECK_OIDC_ISSUER",
        "REPOCHECK_OIDC_CLIENT_ID",
        "REPOCHECK_OIDC_CLIENT_SECRET",
        "REPOCHECK_OIDC_CLIENT_SECRET_FILE",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError, match="OIDC"):
        Settings.from_env()


@pytest.mark.parametrize("flag", ["TRUE", "1", "yes", "", "false "])
def test_invalid_enable_flag_fails_closed(
    monkeypatch: pytest.MonkeyPatch, flag: str
) -> None:
    monkeypatch.setenv("REPOCHECK_OIDC_ENABLED", flag)
    with pytest.raises(ValueError, match="OIDC"):
        Settings.from_env()


def test_protected_secret_file_and_conflicting_sources(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    secret_file = tmp_path / "client-secret"
    secret_file.write_text("isolated-secret\n", encoding="utf-8")
    values = {
        "REPOCHECK_ENV": "production",
        "REPOCHECK_OIDC_ENABLED": "true",
        "REPOCHECK_PUBLIC_ORIGIN": "https://web.example",
        "REPOCHECK_OIDC_ISSUER": "https://id.example/application/o/vulnweave/",
        "REPOCHECK_OIDC_CLIENT_ID": "client",
        "REPOCHECK_OIDC_CLIENT_SECRET_FILE": str(secret_file),
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("REPOCHECK_OIDC_CLIENT_SECRET", raising=False)
    resolved = Settings.from_env().oidc
    assert resolved is not None
    assert resolved.client_secret.get_secret_value() == "isolated-secret"
    assert "isolated-secret" not in repr(resolved)
    monkeypatch.setenv("REPOCHECK_OIDC_CLIENT_SECRET", "another-secret")
    with pytest.raises(ValueError) as exc:
        Settings.from_env()
    assert "another-secret" not in str(exc.value)
