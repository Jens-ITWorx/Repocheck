"""Check the configured issuer's public discovery and signing keys."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from pydantic import SecretStr

from .oidc_config import OidcConfig
from .oidc_provider import OidcProvider, OidcProviderError


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--public-origin", required=True)
    parser.add_argument("--ca-bundle")
    args = parser.parse_args(argv)
    try:
        config = OidcConfig(
            issuer=args.issuer,
            public_origin=args.public_origin,
            client_id="public-metadata-preflight",
            client_secret=SecretStr("unused-by-public-metadata-preflight"),
            ca_bundle=args.ca_bundle,
        )
        with OidcProvider(config) as provider:
            provider.check_public_metadata()
    except OSError, ValueError:
        print(
            json.dumps(
                {"status": "error", "code": "OIDC_PREFLIGHT_CONFIGURATION_INVALID"}
            )
        )
        return 2
    except OidcProviderError:
        print(
            json.dumps({"status": "error", "code": "OIDC_PREFLIGHT_METADATA_INVALID"})
        )
        return 1
    print(
        json.dumps({"status": "ok", "code": "OIDC_PREFLIGHT_PUBLIC_METADATA_VERIFIED"})
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
