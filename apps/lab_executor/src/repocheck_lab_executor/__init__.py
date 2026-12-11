"""Scoped, provider-free Lab execution; native qualification is separate."""

__version__ = "0.1.0.dev0"


def _adopt_legacy_environment() -> None:
    """Accept pre-rename VULNWEAVE_* settings until a deployment uses REPOCHECK_*."""
    import os

    for key, value in tuple(os.environ.items()):
        if key.startswith("VULNWEAVE_"):
            os.environ.setdefault("REPOCHECK_" + key.removeprefix("VULNWEAVE_"), value)


_adopt_legacy_environment()
