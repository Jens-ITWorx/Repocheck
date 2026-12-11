"""Operator-controlled source providers for assessments and repository watches.

GitHub is fixed (public repositories only). A self-hosted Gitea origin is
accepted only when the operator lists it in ``REPOCHECK_ASSESSMENT_GITEA_ORIGINS``
or configures it as the https ``REPOCHECK_GITEA_BASE_URL``. Request bodies only
check the URL shape; this module decides the provider with settings.
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from repocheck_api.settings import Settings

from .common import AssessmentError

Provider = Literal["github", "gitea"]


def origin_of(canonical_url: str) -> str:
    parsed = urlsplit(canonical_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def provider_for(canonical_url: str, settings: Settings) -> Provider:
    """Provider for an already canonical URL, or a deterministic refusal."""
    origin = origin_of(canonical_url)
    if origin == "https://github.com":
        return "github"
    if origin in settings.assessment_gitea_allowed_origins:
        return "gitea"
    raise AssessmentError(422, "EXTERNAL_PROVIDER_NOT_ALLOWED")
