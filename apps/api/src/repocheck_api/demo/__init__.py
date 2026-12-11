"""Synthetic, versioned demo definitions and public-payload safety checks."""

from repocheck_api.demo.dataset import (
    DEMO_DUMMY_SECRET,
    DEMO_ORGANISATION_ID,
    DEMO_ORGANISATION_NAME,
    DEMO_ORGANISATION_SLUG,
    DEMO_PROJECTS,
    DEMO_REPORTS,
    DEMO_VERSION,
    DemoDataSafetyError,
    DemoProjectDefinition,
    check_public_demo_payload,
    definition_digest,
    runtime_placeholders,
)

__all__ = [
    "DEMO_DUMMY_SECRET",
    "DEMO_ORGANISATION_ID",
    "DEMO_ORGANISATION_NAME",
    "DEMO_ORGANISATION_SLUG",
    "DEMO_PROJECTS",
    "DEMO_REPORTS",
    "DEMO_VERSION",
    "DemoDataSafetyError",
    "DemoProjectDefinition",
    "check_public_demo_payload",
    "definition_digest",
    "runtime_placeholders",
]
