"""Selected-run descriptions, with no experiment or generation attribution.

At most four existing DTO verifications run, with their existing byte limits:
per run, 256 KiB candidate, 1 MiB challenge, 64 KiB receipt and at most ten
1 MiB qualification references. Worst-case object reads total 45.25 MiB;
shared evidence may be reverified. Source bytes are never returned or cached.
"""

from __future__ import annotations

from fastapi.responses import JSONResponse

from repocheck_api.governance.policy_core import instant_text

from . import challenges, core
from . import execution_jobs as jobs
from .execution_core import clock

MAX_RESPONSE_BYTES = 256 * 1024
LIMITATIONS = (
    "selected_runs_only",
    "not_a_controlled_experiment",
    "small_sample",
    "live_states_can_change",
    "no_general_security_claim",
)


def compare(session, actor, identifiers, store):
    challenges.scope(actor)
    observed_at = instant_text(clock(session))
    rows = [
        jobs._run(session, actor.organisation_id, identifier)
        for identifier in identifiers
    ]
    runs = [jobs.dto(session, row, store) for row in rows]
    first = runs[0]
    expected = (
        first["challengeVersionId"],
        first["challengeManifestDigest"],
        first["profileDigest"],
    )
    if any(
        (
            run["challengeVersionId"],
            run["challengeManifestDigest"],
            run["profileDigest"],
        )
        != expected
        or run["manifestDigest"] != run["profileDigest"]
        for run in runs
    ):
        raise core.LabError(409, "LAB_RUN_COMPARISON_INCOMPATIBLE")
    result = {
        "schemaVersion": "lab-run-comparison-v1",
        "organisationId": actor.organisation_id,
        "authority": "descriptive_provided_candidate",
        "observedAt": observed_at,
        "limitations": list(LIMITATIONS),
        "compatibility": {
            "challengeVersionId": expected[0],
            "challengeManifestDigest": expected[1],
            "profileDigest": expected[2],
            "scoringVersion": core.SCORING_VERSION,
        },
        "runs": runs,
    }
    if len(JSONResponse(result).body) > MAX_RESPONSE_BYTES:
        raise core.LabError(409, "LAB_BUDGET_EXCEEDED")
    return result
