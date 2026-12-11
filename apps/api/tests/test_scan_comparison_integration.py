from __future__ import annotations

import os
from collections.abc import Callable
from functools import partial
from typing import Any

import pytest
import test_browse_comparison as comparison
import test_findings_processing as acceptance
from fastapi.testclient import TestClient
from repocheck_api.browse.comparison_schemas import ScanComparisonResponse
from repocheck_api.main import create_app
from repocheck_api.settings import Settings
from scan_test_support import isolated_scan_services
from test_scan_comparison_api import assert_retained_http_comparison

_SCENARIOS: tuple[Callable[[Any], None], ...] = (
    comparison.test_historical_comparison_survives_later_metadata_resolution_and_head_change,
    comparison.test_first_positive_after_proven_clean_is_new_and_clean_pair_is_empty,
    comparison.test_cursor_is_stable_and_binds_ordered_pair_limit_and_tenant,
    comparison.test_reversed_order_and_other_profile_are_observed_only,
    comparison.test_target_unchanged_event_does_not_prove_new_since_baseline,
)


@pytest.mark.skipif(
    os.environ.get("REPOCHECK_TEST_SERVICES") != "1",
    reason="set REPOCHECK_TEST_SERVICES=1 to enable PostgreSQL/MinIO/Redis tests",
)
@pytest.mark.parametrize("scenario", _SCENARIOS, ids=lambda scenario: scenario.__name__)
def test_scan_comparison_with_real_services(
    scenario: Callable[[Any], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Managed FULL must execute these scenarios against disposable real services.
    # Every scenario receives its own migrated schema, bucket and queue.
    with isolated_scan_services() as services:
        assert services.engine.dialect.name == "postgresql"
        app = create_app(
            Settings.from_env(),
            engine=services.engine,
            session_factory=services.sessions,
            evidence_store=services.store,
        )
        monkeypatch.setattr(acceptance, "_evidence_store", lambda: services.store)
        process = acceptance._process_fixture
        monkeypatch.setattr(
            acceptance, "_process_fixture", partial(process, queue=services.queue)
        )
        with TestClient(app) as client:
            fixture, sessions, ingest, compare = comparison.build_history(
                client, monkeypatch
            )

            def validated_compare(*args: Any, **kwargs: Any) -> dict[str, Any]:
                result = compare(*args, **kwargs)
                ScanComparisonResponse.model_validate(result)
                return result

            scenario((fixture, sessions, ingest, validated_compare))
            # Scenarios may move the repository head; the HTTP retention check
            # needs its own unchanged history on the same real services.
            fresh = comparison.build_history(client, monkeypatch)
            fresh_compare = fresh[3]

            def validated_fresh_compare(*args: Any, **kwargs: Any) -> dict[str, Any]:
                result = fresh_compare(*args, **kwargs)
                ScanComparisonResponse.model_validate(result)
                return result

            assert_retained_http_comparison(
                client, (fresh[0], fresh[1], fresh[2], validated_fresh_compare)
            )
