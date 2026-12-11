from __future__ import annotations

import json
from dataclasses import replace
from typing import Any, cast

import pytest
import test_findings_processing as acceptance
from fastapi import FastAPI
from fastapi.testclient import TestClient
from repocheck_api.browse.common import BrowseError, PageRequest
from repocheck_api.browse.comparison import compare_scans
from repocheck_api.browse.comparison_schemas import ScanComparisonResponse
from repocheck_api.models import (
    Finding,
    FindingEvent,
    FindingScanAssessment,
    Observation,
    Scan,
    new_id,
)
from sqlalchemy import select


@pytest.fixture
def history(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    return build_history(client, monkeypatch)


def build_history(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(sessions)
    store = acceptance._evidence_store()

    def process(report=None, **kwargs):
        run = acceptance._repeat_run(
            sessions,
            fixture,
            report if report is not None else fixture.report,
            **kwargs,
        )
        return acceptance._process_fixture(sessions, run, store, monkeypatch)

    def compare(before, after, page=None, organisation_id=None):
        with sessions() as session:
            original_counts = acceptance._domain_counts(session)
            result = compare_scans(
                session,
                organisation_id=organisation_id or fixture.organisation_id,
                baseline_scan_id=before,
                target_scan_id=after,
                page=page or PageRequest(),
            )
            assert not session.dirty and not session.new and not session.deleted
            assert acceptance._domain_counts(session) == original_counts
            ScanComparisonResponse.model_validate(result)
            return cast(dict[str, Any], result)

    return fixture, sessions, process, compare


def test_historical_comparison_survives_later_metadata_resolution_and_head_change(
    history,
):
    fixture, sessions, process, compare = history
    first = process()
    repeat = process()
    unchanged = compare(first, repeat)
    assert unchanged["items"] and {i["classification"] for i in unchanged["items"]} == {
        "unchanged"
    }
    report = json.loads(fixture.report)
    for result in report["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["Title"] = "Updated safe metadata"
            vulnerability["Severity"] = "CRITICAL"
    changed = process(json.dumps(report).encode())
    assert {i["classification"] for i in compare(first, changed)["items"]} == {
        "changed"
    }
    clean = process(acceptance._clean_report(fixture.report))
    resolved = compare(changed, clean)
    assert {i["classification"] for i in resolved["items"]} == {"resolved"}
    assert all(
        i["target"] is None and i["baseline"]["observationIds"] and i["eventId"]
        for i in resolved["items"]
    )
    regressed = process()
    assert {i["classification"] for i in compare(clean, regressed)["items"]} == {
        "regressed"
    }
    acceptance._advance_head(sessions, fixture)
    assert compare(first, repeat) == unchanged
    assert compare(changed, clean) == resolved


def test_first_positive_after_proven_clean_is_new_and_clean_pair_is_empty(history):
    fixture, _, process, compare = history
    first = process(acceptance._clean_report(fixture.report))
    second = process(acceptance._clean_report(fixture.report))
    empty = compare(first, second)
    assert empty["items"] == [] and empty["nextCursor"] is None
    positive = process()
    assert {i["classification"] for i in compare(second, positive)["items"]} == {"new"}


def test_cursor_is_stable_and_binds_ordered_pair_limit_and_tenant(history):
    fixture, _, process, compare = history
    first, second, third = process(), process(), process()
    full = compare(first, second)["items"]
    page = compare(first, second, PageRequest(limit=1))
    assert page["nextCursor"]
    cursor = page["nextCursor"]
    collected = page["items"]
    while page["nextCursor"]:
        page = compare(first, second, PageRequest(limit=1, cursor=page["nextCursor"]))
        collected += page["items"]
    assert collected == full
    for before, after, limit, org in (
        (second, first, 1, None),
        (first, third, 1, None),
        (first, second, 2, None),
        (first, second, 1, new_id()),
    ):
        with pytest.raises(BrowseError) as error:
            compare(before, after, PageRequest(limit=limit, cursor=cursor), org)
        assert error.value.code == "BROWSE_INVALID_QUERY"
    with pytest.raises(BrowseError):
        compare(first, second, PageRequest(limit=1, cursor=cursor + "x"))


def test_foreign_missing_incomplete_and_identical_scans_have_safe_errors(history):
    _, sessions, process, compare = history
    first, second = process(), process()
    for baseline, target, org in (
        (new_id(), second, None),
        (first, new_id(), None),
        (first, second, new_id()),
    ):
        with pytest.raises(BrowseError) as error:
            compare(baseline, target, organisation_id=org)
        assert error.value.code == "BROWSE_NOT_FOUND"
    with pytest.raises(BrowseError) as error:
        compare(first, first)
    assert error.value.code == "BROWSE_INVALID_QUERY"
    with sessions() as session, session.begin():
        scan = session.get(Scan, second)
        scan.status = "processing"
    with pytest.raises(BrowseError) as error:
        compare(first, second)
    assert error.value.code == "BROWSE_INVALID_QUERY"


def test_reversed_order_and_other_profile_are_observed_only(history):
    fixture, sessions, process, compare = history
    first, second = process(), process()
    reversed_pair = compare(second, first)
    assert reversed_pair["reasons"] == ["target_not_after_baseline"]
    assert {i["classification"] for i in reversed_pair["items"]} == {"observed_only"}
    trust_id = acceptance._filtered_profile_trust(sessions, fixture)
    other = process(acceptance._clean_report(fixture.report), trust_id=trust_id)
    result = compare(first, other)
    assert result["reasons"] == ["scope_mismatch"]
    assert {i["classification"] for i in result["items"]} == {"observed_only"}


@pytest.mark.parametrize("report_kind", ["partial", "empty", "missing"])
def test_partial_and_report_shells_never_invent_absence(history, report_kind):
    fixture, _, process, compare = history
    first = process()
    if report_kind == "partial":
        second = process(
            acceptance._clean_report(fixture.report),
            partial_analyzer="vulnerability_library",
        )
    else:
        report = {"SchemaVersion": 2, "Trivy": {"Version": "0.57.1"}}
        if report_kind == "empty":
            report["Results"] = []
        second = process(json.dumps(report).encode())
    result = compare(first, second)
    assert result["status"] == "observed_only"
    assert result["items"] and {i["classification"] for i in result["items"]} == {
        "observed_only"
    }
    vulnerability = next(
        entry for entry in result["coverage"] if entry["type"] == "vulnerability"
    )
    assert vulnerability["target"]["authoritative"] is False


def test_legacy_pair_is_observational(history, monkeypatch):
    fixture, sessions, _, compare = history
    store = acceptance._evidence_store()
    first = acceptance._process_legacy_fixture(
        sessions, fixture, fixture.report, store, monkeypatch
    )
    second = acceptance._process_legacy_fixture(
        sessions, fixture, acceptance._clean_report(fixture.report), store, monkeypatch
    )
    result = compare(first, second)
    assert result["reasons"] == ["order_unproven"]
    assert {i["classification"] for i in result["items"]} == {"observed_only"}
    assert all(
        "legacy_observational_only" in entry["baseline"]["reasons"]
        for entry in result["coverage"]
    )


@pytest.mark.parametrize(
    "corruption", ["proof", "assessment", "event", "observation", "missing_event"]
)
def test_corruption_returns_fixed_integrity_error(history, corruption):
    _, sessions, process, compare = history
    first, second = process(), process()
    with sessions() as session, session.begin():
        if corruption == "proof":
            scan = session.get(Scan, second)
            scan.provenance_digest = "0" * 64
        elif corruption == "assessment":
            assessment = session.scalar(
                select(FindingScanAssessment).where(
                    FindingScanAssessment.scan_id == second
                )
            )
            assessment.coverage_snapshot = {
                **assessment.coverage_snapshot,
                "proofDigest": "0" * 64,
            }
        elif corruption == "observation":
            observation = session.scalar(
                select(Observation).where(Observation.scan_id == second)
            )
            observation.normalized_payload = {
                **observation.normalized_payload,
                "title": "Tampered safe title",
            }
        else:
            assessment = session.scalar(
                select(FindingScanAssessment).where(
                    FindingScanAssessment.scan_id == second
                )
            )
            event = session.scalar(
                select(FindingEvent).where(FindingEvent.assessment_id == assessment.id)
            )
            if corruption == "missing_event":
                session.delete(event)
            else:
                event.payload = {**event.payload, "scanId": new_id()}
    with pytest.raises(BrowseError) as error:
        compare(first, second)
    assert error.value.code == "BROWSE_INTEGRITY_ERROR"
    assert error.value.message == "Browse data could not be verified."


def test_current_finding_metadata_does_not_enter_projection(history):
    _, sessions, process, compare = history
    first, second = process(), process()
    original = compare(first, second)
    with sessions() as session, session.begin():
        for finding in session.scalars(select(Finding)):
            finding.metadata_snapshot = {"title": "current state must not leak"}
    assert compare(first, second) == original


def test_resource_cap_fails_closed(history, monkeypatch):
    from repocheck_api.browse import comparison

    _, _, process, compare = history
    first, second = process(), process()
    monkeypatch.setattr(comparison, "_MAX_ROWS", 1)
    with pytest.raises(BrowseError) as error:
        compare(first, second)
    assert error.value.code == "BROWSE_INTEGRITY_ERROR"


def test_all_types_keep_secret_projection_safe(client, monkeypatch):
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(
        sessions, report=acceptance._all_types_report()
    )
    store = acceptance._evidence_store()
    first = acceptance._process_fixture(sessions, fixture, store, monkeypatch)
    repeated = acceptance._repeat_run(sessions, fixture, fixture.report)
    second = acceptance._process_fixture(sessions, repeated, store, monkeypatch)
    with sessions() as session:
        result = compare_scans(
            session,
            organisation_id=fixture.organisation_id,
            baseline_scan_id=first,
            target_scan_id=second,
            page=PageRequest(),
        )
    items = cast(list[dict[str, Any]], result["items"])
    assert {item["type"] for item in items} == {
        "vulnerability",
        "misconfiguration",
        "license",
        "secret",
    }
    assert {item["classification"] for item in items} == {"unchanged"}
    dump = json.dumps(result)
    for forbidden in (
        acceptance._CANARY,
        "secretValueHmacSha256",
        "secretKeyId",
        "sourceLocator",
        "fingerprint",
    ):
        assert forbidden not in dump


def test_target_unchanged_event_does_not_prove_new_since_baseline(history):
    fixture, _, process, compare = history
    baseline = process(acceptance._clean_report(fixture.report))
    process()
    target = process()
    result = compare(baseline, target)
    assert {item["classification"] for item in result["items"]} == {"observed_only"}
    assert all(item["reasons"] == ["transition_not_proven"] for item in result["items"])


def test_late_old_scan_is_retained_without_inventing_resolution(history, monkeypatch):
    fixture, sessions, process, compare = history
    old = acceptance._repeat_run(sessions, fixture, fixture.report)
    newer_clean = process(acceptance._clean_report(fixture.report))
    late_positive = acceptance._process_fixture(
        sessions, old, acceptance._evidence_store(), monkeypatch
    )
    result = compare(late_positive, newer_clean)
    assert result["items"]
    assert all(
        item["classification"] == "observed_only"
        and item["reasons"] == ["transition_not_proven"]
        for item in result["items"]
    )


def test_many_valid_observations_are_verified_but_ids_are_bounded(client, monkeypatch):
    from repocheck_api.adapters.sdk import observation_fingerprint
    from repocheck_api.adapters.trivy import TrivyJsonAdapter

    # The SDK permits distinct misconfiguration observations with different
    # component hints; canonical misconfiguration identity intentionally ignores
    # those hints. Exercise that valid many-to-one contract through real worker
    # completion and correlation, with a deterministic fixture adapter expansion.
    original_parse = TrivyJsonAdapter.parse

    def parse_many(self, report, context):
        result = original_parse(self, report, context)
        expanded = []
        for observation in result.observations:
            if observation.finding_type != "misconfiguration":
                expanded.append(observation)
                continue
            for index in range(101):
                component = f"component-hint-{index}"
                version, fingerprint = observation_fingerprint(
                    finding_type=observation.finding_type,
                    rule_id=observation.rule_id,
                    component_identity=component,
                    installed_version=observation.installed_version,
                    subject_type=observation.subject_type,
                    subject_identity=observation.subject_identity,
                    location=observation.location,
                )
                expanded.append(
                    replace(
                        observation,
                        component_identity=component,
                        fingerprint_version=version,
                        fingerprint=fingerprint,
                    )
                )
        return replace(result, observations=tuple(expanded))

    monkeypatch.setattr(TrivyJsonAdapter, "parse", parse_many)
    assert isinstance(client.app, FastAPI)
    sessions = client.app.state.session_factory
    fixture = acceptance.build_v2_ingest_fixture(
        sessions, report=acceptance._all_types_report()
    )
    store = acceptance._evidence_store()
    first = acceptance._process_fixture(sessions, fixture, store, monkeypatch)
    repeat = acceptance._repeat_run(sessions, fixture, fixture.report)
    second = acceptance._process_fixture(sessions, repeat, store, monkeypatch)
    with sessions() as session:
        result = compare_scans(
            session,
            organisation_id=fixture.organisation_id,
            baseline_scan_id=first,
            target_scan_id=second,
            page=PageRequest(),
        )
    ScanComparisonResponse.model_validate(result)
    items = cast(list[dict[str, Any]], result["items"])
    for item in items:
        if item["type"] == "misconfiguration":
            assert item["classification"] == "unchanged"
            for side in ("baseline", "target"):
                assert item[side]["observationCount"] == 101
                assert item[side]["observationIdsTruncated"] is True
                assert len(item[side]["observationIds"]) == 100
        else:
            assert item["baseline"]["observationIdsTruncated"] is False
    # Even a non-projected 101st observation must be validated.
    projected = {value for item in items for value in item["target"]["observationIds"]}
    with sessions() as session, session.begin():
        omitted = next(
            row
            for row in session.scalars(
                select(Observation).where(Observation.scan_id == second)
            )
            if row.id not in projected
        )
        omitted.normalized_payload = {
            **omitted.normalized_payload,
            "fingerprint": "0" * 64,
        }
    with sessions() as session, pytest.raises(BrowseError) as error:
        compare_scans(
            session,
            organisation_id=fixture.organisation_id,
            baseline_scan_id=first,
            target_scan_id=second,
            page=PageRequest(),
        )
    assert error.value.code == "BROWSE_INTEGRITY_ERROR"


def test_resolution_events_do_not_share_observation_cap(history, monkeypatch):
    from repocheck_api.browse import comparison

    fixture, sessions, process, compare = history
    first = process()
    payload = json.loads(fixture.report)
    for result in payload["Results"]:
        for vulnerability in result.get("Vulnerabilities", []):
            vulnerability["VulnerabilityID"] = "CVE-2099-9999"
    second = process(json.dumps(payload).encode())
    with sessions() as session:
        baseline_count = len(
            session.scalars(
                select(Observation).where(Observation.scan_id == first)
            ).all()
        )
        target_count = len(
            session.scalars(
                select(Observation).where(Observation.scan_id == second)
            ).all()
        )
        assessment = session.scalar(
            select(FindingScanAssessment).where(FindingScanAssessment.scan_id == second)
        )
        events = session.scalars(
            select(FindingEvent).where(FindingEvent.assessment_id == assessment.id)
        ).all()
        assert len(events) > max(baseline_count, target_count)
    monkeypatch.setattr(comparison, "_MAX_ROWS", max(baseline_count, target_count))
    result = compare(first, second)
    assert {item["classification"] for item in result["items"]} == {"new", "resolved"}
    clean1 = process(acceptance._clean_report(fixture.report))
    clean2 = process(acceptance._clean_report(fixture.report))
    monkeypatch.setattr(comparison, "_MAX_ROWS", 1)
    assert compare(clean1, clean2)["items"] == []
