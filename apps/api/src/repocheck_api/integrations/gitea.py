"""Gitea pull request checks bound to exact commit pairs (G02).

Flow: an HMAC-signed ``pull_request`` webhook records the head and merge base
of a pull request in a bound repository and opens a check for that pair.
The worker resolves waiting checks once completed scans exist for the head and
its merge base, runs the active policy (G01), and queues a commit status in a
transactional outbox. Delivery is separate, retried and pausable.

Guarantees:
- a status is always posted to the commit it was decided for, so an older head
  can never make a newer head green;
- nothing is ever posted as ``success`` without a recorded policy evaluation;
- missing evidence becomes an explicit decision after the configured wait,
  following the policy's evidence effect.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast
from urllib.parse import quote

import httpx
from sqlalchemy import Select, and_, func, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from repocheck_api.governance.policy import (
    PolicyError,
    active_policy,
    evaluate_policy,
)
from repocheck_api.governance.policy_core import instant_text
from repocheck_api.models import (
    AuditEvent,
    CommitStatusDelivery,
    GiteaPullRequest,
    GiteaRepositoryBinding,
    GiteaWebhookDelivery,
    IssuedScanRun,
    PolicyCheck,
    PolicyEvaluation,
    Repository,
    RepositoryRevision,
    Scan,
    new_id,
)
from repocheck_api.settings import Settings

ADMIN_ROLES = frozenset({"administrator"})
STATUS_CONTEXT = "vulnweave/policy"
MAX_ATTEMPTS = 8
CHECK_HISTORY_PAGE_SIZE = 25
STATUS_HISTORY_PAGE_SIZE = 20
LIST_LIMIT = 100
SCAN_TARGET_LIMIT = 20
_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_DELIVERY = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}\Z")
_FULL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_EVENTS = frozenset({"pull_request", "pull_request_sync"})
_STATE_FOR = {"pass": "success", "warn": "warning", "block": "failure"}
_TIMEOUT = httpx.Timeout(10.0, connect=5.0, pool=5.0)


class GiteaError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def verify_signature(secret: str, body: bytes, supplied: str | None) -> bool:
    """Gitea signs the raw body with HMAC-SHA256 and sends it as lowercase hex."""
    if supplied is None or not _SHA256.fullmatch(supplied):
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, supplied)


def valid_delivery_id(value: str | None) -> bool:
    return value is not None and _DELIVERY.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class PullRequestEvent:
    gitea_repository_id: int
    number: int
    state: str
    head_sha: str
    baseline_sha: str
    base_ref: str
    from_fork: bool
    updated_at: datetime


def _record(value: object) -> dict[str, object]:
    if type(value) is not dict:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    return cast(dict[str, object], value)


def _int(value: object) -> int:
    if type(value) is not int or not 0 < value < 2**62:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    return value


def _sha(value: object) -> str:
    if type(value) is not str or not _SHA.fullmatch(value):
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    return value


def parse_pull_request_event(payload: object) -> PullRequestEvent:
    """Read only the fields a check needs; everything else is ignored."""
    root = _record(payload)
    repository = _record(root.get("repository"))
    pull = _record(root.get("pull_request"))
    head = _record(pull.get("head"))
    base = _record(pull.get("base"))
    base_repo = _record(base.get("repo"))
    repository_id = _int(repository.get("id"))
    if _int(base_repo.get("id")) != repository_id:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    head_repo = head.get("repo")
    head_repository_id = (
        None if head_repo is None else _int(_record(head_repo).get("id"))
    )
    state = pull.get("state")
    base_ref = base.get("ref")
    updated = pull.get("updated_at")
    if state not in ("open", "closed") or type(base_ref) is not str:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    if not 1 <= len(base_ref) <= 255 or type(updated) is not str or len(updated) > 40:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    try:
        updated_at = datetime.fromisoformat(updated)
    except ValueError:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID") from None
    if updated_at.tzinfo is None:
        raise GiteaError(400, "GITEA_PAYLOAD_INVALID")
    merge_base = pull.get("merge_base")
    baseline = (
        _sha(merge_base) if merge_base not in (None, "") else _sha(base.get("sha"))
    )
    return PullRequestEvent(
        gitea_repository_id=repository_id,
        number=_int(pull.get("number")),
        state=cast(str, state),
        head_sha=_sha(head.get("sha")),
        baseline_sha=baseline,
        base_ref=base_ref,
        from_fork=head_repository_id != repository_id,
        updated_at=_utc(updated_at),
    )


def _queue_status(
    session: Session,
    check: PolicyCheck,
    *,
    state: str,
    description: str,
    target_path: str | None,
    now: datetime,
) -> CommitStatusDelivery:
    # Only the newest status of a check is worth delivering.
    for older in session.scalars(
        select(CommitStatusDelivery).where(
            CommitStatusDelivery.organisation_id == check.organisation_id,
            CommitStatusDelivery.check_id == check.id,
            CommitStatusDelivery.status == "queued",
        )
    ):
        older.status = "superseded"
    delivery = CommitStatusDelivery(
        id=new_id(),
        organisation_id=check.organisation_id,
        check_id=check.id,
        commit_sha=check.head_sha,
        state=state,
        description=description[:140],
        target_path=target_path,
        status="queued",
        attempts=0,
        next_attempt_at=now,
        created_at=now,
    )
    session.add(delivery)
    session.flush()
    return delivery


def _matches_current_pair(check: PolicyCheck, pull: GiteaPullRequest) -> bool:
    return check.head_sha == pull.head_sha and check.baseline_sha == pull.baseline_sha


def _supersede_checks(session: Session, pull: GiteaPullRequest) -> None:
    checks = select(PolicyCheck.id).where(
        PolicyCheck.organisation_id == pull.organisation_id,
        PolicyCheck.pull_request_id == pull.id,
    )
    if pull.state == "open":
        checks = checks.where(
            or_(
                PolicyCheck.head_sha != pull.head_sha,
                PolicyCheck.baseline_sha != pull.baseline_sha,
            )
        )
    session.execute(
        update(PolicyCheck)
        .where(
            PolicyCheck.id.in_(checks),
            PolicyCheck.status == "waiting",
        )
        .values(status="superseded")
    )
    session.execute(
        update(CommitStatusDelivery)
        .where(
            CommitStatusDelivery.organisation_id == pull.organisation_id,
            CommitStatusDelivery.check_id.in_(checks),
            CommitStatusDelivery.status == "queued",
        )
        .values(status="superseded")
    )


def handle_webhook(
    session: Session,
    *,
    settings: Settings,
    delivery_id: str,
    event: str,
    payload: object,
    now: datetime,
) -> dict[str, object]:
    """Apply one authenticated delivery exactly once."""
    if session.scalar(
        select(GiteaWebhookDelivery.id).where(
            GiteaWebhookDelivery.delivery_id == delivery_id
        )
    ):
        return {"outcome": "replayed"}

    def record(outcome: str, binding_id: str | None = None) -> dict[str, object]:
        session.add(
            GiteaWebhookDelivery(
                id=new_id(),
                delivery_id=delivery_id,
                event=event[:40],
                binding_id=binding_id,
                outcome=outcome,
                received_at=now,
            )
        )
        session.flush()
        return {"outcome": outcome}

    if event not in _EVENTS:
        return record("ignored_event")
    parsed = parse_pull_request_event(payload)
    binding = session.scalar(
        select(GiteaRepositoryBinding)
        .where(
            GiteaRepositoryBinding.gitea_repository_id == parsed.gitea_repository_id,
            GiteaRepositoryBinding.disabled_at.is_(None),
        )
        .with_for_update()
    )
    if binding is None:
        return record("ignored_unbound")
    pull = session.scalar(
        select(GiteaPullRequest)
        .where(
            GiteaPullRequest.binding_id == binding.id,
            GiteaPullRequest.number == parsed.number,
        )
        .with_for_update()
    )
    if pull is not None and _utc(pull.provider_updated_at) > parsed.updated_at:
        # Out-of-order delivery: an older snapshot never moves the head back.
        return record("ignored_stale", binding.id)
    pair_changed = pull is not None and (
        pull.head_sha != parsed.head_sha
        or pull.baseline_sha != parsed.baseline_sha
        or pull.state != parsed.state
    )
    if pull is None:
        pull = GiteaPullRequest(
            id=new_id(),
            organisation_id=binding.organisation_id,
            binding_id=binding.id,
            number=parsed.number,
            state=parsed.state,
            head_sha=parsed.head_sha,
            baseline_sha=parsed.baseline_sha,
            base_ref=parsed.base_ref,
            from_fork=parsed.from_fork,
            provider_updated_at=parsed.updated_at,
            updated_at=now,
        )
        session.add(pull)
        session.flush()
    else:
        pull.state = parsed.state
        pull.head_sha = parsed.head_sha
        pull.baseline_sha = parsed.baseline_sha
        pull.base_ref = parsed.base_ref
        pull.from_fork = parsed.from_fork
        pull.provider_updated_at = parsed.updated_at
        pull.updated_at = now
    _supersede_checks(session, pull)
    if parsed.state != "open":
        return record("accepted", binding.id)
    existing = session.scalar(
        select(PolicyCheck).where(
            PolicyCheck.organisation_id == pull.organisation_id,
            PolicyCheck.pull_request_id == pull.id,
            PolicyCheck.head_sha == parsed.head_sha,
            PolicyCheck.baseline_sha == parsed.baseline_sha,
        )
    )
    if existing is not None:
        if existing.status == "superseded":
            # The head returned (e.g. a force-push back): judge it afresh.
            existing.status = "waiting"
            existing.wait_until = now + timedelta(
                minutes=settings.gitea_evidence_wait_minutes
            )
            _queue_status(
                session,
                existing,
                state="pending",
                description="Waiting for scan evidence of this commit",
                target_path=f"/checks/{existing.id}",
                now=now,
            )
            return record("accepted", binding.id)
        if pair_changed:
            prior = _latest_delivery(session, existing)
            if prior is None:
                raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
            _queue_status(
                session,
                existing,
                state=prior.state,
                description=prior.description,
                target_path=prior.target_path,
                now=now,
            )
            return record("accepted", binding.id)
        return record("duplicate_head", binding.id)
    _open_check(session, pull, settings, now)
    return record("accepted", binding.id)


def _open_check(
    session: Session, pull: GiteaPullRequest, settings: Settings, now: datetime
) -> None:
    check = PolicyCheck(
        id=new_id(),
        organisation_id=pull.organisation_id,
        pull_request_id=pull.id,
        head_sha=pull.head_sha,
        baseline_sha=pull.baseline_sha,
        status="waiting",
        created_at=now,
        wait_until=now + timedelta(minutes=settings.gitea_evidence_wait_minutes),
    )
    session.add(check)
    session.flush()
    _queue_status(
        session,
        check,
        state="pending",
        description="Waiting for scan evidence of this commit",
        target_path=f"/checks/{check.id}",
        now=now,
    )


def _revision_scans(
    organisation_id: str,
    repository_id: str,
    revision: str,
) -> Select[str, str]:
    return (
        select(Scan.id, IssuedScanRun.scan_profile_id)
        .join(
            IssuedScanRun,
            (IssuedScanRun.organisation_id == Scan.organisation_id)
            & (IssuedScanRun.id == Scan.issued_run_id),
        )
        .join(
            RepositoryRevision,
            (RepositoryRevision.organisation_id == IssuedScanRun.organisation_id)
            & (RepositoryRevision.id == IssuedScanRun.repository_revision_id),
        )
        .where(
            Scan.organisation_id == organisation_id,
            Scan.status == "completed",
            IssuedScanRun.repository_id == repository_id,
            RepositoryRevision.repository_id == repository_id,
            RepositoryRevision.revision == revision,
        )
    )


def _scan_at(
    session: Session,
    organisation_id: str,
    repository_id: str,
    revision: str,
    profile_id: str | None = None,
) -> tuple[str, str] | None:
    """Newest completed scan of the exact revision, optionally of one profile."""
    query = _revision_scans(organisation_id, repository_id, revision)
    if profile_id is not None:
        query = query.where(IssuedScanRun.scan_profile_id == profile_id)
    row = session.execute(
        query.order_by(Scan.completed_at.desc(), Scan.id.desc()).limit(1)
    ).first()
    return None if row is None else (cast(str, row[0]), cast(str, row[1]))


def _completed_profile_digests(
    session: Session, organisation_id: str, repository_id: str, revision: str
) -> list[str]:
    """Profile digests of the completed scans ``resolve_check`` can use."""
    scans = _revision_scans(organisation_id, repository_id, revision).subquery()
    query = (
        select(IssuedScanRun.profile_digest)
        .join(
            Scan,
            (Scan.organisation_id == IssuedScanRun.organisation_id)
            & (Scan.issued_run_id == IssuedScanRun.id),
        )
        .where(Scan.id.in_(select(scans.c.id)))
        .distinct()
        .order_by(IssuedScanRun.profile_digest)
    )
    return [cast(str, digest) for digest in session.scalars(query).all()]


def pull_request_scan_targets(
    session: Session,
    *,
    organisation_id: str,
    repository_id: str,
    limit: int = SCAN_TARGET_LIMIT,
) -> dict[str, object]:
    """Commit pairs that waiting checks of one repository still need scanned.

    Only open pull requests of active bindings whose current pair has a waiting
    check are listed, oldest check first. Each commit carries the profile
    digests of its completed scans, using the same lookup as ``resolve_check``.
    The caller authorizes the producer; this read changes nothing.
    """
    rows = session.execute(
        select(PolicyCheck, GiteaPullRequest)
        .join(
            GiteaPullRequest,
            (GiteaPullRequest.organisation_id == PolicyCheck.organisation_id)
            & (GiteaPullRequest.id == PolicyCheck.pull_request_id),
        )
        .join(
            GiteaRepositoryBinding,
            (GiteaRepositoryBinding.organisation_id == GiteaPullRequest.organisation_id)
            & (GiteaRepositoryBinding.id == GiteaPullRequest.binding_id),
        )
        .where(
            PolicyCheck.organisation_id == organisation_id,
            PolicyCheck.status == "waiting",
            PolicyCheck.head_sha == GiteaPullRequest.head_sha,
            PolicyCheck.baseline_sha == GiteaPullRequest.baseline_sha,
            GiteaPullRequest.state == "open",
            GiteaRepositoryBinding.repository_id == repository_id,
            GiteaRepositoryBinding.disabled_at.is_(None),
        )
        .order_by(PolicyCheck.created_at, PolicyCheck.id)
        .limit(limit)
    ).all()
    return {
        "items": [
            {
                "checkId": check.id,
                "number": pull.number,
                "fromFork": pull.from_fork,
                "headSha": check.head_sha,
                "baselineSha": check.baseline_sha,
                "waitUntil": instant_text(check.wait_until),
                "headScanProfiles": _completed_profile_digests(
                    session, organisation_id, repository_id, check.head_sha
                ),
                "baselineScanProfiles": _completed_profile_digests(
                    session, organisation_id, repository_id, check.baseline_sha
                ),
            }
            for check, pull in rows
        ]
    }


def _decided_description(decision: str, version: str, blocking: int) -> str:
    if decision == "pass":
        return f"Pass under {version}"
    noun = "rule" if blocking == 1 else "rules"
    verb = "blocks" if decision == "block" else "warns"
    return f"{blocking} {noun} {verb} under {version}"


def resolve_check(
    session: Session, *, settings: Settings, check: PolicyCheck, now: datetime
) -> str:
    """Decide one waiting check if its evidence exists or its wait has ended."""
    pull = session.scalar(
        select(GiteaPullRequest)
        .where(
            GiteaPullRequest.organisation_id == check.organisation_id,
            GiteaPullRequest.id == check.pull_request_id,
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if pull is None:
        return "waiting"
    # Webhook intake also locks the pull request before changing its checks.
    locked_check = session.scalar(
        select(PolicyCheck)
        .where(
            PolicyCheck.organisation_id == check.organisation_id,
            PolicyCheck.id == check.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if locked_check is None:
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
    check = locked_check
    if check.status != "waiting":
        return check.status
    if not _matches_current_pair(check, pull) or pull.state != "open":
        check.status = "superseded"
        return check.status
    binding = session.get(GiteaRepositoryBinding, pull.binding_id)
    if binding is None or binding.organisation_id != check.organisation_id:
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
    target = _scan_at(
        session, check.organisation_id, binding.repository_id, check.head_sha
    )
    baseline = None
    if target is not None:
        baseline = _scan_at(
            session,
            check.organisation_id,
            binding.repository_id,
            check.baseline_sha,
            target[1],
        ) or _scan_at(
            session, check.organisation_id, binding.repository_id, check.baseline_sha
        )
    if target is not None and baseline is not None and target[0] != baseline[0]:
        evaluation = evaluate_policy(
            session,
            organisation_id=check.organisation_id,
            actor_type="service",
            actor_id=binding.id,
            target_scan_id=target[0],
            baseline_scan_id=baseline[0],
            request_id=f"gitea-check:{check.id}",
            now=now,
        )
        decision = cast(str, evaluation["decision"])
        result = cast(dict[str, object], evaluation["result"])
        blocking = sum(
            1
            for rule in cast(list[dict[str, object]], result["rules"])
            if rule["outcome"] == decision
        )
        policy = cast(dict[str, object], evaluation["policy"])
        check.status = "evaluated"
        check.decision = decision
        check.policy_evaluation_id = cast(str, evaluation["evaluationId"])
        check.policy_version_id = cast(str, policy["policyVersionId"])
        check.definition_digest = cast(str, policy["definitionDigest"]).removeprefix(
            "sha256:"
        )
        check.decided_at = now
        _queue_status(
            session,
            check,
            state=_STATE_FOR[decision],
            description=_decided_description(
                decision, cast(str, policy["version"]), blocking
            ),
            target_path=f"/checks/{check.id}",
            now=now,
        )
        return check.status
    if now < _utc(check.wait_until):
        return check.status
    # Unavailable evidence is an explicit decision, never an automatic pass.
    version, definition, _ = active_policy(session, check.organisation_id)
    decision = definition.evidence_effect
    reason = "target_scan_missing" if target is None else "baseline_scan_missing"
    check.status = "evidence_missing"
    check.decision = decision
    check.reason = reason
    check.policy_version_id = version.id
    check.definition_digest = version.definition_digest
    check.decided_at = now
    which = "this commit" if target is None else "the merge base"
    _queue_status(
        session,
        check,
        state=_STATE_FOR[decision],
        description=f"No completed scan of {which}; {definition.version} {decision}s",
        target_path=f"/checks/{check.id}",
        now=now,
    )
    return check.status


def resolve_checks(
    session: Session, *, settings: Settings, now: datetime, limit: int = 20
) -> int:
    """One bounded worker pass over waiting checks, oldest first."""
    if not settings.gitea_integration_enabled:
        return 0
    _backfill_current_pairs(session, settings, now, limit)
    checks = session.scalars(
        select(PolicyCheck)
        .where(PolicyCheck.status == "waiting")
        .order_by(PolicyCheck.created_at, PolicyCheck.id)
        .limit(limit)
    ).all()
    for check in checks:
        try:
            with session.begin_nested():
                resolve_check(session, settings=settings, check=check, now=now)
        except PolicyError, GiteaError:
            # Integrity failures leave the check waiting; it is decided as
            # missing evidence once its wait ends rather than being guessed.
            continue
    return len(checks)


def _backfill_current_pairs(
    session: Session, settings: Settings, now: datetime, limit: int
) -> None:
    """Recover pairs already recorded before the commit-pair constraint upgrade."""
    current = (
        select(PolicyCheck.id)
        .where(
            PolicyCheck.organisation_id == GiteaPullRequest.organisation_id,
            PolicyCheck.pull_request_id == GiteaPullRequest.id,
            PolicyCheck.head_sha == GiteaPullRequest.head_sha,
            PolicyCheck.baseline_sha == GiteaPullRequest.baseline_sha,
        )
        .exists()
    )
    pulls = session.scalars(
        select(GiteaPullRequest)
        .join(
            GiteaRepositoryBinding,
            (GiteaRepositoryBinding.organisation_id == GiteaPullRequest.organisation_id)
            & (GiteaRepositoryBinding.id == GiteaPullRequest.binding_id),
        )
        .where(
            GiteaPullRequest.state == "open",
            GiteaRepositoryBinding.disabled_at.is_(None),
            ~current,
        )
        .order_by(GiteaPullRequest.updated_at, GiteaPullRequest.id)
        .limit(limit)
        .with_for_update(of=GiteaPullRequest, skip_locked=True)
    ).all()
    for pull in pulls:
        _supersede_checks(session, pull)
        _open_check(session, pull, settings, now)


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(30 * 2 ** max(attempts - 1, 0), 3600))


def _post_status(
    client: httpx.Client,
    settings: Settings,
    binding: GiteaRepositoryBinding,
    delivery: CommitStatusDelivery,
    token: str,
) -> int:
    owner, repo = binding.full_name.split("/", 1)
    url = (
        f"{cast(str, settings.gitea_base_url).rstrip('/')}/api/v1/repos/"
        f"{quote(owner, safe='')}/{quote(repo, safe='')}/statuses/{delivery.commit_sha}"
    )
    body: dict[str, object] = {
        "state": delivery.state,
        "context": STATUS_CONTEXT,
        "description": delivery.description,
    }
    if settings.public_origin and delivery.target_path:
        body["target_url"] = settings.public_origin.rstrip("/") + delivery.target_path
    response = client.post(
        url,
        json=body,
        headers={"Authorization": f"token {token}", "Accept": "application/json"},
        follow_redirects=False,
        timeout=_TIMEOUT,
    )
    response.close()
    return response.status_code


def deliver_statuses(
    sessions: sessionmaker[Session],
    *,
    settings: Settings,
    now: datetime,
    client: httpx.Client | None = None,
    limit: int = 10,
) -> int:
    """Deliver a bounded batch with one transaction per attempt."""
    if (
        not settings.gitea_integration_enabled
        or not settings.gitea_status_publishing_enabled
        or settings.gitea_base_url is None
        or settings.gitea_status_token is None
    ):
        return 0
    token = settings.gitea_status_token.get_secret_value()
    owned = client is None
    if client is None:
        client = httpx.Client(trust_env=False, verify=True, follow_redirects=False)
    processed = 0
    try:
        for _ in range(limit):
            with sessions() as session, session.begin():
                if not _deliver_status(session, settings, now, client, token):
                    break
            processed += 1
    finally:
        if owned:
            client.close()
    return processed


def _deliver_status(
    session: Session,
    settings: Settings,
    now: datetime,
    client: httpx.Client,
    token: str,
) -> bool:
    # The PR and binding locks serialize the HTTP post with webhook updates,
    # check resolution and unbinding. Skip busy rows without consuming attempts.
    due = session.execute(
        select(
            CommitStatusDelivery, PolicyCheck, GiteaPullRequest, GiteaRepositoryBinding
        )
        .join(PolicyCheck, PolicyCheck.id == CommitStatusDelivery.check_id)
        .join(GiteaPullRequest, GiteaPullRequest.id == PolicyCheck.pull_request_id)
        .join(
            GiteaRepositoryBinding,
            GiteaRepositoryBinding.id == GiteaPullRequest.binding_id,
        )
        .where(
            CommitStatusDelivery.status == "queued",
            CommitStatusDelivery.next_attempt_at <= now,
        )
        .order_by(CommitStatusDelivery.next_attempt_at, CommitStatusDelivery.id)
        .limit(1)
        .with_for_update(
            of=(GiteaRepositoryBinding, GiteaPullRequest, CommitStatusDelivery),
            skip_locked=True,
        )
        .execution_options(populate_existing=True)
    ).one_or_none()
    if due is None:
        return False
    delivery, check, pull, binding = due
    if (
        check.organisation_id != delivery.organisation_id
        or pull.organisation_id != delivery.organisation_id
        or binding.organisation_id != delivery.organisation_id
        or delivery.commit_sha != check.head_sha
    ):
        delivery.status, delivery.last_error = "failed", "integrity"
        return True
    if (
        binding.disabled_at is not None
        or check.status == "superseded"
        or pull.state != "open"
        or not _matches_current_pair(check, pull)
    ):
        delivery.status = "superseded"
        return True
    delivery.attempts += 1
    try:
        code = _post_status(client, settings, binding, delivery, token)
    except httpx.HTTPError:
        code = 0
    if 200 <= code < 300:
        delivery.status, delivery.delivered_at = "delivered", now
        delivery.last_error = None
    elif code in (0, 429) or code >= 500:
        delivery.last_error = "network" if code == 0 else f"http_{code}"
        if delivery.attempts >= MAX_ATTEMPTS:
            delivery.status = "failed"
        else:
            delivery.next_attempt_at = now + _backoff(delivery.attempts)
    else:
        # Credential, permission or request problems need an operator.
        delivery.status, delivery.last_error = "failed", f"http_{code}"
    return True


def _audit(
    session: Session,
    *,
    organisation_id: str,
    actor_id: str,
    action: str,
    target_id: str,
    request_id: str,
    payload: dict[str, object],
    now: datetime,
) -> None:
    session.add(
        AuditEvent(
            id=new_id(),
            organisation_id=organisation_id,
            actor_type="user",
            actor_id=actor_id,
            action=action,
            target_type="gitea_repository_binding",
            target_id=target_id,
            request_id=request_id,
            payload=payload,
            occurred_at=now,
        )
    )
    session.flush()


def _binding_dto(binding: GiteaRepositoryBinding) -> dict[str, object]:
    return {
        "bindingId": binding.id,
        "repositoryId": binding.repository_id,
        "giteaRepositoryId": binding.gitea_repository_id,
        "fullName": binding.full_name,
        "createdAt": instant_text(binding.created_at),
        "disabledAt": None
        if binding.disabled_at is None
        else instant_text(binding.disabled_at),
    }


def create_binding(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    repository_id: str,
    gitea_repository_id: int,
    full_name: str,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    if actor_type != "user" or actor_role not in ADMIN_ROLES:
        raise GiteaError(403, "GITEA_ACCESS_DENIED")
    if not _FULL_NAME.fullmatch(full_name) or not 0 < gitea_repository_id < 2**62:
        raise GiteaError(400, "GITEA_INVALID_REQUEST")
    repository = session.scalar(
        select(Repository).where(
            Repository.organisation_id == organisation_id,
            Repository.id == repository_id,
        )
    )
    if repository is None:
        raise GiteaError(404, "GITEA_NOT_FOUND")
    taken = session.scalar(
        select(func.count())
        .select_from(GiteaRepositoryBinding)
        .where(GiteaRepositoryBinding.gitea_repository_id == gitea_repository_id)
    )
    if taken:
        # A Gitea repository is bound once, to one tenant; disabled bindings stay.
        raise GiteaError(409, "GITEA_BINDING_EXISTS")
    binding = GiteaRepositoryBinding(
        id=new_id(),
        organisation_id=organisation_id,
        repository_id=repository_id,
        gitea_repository_id=gitea_repository_id,
        full_name=full_name,
        created_by_user_id=actor_id,
        created_at=now,
    )
    session.add(binding)
    session.flush()
    _audit(
        session,
        organisation_id=organisation_id,
        actor_id=actor_id,
        action="integration.gitea_bound",
        target_id=binding.id,
        request_id=request_id,
        payload={
            "repositoryId": repository_id,
            "giteaRepositoryId": gitea_repository_id,
        },
        now=now,
    )
    return _binding_dto(binding)


def disable_binding(
    session: Session,
    *,
    organisation_id: str,
    actor_type: str,
    actor_id: str,
    actor_role: str | None,
    binding_id: str,
    request_id: str,
    now: datetime,
) -> dict[str, object]:
    if actor_type != "user" or actor_role not in ADMIN_ROLES:
        raise GiteaError(403, "GITEA_ACCESS_DENIED")
    binding = session.scalar(
        select(GiteaRepositoryBinding)
        .where(
            GiteaRepositoryBinding.organisation_id == organisation_id,
            GiteaRepositoryBinding.id == binding_id,
        )
        .with_for_update()
    )
    if binding is None:
        raise GiteaError(404, "GITEA_NOT_FOUND")
    if binding.disabled_at is None:
        binding.disabled_at = now
        _audit(
            session,
            organisation_id=organisation_id,
            actor_id=actor_id,
            action="integration.gitea_unbound",
            target_id=binding.id,
            request_id=request_id,
            payload={"giteaRepositoryId": binding.gitea_repository_id},
            now=now,
        )
    return _binding_dto(binding)


def list_bindings(session: Session, *, organisation_id: str) -> dict[str, object]:
    rows = session.scalars(
        select(GiteaRepositoryBinding)
        .where(GiteaRepositoryBinding.organisation_id == organisation_id)
        .order_by(GiteaRepositoryBinding.created_at, GiteaRepositoryBinding.id)
        .limit(LIST_LIMIT)
    ).all()
    return {"items": [_binding_dto(row) for row in rows]}


def _latest_delivery(
    session: Session, check: PolicyCheck
) -> CommitStatusDelivery | None:
    return session.scalar(
        select(CommitStatusDelivery)
        .where(
            CommitStatusDelivery.organisation_id == check.organisation_id,
            CommitStatusDelivery.check_id == check.id,
        )
        .order_by(
            CommitStatusDelivery.created_at.desc(), CommitStatusDelivery.id.desc()
        )
        .limit(1)
    )


def _delivery_dto(delivery: CommitStatusDelivery) -> dict[str, object]:
    return {
        "deliveryId": delivery.id,
        "commitSha": delivery.commit_sha,
        "state": delivery.state,
        "description": delivery.description,
        "status": delivery.status,
        "attempts": delivery.attempts,
        "lastError": delivery.last_error,
        "createdAt": instant_text(delivery.created_at),
        "deliveredAt": None
        if delivery.delivered_at is None
        else instant_text(delivery.delivered_at),
    }


def _check_dto(session: Session, check: PolicyCheck) -> dict[str, object]:
    latest = _latest_delivery(session, check)
    return {
        "checkId": check.id,
        "headSha": check.head_sha,
        "baselineSha": check.baseline_sha,
        "status": check.status,
        "decision": check.decision,
        "reason": check.reason,
        "policyEvaluationId": check.policy_evaluation_id,
        "createdAt": instant_text(check.created_at),
        "waitUntil": instant_text(check.wait_until),
        "decidedAt": None
        if check.decided_at is None
        else instant_text(check.decided_at),
        "latestStatus": None if latest is None else _delivery_dto(latest),
    }


def _pull_dto(
    session: Session, pull: GiteaPullRequest, binding: GiteaRepositoryBinding
) -> dict[str, object]:
    check = session.scalar(
        select(PolicyCheck).where(
            PolicyCheck.organisation_id == pull.organisation_id,
            PolicyCheck.pull_request_id == pull.id,
            PolicyCheck.head_sha == pull.head_sha,
            PolicyCheck.baseline_sha == pull.baseline_sha,
        )
    )
    return {
        **_pull_reference(pull, binding),
        "check": None if check is None else _check_dto(session, check),
    }


def _pull_reference(
    pull: GiteaPullRequest, binding: GiteaRepositoryBinding
) -> dict[str, object]:
    return {
        "pullRequestId": pull.id,
        "bindingId": binding.id,
        "repositoryId": binding.repository_id,
        "fullName": binding.full_name,
        "number": pull.number,
        "state": pull.state,
        "headSha": pull.head_sha,
        "baselineSha": pull.baseline_sha,
        "baseRef": pull.base_ref,
        "fromFork": pull.from_fork,
        "updatedAt": instant_text(pull.updated_at),
    }


def list_pull_requests(
    session: Session, *, organisation_id: str, offset: int, limit: int
) -> dict[str, object]:
    rows = session.execute(
        select(GiteaPullRequest, GiteaRepositoryBinding)
        .join(
            GiteaRepositoryBinding,
            (GiteaRepositoryBinding.organisation_id == GiteaPullRequest.organisation_id)
            & (GiteaRepositoryBinding.id == GiteaPullRequest.binding_id),
        )
        .where(GiteaPullRequest.organisation_id == organisation_id)
        .order_by(GiteaPullRequest.updated_at.desc(), GiteaPullRequest.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return {
        "items": [_pull_dto(session, pull, binding) for pull, binding in rows[:limit]],
        "offset": offset,
        "nextOffset": offset + limit if len(rows) > limit else None,
    }


def pull_check_history(
    session: Session,
    *,
    organisation_id: str,
    pull_request_id: str,
    before: str | None,
) -> dict[str, object]:
    reference = session.execute(
        select(GiteaPullRequest, GiteaRepositoryBinding)
        .join(
            GiteaRepositoryBinding,
            (GiteaRepositoryBinding.organisation_id == GiteaPullRequest.organisation_id)
            & (GiteaRepositoryBinding.id == GiteaPullRequest.binding_id),
        )
        .where(
            GiteaPullRequest.organisation_id == organisation_id,
            GiteaPullRequest.id == pull_request_id,
        )
    ).one_or_none()
    if reference is None:
        raise GiteaError(404, "GITEA_NOT_FOUND")
    pull, binding = reference
    checks = select(PolicyCheck).where(
        PolicyCheck.organisation_id == organisation_id,
        PolicyCheck.pull_request_id == pull_request_id,
    )
    if before is not None:
        anchor = session.scalar(checks.where(PolicyCheck.id == before))
        if anchor is None:
            raise GiteaError(404, "GITEA_NOT_FOUND")
        checks = checks.where(
            or_(
                PolicyCheck.created_at < anchor.created_at,
                and_(
                    PolicyCheck.created_at == anchor.created_at, PolicyCheck.id < before
                ),
            )
        )
    rows = session.scalars(
        checks.order_by(PolicyCheck.created_at.desc(), PolicyCheck.id.desc()).limit(
            CHECK_HISTORY_PAGE_SIZE + 1
        )
    ).all()
    page = rows[:CHECK_HISTORY_PAGE_SIZE]
    return {
        "schemaVersion": "gitea-check-history-v1",
        "pullRequest": _pull_reference(pull, binding),
        "before": before,
        "items": [_check_dto(session, item) for item in page],
        "nextBefore": page[-1].id if len(rows) > CHECK_HISTORY_PAGE_SIZE else None,
    }


def _check_scan_evidence(
    session: Session,
    check: PolicyCheck,
    binding: GiteaRepositoryBinding,
) -> dict[str, object] | None:
    if check.policy_evaluation_id is None:
        return None
    evaluated = session.execute(
        select(
            PolicyEvaluation.baseline_scan_id,
            PolicyEvaluation.target_scan_id,
            PolicyEvaluation.evaluation_digest,
            AuditEvent.payload,
        )
        .join(
            AuditEvent,
            (AuditEvent.organisation_id == PolicyEvaluation.organisation_id)
            & (AuditEvent.id == PolicyEvaluation.audit_event_id),
        )
        .where(
            PolicyEvaluation.organisation_id == check.organisation_id,
            PolicyEvaluation.id == check.policy_evaluation_id,
            PolicyEvaluation.kind == "pull_request",
            PolicyEvaluation.decision == check.decision,
            PolicyEvaluation.policy_version_id == check.policy_version_id,
            PolicyEvaluation.definition_digest == check.definition_digest,
            PolicyEvaluation.actor_type == "service",
            PolicyEvaluation.actor_id == binding.id,
            AuditEvent.action == "policy.evaluated",
            AuditEvent.target_type == "policy_evaluation",
            AuditEvent.target_id == PolicyEvaluation.id,
            AuditEvent.request_id == f"gitea-check:{check.id}",
        )
    ).one_or_none()
    if evaluated is None or check.status != "evaluated":
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")

    digest = evaluated.evaluation_digest
    if (
        not isinstance(evaluated.payload, dict)
        or _SHA256.fullmatch(digest) is None
        or evaluated.payload.get("evaluationDigest") != digest
    ):
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")

    for revision, scan_id in (
        (check.baseline_sha, evaluated.baseline_scan_id),
        (check.head_sha, evaluated.target_scan_id),
    ):
        if (
            session.scalar(
                _revision_scans(
                    check.organisation_id, binding.repository_id, revision
                ).where(Scan.id == scan_id)
            )
            is None
        ):
            raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
    return {
        "policyEvaluationId": check.policy_evaluation_id,
        "evaluationDigest": f"sha256:{digest}",
        "baselineSha": check.baseline_sha,
        "headSha": check.head_sha,
        "baselineScanId": evaluated.baseline_scan_id,
        "targetScanId": evaluated.target_scan_id,
    }


def _scoped_check(session: Session, organisation_id: str, check_id: str) -> PolicyCheck:
    check = session.scalar(
        select(PolicyCheck).where(
            PolicyCheck.organisation_id == organisation_id, PolicyCheck.id == check_id
        )
    )
    if check is None:
        raise GiteaError(404, "GITEA_NOT_FOUND")
    return check


def _check_deliveries(check: PolicyCheck):
    return select(CommitStatusDelivery).where(
        CommitStatusDelivery.organisation_id == check.organisation_id,
        CommitStatusDelivery.check_id == check.id,
    )


def check_delivery_history(
    session: Session, *, organisation_id: str, check_id: str, before: str | None
) -> dict[str, object]:
    check = _scoped_check(session, organisation_id, check_id)
    query = _check_deliveries(check)
    if before is not None:
        anchor = session.scalar(query.where(CommitStatusDelivery.id == before))
        if anchor is None or anchor.commit_sha != check.head_sha:
            raise GiteaError(404, "GITEA_NOT_FOUND")
        query = query.where(
            or_(
                CommitStatusDelivery.created_at < anchor.created_at,
                and_(
                    CommitStatusDelivery.created_at == anchor.created_at,
                    CommitStatusDelivery.id < before,
                ),
            )
        )
    rows = session.scalars(
        query.order_by(
            CommitStatusDelivery.created_at.desc(), CommitStatusDelivery.id.desc()
        ).limit(STATUS_HISTORY_PAGE_SIZE + 1)
    ).all()
    if any(
        row.commit_sha != check.head_sha
        or (
            row.state == "success"
            and (
                check.status != "evaluated"
                or check.decision != "pass"
                or check.policy_evaluation_id is None
            )
        )
        for row in rows
    ):
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
    page = rows[:STATUS_HISTORY_PAGE_SIZE]
    return {
        "schemaVersion": "gitea-delivery-history-v1",
        "organisationId": organisation_id,
        "checkId": check.id,
        "headSha": check.head_sha,
        "baselineSha": check.baseline_sha,
        "before": before,
        "items": [_delivery_dto(row) for row in page],
        "nextBefore": page[-1].id if len(rows) > STATUS_HISTORY_PAGE_SIZE else None,
    }


def get_check(
    session: Session, *, organisation_id: str, check_id: str
) -> dict[str, object]:
    check = _scoped_check(session, organisation_id, check_id)
    pull = session.get(GiteaPullRequest, check.pull_request_id)
    binding = (
        None if pull is None else session.get(GiteaRepositoryBinding, pull.binding_id)
    )
    if (
        pull is None
        or binding is None
        or pull.organisation_id != organisation_id
        or binding.organisation_id != organisation_id
    ):
        raise GiteaError(500, "GITEA_INTEGRITY_ERROR")
    evidence = _check_scan_evidence(session, check, binding)
    deliveries = session.scalars(
        _check_deliveries(check)
        .order_by(
            CommitStatusDelivery.created_at.desc(), CommitStatusDelivery.id.desc()
        )
        .limit(STATUS_HISTORY_PAGE_SIZE)
    ).all()
    return {
        **_check_dto(session, check),
        "pullRequest": _pull_reference(pull, binding),
        "current": _matches_current_pair(check, pull),
        "scanEvidence": evidence,
        "statuses": [_delivery_dto(item) for item in deliveries],
    }


def integration_status(
    session: Session, *, organisation_id: str, settings: Settings
) -> dict[str, object]:
    counts = dict(
        session.execute(
            select(CommitStatusDelivery.status, func.count())
            .where(CommitStatusDelivery.organisation_id == organisation_id)
            .group_by(CommitStatusDelivery.status)
        )
        .tuples()
        .all()
    )
    return {
        "enabled": settings.gitea_integration_enabled,
        "webhookConfigured": settings.gitea_webhook_secret is not None,
        "publishingConfigured": settings.gitea_base_url is not None
        and settings.gitea_status_token is not None,
        "publishingPaused": not settings.gitea_status_publishing_enabled,
        "evidenceWaitMinutes": settings.gitea_evidence_wait_minutes,
        "queued": counts.get("queued", 0),
        "failed": counts.get("failed", 0),
        "delivered": counts.get("delivered", 0),
    }
