from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, cast

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from repocheck_api.evidence import bucket_init
from repocheck_api.evidence.bucket_init import (
    BucketInitializationError,
    ensure_bucket,
)
from repocheck_api.settings import Settings

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class FakeS3Client:
    def __init__(
        self,
        *,
        head_results: list[dict[str, object] | Exception] | None = None,
        create_error: Exception | None = None,
        after_head: Callable[[], None] | None = None,
    ) -> None:
        self.head_results = list(head_results or [])
        self.create_error = create_error
        self.after_head = after_head
        self.head_calls = 0
        self.create_calls: list[dict[str, object]] = []

    def head_bucket(self, *, Bucket: str) -> dict[str, object]:
        self.head_calls += 1
        try:
            if self.head_results:
                result = self.head_results.pop(0)
                if isinstance(result, Exception):
                    raise result
                return result
            return {}
        finally:
            if self.after_head is not None:
                self.after_head()

    def create_bucket(
        self,
        *,
        Bucket: str,
        CreateBucketConfiguration: dict[str, str] | None = None,
    ) -> dict[str, object]:
        call: dict[str, object] = {"Bucket": Bucket}
        if CreateBucketConfiguration is not None:
            call["CreateBucketConfiguration"] = CreateBucketConfiguration
        self.create_calls.append(call)
        if self.create_error is not None:
            raise self.create_error
        return {}


def _no_sleep(_seconds: float) -> None:
    return None


def _client_error(code: str, status: int) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": "do not expose sdk detail"},
            "ResponseMetadata": {
                "HTTPHeaders": {},
                "HostId": "",
                "HTTPStatusCode": status,
                "RequestId": "",
                "RetryAttempts": 0,
            },
        },
        "HeadBucket",
    )


def _ensure_bucket(
    client: FakeS3Client,
    *,
    region: str = "eu-west-1",
    timeout_seconds: float = 80.0,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = _no_sleep,
) -> None:
    ensure_bucket(
        cast("S3Client", client),
        "vulnweave-evidence",
        region,
        timeout_seconds=timeout_seconds,
        monotonic=monotonic,
        sleep=sleep,
    )


def test_existing_bucket_is_only_checked_and_never_mutated():
    client = FakeS3Client(head_results=[{}])

    _ensure_bucket(client)

    assert client.head_calls == 1
    assert client.create_calls == []


def test_confirmed_missing_bucket_is_created_with_region_constraint():
    client = FakeS3Client(head_results=[_client_error("NoSuchBucket", 404)])

    _ensure_bucket(client, region="eu-west-1")

    assert client.head_calls == 1
    assert client.create_calls == [
        {
            "Bucket": "vulnweave-evidence",
            "CreateBucketConfiguration": {"LocationConstraint": "eu-west-1"},
        }
    ]


def test_us_east_1_bucket_creation_omits_region_constraint():
    client = FakeS3Client(head_results=[_client_error("404", 404)])

    _ensure_bucket(client, region="us-east-1")

    assert client.create_calls == [{"Bucket": "vulnweave-evidence"}]


def test_access_denied_fails_closed_without_creating_bucket():
    client = FakeS3Client(
        head_results=[_client_error("AccessDenied", 403)],
    )

    with pytest.raises(BucketInitializationError) as failure:
        _ensure_bucket(client)

    assert failure.value.code == "BUCKET_INIT_ACCESS_DENIED"
    assert "sdk detail" not in str(failure.value)
    assert client.create_calls == []


def test_code_404_with_forbidden_status_is_not_treated_as_missing():
    client = FakeS3Client(head_results=[_client_error("404", 403)])

    with pytest.raises(BucketInitializationError) as failure:
        _ensure_bucket(client)

    assert failure.value.code == "BUCKET_INIT_ACCESS_DENIED"
    assert client.create_calls == []


def test_network_errors_retry_only_within_injected_deadline_and_hide_endpoint():
    client = FakeS3Client(
        head_results=[
            EndpointConnectionError(endpoint_url="http://user:secret@minio:9000")
            for _ in range(10)
        ],
    )
    now = [0.0]

    def advance(seconds: float) -> None:
        now[0] += seconds

    with pytest.raises(BucketInitializationError) as failure:
        _ensure_bucket(
            client,
            timeout_seconds=3.0,
            monotonic=lambda: now[0],
            sleep=advance,
        )

    assert failure.value.code == "BUCKET_INIT_UNAVAILABLE"
    assert "secret" not in str(failure.value)
    assert client.head_calls == 3
    assert client.create_calls == []
    assert now[0] == 3.0


def test_head_request_finishing_after_deadline_does_not_start_create():
    now = [0.0]
    client = FakeS3Client(
        head_results=[_client_error("NoSuchBucket", 404)],
        after_head=lambda: now.__setitem__(0, now[0] + 2.0),
    )

    with pytest.raises(BucketInitializationError) as failure:
        _ensure_bucket(
            client,
            timeout_seconds=1.0,
            monotonic=lambda: now[0],
        )

    assert failure.value.code == "BUCKET_INIT_UNAVAILABLE"
    assert client.create_calls == []


def test_concurrent_bucket_creation_is_recovered_by_successful_head():
    client = FakeS3Client(
        head_results=[
            _client_error("NoSuchBucket", 404),
            {},
        ],
        create_error=_client_error("BucketAlreadyOwnedByYou", 409),
    )

    _ensure_bucket(client)

    assert client.head_calls == 2
    assert client.create_calls == [
        {
            "Bucket": "vulnweave-evidence",
            "CreateBucketConfiguration": {"LocationConstraint": "eu-west-1"},
        }
    ]


def test_cli_success_prints_only_a_brief_ready_message(monkeypatch, capsys):
    settings = Settings(s3_bucket="vulnweave-evidence")
    client = FakeS3Client(head_results=[{}])
    monkeypatch.setattr(
        bucket_init.Settings,
        "from_env",
        classmethod(lambda _settings_class: settings),
    )
    monkeypatch.setattr(
        bucket_init,
        "_client_from_settings",
        lambda _settings: cast("S3Client", client),
    )

    result = bucket_init.main()

    captured = capsys.readouterr()
    assert result == 0
    assert captured.out == "Evidence bucket is ready.\n"
    assert captured.err == ""


def test_cli_failure_exits_one_without_printing_sdk_details(monkeypatch, capsys):
    settings = Settings(s3_bucket="vulnweave-evidence")
    client = FakeS3Client(
        head_results=[_client_error("AccessDenied", 403)],
    )
    monkeypatch.setattr(
        bucket_init.Settings,
        "from_env",
        classmethod(lambda _settings_class: settings),
    )
    monkeypatch.setattr(
        bucket_init,
        "_client_from_settings",
        lambda _settings: cast("S3Client", client),
    )

    result = bucket_init.main()

    captured = capsys.readouterr()
    assert result == 1
    assert "sdk detail" not in captured.err
    assert "AccessDenied" not in captured.err
    assert captured.out == ""
