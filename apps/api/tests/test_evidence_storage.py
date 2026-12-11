from __future__ import annotations

import io
from hashlib import sha256
from typing import IO, TYPE_CHECKING, cast
from unittest.mock import Mock
from uuid import uuid4

import pytest
from botocore.exceptions import ClientError
from repocheck_api.evidence import EvidenceStoreError
from repocheck_api.evidence.storage import S3EvidenceStore, _client_config
from repocheck_api.settings import MAX_EVIDENCE_BYTES, Settings

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class FakeS3Client:
    def __init__(
        self,
        *,
        existing: bytes | None = None,
        conditional_conflicts: int = 0,
        put_error: str | None = None,
    ) -> None:
        self.existing = existing
        self.conditional_conflicts = conditional_conflicts
        self.put_error = put_error
        self.put_calls: list[dict[str, object]] = []
        self.get_calls = 0

    def put_object(self, **kwargs: object) -> dict[str, str]:
        body_value = kwargs["Body"]
        if not hasattr(body_value, "read") or not hasattr(body_value, "seek"):
            raise AssertionError("S3 upload body must be seekable bytes IO")
        body = cast(IO[bytes], body_value)
        content = body.read()
        body.seek(0)
        self.put_calls.append(
            {
                "Bucket": kwargs["Bucket"],
                "Key": kwargs["Key"],
                "IfNoneMatch": kwargs["IfNoneMatch"],
                "Body": content,
            }
        )
        assert kwargs["IfNoneMatch"] == "*"

        if self.put_error is not None:
            raise _client_error(self.put_error, "must not leak this sensitive detail")
        if self.conditional_conflicts:
            self.conditional_conflicts -= 1
            raise _client_error("ConditionalRequestConflict", "concurrent write")
        if self.existing is not None:
            raise _client_error("PreconditionFailed", "object already exists")
        self.existing = content
        return {"ETag": "ignored"}

    def get_object(self, **_kwargs: object) -> dict[str, io.BytesIO]:
        self.get_calls += 1
        if self.existing is None:
            raise _client_error("NoSuchKey", "missing")
        return {"Body": io.BytesIO(self.existing)}


class FakeStreamingBody(io.BytesIO):
    def __init__(self, content: bytes, *, read_error: bool = False) -> None:
        super().__init__(content)
        self.read_sizes: list[int] = []
        self.closed_by_reader = False
        self.read_error = read_error

    def read(self, size: int | None = -1) -> bytes:
        self.read_sizes.append(-1 if size is None else size)
        if self.read_error:
            raise RuntimeError("sensitive streaming detail")
        return super().read(-1 if size is None else size)

    def close(self) -> None:
        self.closed_by_reader = True
        super().close()


class FakeReaderS3Client:
    def __init__(
        self,
        content: bytes,
        *,
        content_length: int | None = None,
        etag: str = '"ignored"',
        read_error: bool = False,
        get_error: str | None = None,
    ) -> None:
        self.body = FakeStreamingBody(content, read_error=read_error)
        self.content_length = content_length
        self.etag = etag
        self.get_error = get_error
        self.get_calls: list[dict[str, object]] = []

    def get_object(self, **kwargs: object) -> dict[str, object]:
        self.get_calls.append(kwargs)
        if self.get_error is not None:
            raise _client_error(self.get_error, "private object-store detail")
        return {
            "Body": self.body,
            "ContentLength": self.content_length,
            "ETag": self.etag,
        }


def _client_error(code: str, message: str) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": message}},
        "PutObject",
    )


def _key(body: bytes, organisation_id: str) -> str:
    digest = sha256(body).hexdigest()
    return f"{organisation_id}/{digest[:2]}/{digest}"


def _store(client: FakeS3Client) -> S3EvidenceStore:
    return S3EvidenceStore(cast("S3Client", client), "evidence")


@pytest.mark.parametrize(
    ("code", "status", "expected"),
    [
        ("NoSuchKey", 404, True),
        ("InvalidRange", 416, False),
        ("NoSuchBucket", 404, None),
        ("NotFound", 404, None),
        ("NoSuchKey", 403, None),
        ("AccessDenied", 403, None),
    ],
)
def test_restore_absence_requires_an_exact_s3_missing_key(code, status, expected):
    digest = sha256(b"fixture").hexdigest()
    key = _key(b"fixture", str(uuid4()))
    client = Mock()
    client.get_object.side_effect = ClientError(
        {
            "Error": {"Code": code},
            "ResponseMetadata": {
                "HTTPStatusCode": status,
                "RequestId": "test-request",
                "HostId": "test-host",
                "HTTPHeaders": {},
                "RetryAttempts": 0,
            },
        },
        "GetObject",
    )
    store = S3EvidenceStore(client, "restored-evidence")
    if expected is None:
        with pytest.raises(EvidenceStoreError) as raised:
            store.is_absent(key, sha256=digest)
        assert raised.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
    else:
        assert store.is_absent(key, sha256=digest) is expected
    client.get_object.assert_called_once_with(
        Bucket="restored-evidence", Key=key, Range="bytes=0-0"
    )


def test_restore_absence_closes_a_present_object_without_reading_its_body():
    payload = b"fixture"
    client = FakeReaderS3Client(payload)
    store = S3EvidenceStore(cast("S3Client", client), "restored-evidence")
    assert (
        store.is_absent(_key(payload, str(uuid4())), sha256=sha256(payload).hexdigest())
        is False
    )
    assert client.body.closed_by_reader
    assert client.body.read_sizes == []


def _reader_store(client: FakeReaderS3Client) -> S3EvidenceStore:
    return S3EvidenceStore(cast("S3Client", client), "evidence")


def _put(store: S3EvidenceStore, key: str, body: bytes) -> None:
    store.put_if_absent(
        key,
        io.BytesIO(body),
        sha256=sha256(body).hexdigest(),
        size_bytes=len(body),
        content_type="application/json",
    )


def test_s3_write_uses_conditional_create_and_retries_concurrent_conflict():
    body = b'{"safe":true}'
    organisation_id = str(uuid4())
    client = FakeS3Client(conditional_conflicts=1)
    store = _store(client)

    _put(store, _key(body, organisation_id), body)

    assert len(client.put_calls) == 2
    assert all(call["IfNoneMatch"] == "*" for call in client.put_calls)
    assert client.existing == body
    assert client.get_calls == 0


def test_s3_preexisting_identical_object_is_fully_read_and_verified():
    body = b'{"safe":true}'
    organisation_id = str(uuid4())
    client = FakeS3Client(existing=body)
    store = _store(client)

    _put(store, _key(body, organisation_id), body)

    assert len(client.put_calls) == 1
    assert client.get_calls == 1
    assert client.existing == body


def test_s3_refuses_to_overwrite_corrupt_preexisting_bytes():
    body = b'{"safe":true}'
    corrupt = b'{"safe":false}'
    organisation_id = str(uuid4())
    client = FakeS3Client(existing=corrupt)
    store = _store(client)

    with pytest.raises(EvidenceStoreError) as failure:
        _put(store, _key(body, organisation_id), body)

    assert failure.value.code == "EVIDENCE_STORAGE_INTEGRITY"
    assert "safe" not in str(failure.value)
    assert len(client.put_calls) == 1
    assert client.get_calls == 1
    assert client.existing == corrupt


def test_s3_rejects_body_that_does_not_match_digest_before_put():
    original = b"original bytes"
    body = b"replacement bytes"
    organisation_id = str(uuid4())
    client = FakeS3Client(existing=original)
    store = _store(client)

    with pytest.raises(EvidenceStoreError) as failure:
        store.put_if_absent(
            _key(original, organisation_id),
            io.BytesIO(body),
            sha256=sha256(original).hexdigest(),
            size_bytes=len(original),
            content_type="application/json",
        )

    assert failure.value.code == "EVIDENCE_DIGEST_MISMATCH"
    assert client.put_calls == []
    assert client.existing == original


def test_s3_rejects_arbitrary_object_keys_before_put():
    body = b"evidence"
    client = FakeS3Client()
    store = _store(client)

    with pytest.raises(EvidenceStoreError) as failure:
        _put(store, f"../{_key(body, str(uuid4()))}", body)

    assert failure.value.code == "EVIDENCE_INVALID_OBJECT_KEY"
    assert client.put_calls == []


def test_storage_sdk_error_is_safe_and_does_not_expose_sdk_message():
    body = b"evidence"
    client = FakeS3Client(put_error="AccessDenied")
    store = _store(client)

    with pytest.raises(EvidenceStoreError) as failure:
        _put(store, _key(body, str(uuid4())), body)

    assert failure.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
    assert "sensitive detail" not in str(failure.value)


def test_production_requires_explicit_storage_credentials_and_settings_hide_them():
    access_key = "access-key-do-not-print"
    secret_key = "secret-key-do-not-print"
    settings = Settings(
        environment="production",
        s3_bucket="evidence",
        s3_access_key_id=access_key,
        s3_secret_access_key=secret_key,
    )
    assert access_key not in repr(settings)
    assert secret_key not in repr(settings)

    with pytest.raises(EvidenceStoreError) as failure:
        S3EvidenceStore.from_settings(
            Settings(environment="production", s3_bucket="evidence")
        )
    assert failure.value.code == "EVIDENCE_STORAGE_NOT_CONFIGURED"


def test_settings_cap_evidence_size_at_one_hundred_mib():
    assert Settings().evidence_max_bytes == MAX_EVIDENCE_BYTES
    with pytest.raises(ValueError):
        Settings(evidence_max_bytes=MAX_EVIDENCE_BYTES + 1)
    with pytest.raises(ValueError):
        Settings(evidence_max_bytes=0)


def test_custom_s3_endpoint_uses_path_style_addressing():
    config = _client_config("http://minio:9000")

    assert vars(config).get("s3") == {"addressing_style": "path"}


def test_get_verified_returns_caller_owned_rewound_seekable_stream():
    content = b'{"safe":"payload"}'
    client = FakeReaderS3Client(content, content_length=1, etag='"wrong"')
    store = _reader_store(client)
    digest = sha256(content).hexdigest()
    key = _key(content, str(uuid4()))

    verified = store.get_verified(key, sha256=digest, size_bytes=len(content))

    assert verified.seekable()
    assert verified.tell() == 0
    assert verified.read() == content
    assert not verified.closed
    assert client.body.closed_by_reader
    assert client.get_calls == [{"Bucket": "evidence", "Key": key}]
    verified.close()


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"changed bytes", b"original bytes"),
        (b"short", b"short plus"),
        (b"overlong bytes", b"overlong"),
    ],
)
def test_get_verified_rejects_corrupt_length_or_digest_and_closes_body(
    content: bytes,
    expected: bytes,
):
    expected_digest = sha256(expected).hexdigest()
    client = FakeReaderS3Client(
        content, content_length=0, etag='"matching-is-not-trusted"'
    )
    store = _reader_store(client)
    key = _key(expected, str(uuid4()))

    with pytest.raises(EvidenceStoreError) as failure:
        store.get_verified(key, sha256=expected_digest, size_bytes=len(expected))

    assert failure.value.code == "EVIDENCE_STORAGE_INTEGRITY"
    assert "sensitive" not in str(failure.value)
    assert client.body.closed_by_reader


def test_get_verified_bounds_corrupt_overlong_stream_to_one_extra_byte():
    expected = b"four"
    client = FakeReaderS3Client(expected + b"x" * 100_000)
    store = _reader_store(client)
    key = _key(expected, str(uuid4()))

    with pytest.raises(EvidenceStoreError) as failure:
        store.get_verified(
            key,
            sha256=sha256(expected).hexdigest(),
            size_bytes=len(expected),
            max_bytes=len(expected),
        )

    assert failure.value.code == "EVIDENCE_STORAGE_INTEGRITY"
    assert sum(max(size, 0) for size in client.body.read_sizes) <= len(expected) + 1
    assert client.body.closed_by_reader


def test_get_verified_refuses_expected_size_above_caller_limit_before_s3_read():
    content = b"payload"
    client = FakeReaderS3Client(content)
    store = _reader_store(client)
    key = _key(content, str(uuid4()))

    with pytest.raises(EvidenceStoreError) as failure:
        store.get_verified(
            key,
            sha256=sha256(content).hexdigest(),
            size_bytes=len(content),
            max_bytes=len(content) - 1,
        )

    assert failure.value.code == "EVIDENCE_TOO_LARGE"
    assert client.get_calls == []


def test_get_verified_rejects_invalid_key_or_digest_before_s3_read():
    content = b"payload"
    client = FakeReaderS3Client(content)
    store = _reader_store(client)
    key = _key(content, str(uuid4()))

    with pytest.raises(EvidenceStoreError) as invalid_digest:
        store.get_verified(key, sha256="A" * 64, size_bytes=len(content))
    assert invalid_digest.value.code == "EVIDENCE_INVALID_DIGEST"

    with pytest.raises(EvidenceStoreError) as invalid_key:
        store.get_verified(
            "../" + key, sha256=sha256(content).hexdigest(), size_bytes=len(content)
        )
    assert invalid_key.value.code == "EVIDENCE_INVALID_OBJECT_KEY"
    assert client.get_calls == []


def test_get_verified_translates_storage_and_stream_errors_without_details():
    content = b"payload"
    digest = sha256(content).hexdigest()
    key = _key(content, str(uuid4()))

    unavailable = _reader_store(FakeReaderS3Client(content, get_error="AccessDenied"))
    with pytest.raises(EvidenceStoreError) as get_failure:
        unavailable.get_verified(key, sha256=digest, size_bytes=len(content))
    assert get_failure.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
    assert "private" not in str(get_failure.value)

    unreadable_client = FakeReaderS3Client(content, read_error=True)
    unreadable = _reader_store(unreadable_client)
    with pytest.raises(EvidenceStoreError) as read_failure:
        unreadable.get_verified(key, sha256=digest, size_bytes=len(content))
    assert read_failure.value.code == "EVIDENCE_STORAGE_UNAVAILABLE"
    assert "sensitive" not in str(read_failure.value)
    assert unreadable_client.body.closed_by_reader
