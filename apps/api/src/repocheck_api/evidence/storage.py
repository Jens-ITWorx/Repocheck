from __future__ import annotations

import re
import time
from contextlib import suppress
from hashlib import sha256 as sha256_hash
from tempfile import SpooledTemporaryFile
from typing import IO, TYPE_CHECKING, Protocol
from uuid import UUID

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from repocheck_api.evidence import (
    ALLOWED_CONTENT_TYPES,
    MAX_EVIDENCE_BYTES,
    EvidenceStoreError,
)
from repocheck_api.settings import Settings

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_CHUNK_SIZE = 64 * 1024
_SPOOL_MEMORY_LIMIT = 8 * 1024 * 1024
_MAX_CONDITIONAL_RETRIES = 3
_RETIREMENT_SECONDS = 60
_ETAG_PATTERN = re.compile(r'"[!#-~]{1,256}"')


class EvidenceStore(Protocol):
    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None: ...


class EvidenceReader(Protocol):
    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = MAX_EVIDENCE_BYTES,
    ) -> IO[bytes]: ...


class EvidenceRetirer(Protocol):
    def retire_exact(self, key: str, *, sha256: str, size_bytes: int) -> bool: ...


class S3EvidenceStore:
    """S3-compatible immutable object store using conditional object creation."""

    def __init__(self, client: S3Client, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    def __repr__(self) -> str:
        return f"S3EvidenceStore(bucket={self._bucket!r})"

    @classmethod
    def from_settings(cls, settings: Settings) -> S3EvidenceStore:
        return from_settings(settings)

    def is_absent(self, key: str, *, sha256: str) -> bool:
        """Accept only an object-level missing response from the restored bucket."""
        _validate_key(key, sha256)
        try:
            response = self._client.get_object(
                Bucket=self._bucket, Key=key, Range="bytes=0-0"
            )
            response["Body"].close()
        except ClientError as exc:
            code = _client_error_code(exc)
            http_status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code == "NoSuchKey" and http_status == 404:
                return True
            if code == "InvalidRange" and http_status == 416:
                # A zero-length object at the key is still present.
                return False
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE", "Evidence storage is unavailable.", 503
            ) from None
        except Exception:
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE", "Evidence storage is unavailable.", 503
            ) from None
        return False

    def put_if_absent(
        self,
        key: str,
        payload: IO[bytes],
        *,
        sha256: str,
        size_bytes: int,
        content_type: str,
    ) -> None:
        _validate_key(key, sha256)
        _validate_put_arguments(sha256, size_bytes, content_type)
        body = _verified_seekable_payload(payload, sha256, size_bytes)

        try:
            for attempt in range(_MAX_CONDITIONAL_RETRIES):
                body.seek(0)
                try:
                    self._client.put_object(
                        Bucket=self._bucket,
                        Key=key,
                        Body=body,
                        ContentType=content_type,
                        IfNoneMatch="*",
                    )
                    return
                except ClientError as exc:
                    code = _client_error_code(exc)
                    if code in {"PreconditionFailed", "412"}:
                        self._verify_existing(key, sha256, size_bytes)
                        return
                    if code in {"ConditionalRequestConflict", "409"}:
                        if attempt + 1 < _MAX_CONDITIONAL_RETRIES:
                            continue
                        raise EvidenceStoreError(
                            "EVIDENCE_STORAGE_UNAVAILABLE",
                            "Evidence storage is unavailable.",
                            503,
                        ) from None
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_UNAVAILABLE",
                        "Evidence storage is unavailable.",
                        503,
                    ) from None
                except Exception:
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_UNAVAILABLE",
                        "Evidence storage is unavailable.",
                        503,
                    ) from None
        finally:
            if body is not payload:
                body.close()

    def get_verified(
        self,
        key: str,
        *,
        sha256: str,
        size_bytes: int,
        max_bytes: int = MAX_EVIDENCE_BYTES,
    ) -> IO[bytes]:
        """Return a bounded, verified spool owned by the caller.

        S3 metadata and ETags are deliberately ignored. The full response body
        is streamed into a bounded spool, then checked against the database's
        expected byte count and SHA-256 before any bytes are returned.
        """
        _validate_reader_arguments(sha256, size_bytes, max_bytes)
        _validate_key(key, sha256)

        spool = SpooledTemporaryFile(max_size=_SPOOL_MEMORY_LIMIT, mode="w+b")
        stream = None
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
            stream = response["Body"]
            digest = sha256_hash()
            total = 0
            while True:
                # Read at most the remaining accepted bytes plus one sentinel
                # byte so a corrupt overlong object is detected without an
                # unbounded download.
                remaining = min(size_bytes, max_bytes) - total
                chunk = stream.read(min(_CHUNK_SIZE, remaining + 1))
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_INTEGRITY",
                        "Stored evidence failed integrity verification.",
                        503,
                    )
                total += len(chunk)
                if total > size_bytes or total > max_bytes:
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_INTEGRITY",
                        "Stored evidence failed integrity verification.",
                        503,
                    )
                digest.update(chunk)
                spool.write(chunk)

            if total != size_bytes or digest.hexdigest() != sha256:
                raise EvidenceStoreError(
                    "EVIDENCE_STORAGE_INTEGRITY",
                    "Stored evidence failed integrity verification.",
                    503,
                )

            stream.close()
            stream = None
            spool.seek(0)
            return spool
        except EvidenceStoreError:
            spool.close()
            raise
        except Exception:
            spool.close()
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE",
                "Evidence storage is unavailable.",
                503,
            ) from None
        finally:
            if stream is not None:
                with suppress(Exception):
                    stream.close()

    def _verify_existing(
        self, key: str, expected_sha256: str, expected_size: int
    ) -> None:
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
            stream = response["Body"]
        except Exception:
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE",
                "Evidence storage is unavailable.",
                503,
            ) from None

        digest = sha256_hash()
        total = 0
        try:
            while True:
                # One extra byte proves an unexpected overlong object without
                # trusting ContentLength or draining an unbounded corrupt body.
                chunk = stream.read(min(_CHUNK_SIZE, expected_size - total + 1))
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_INTEGRITY",
                        "Stored evidence failed integrity verification.",
                        503,
                    )
                total += len(chunk)
                digest.update(chunk)
                if total > expected_size:
                    raise EvidenceStoreError(
                        "EVIDENCE_STORAGE_INTEGRITY",
                        "Stored evidence failed integrity verification.",
                        503,
                    )
            if total != expected_size or digest.hexdigest() != expected_sha256:
                raise EvidenceStoreError(
                    "EVIDENCE_STORAGE_INTEGRITY",
                    "Stored evidence failed integrity verification.",
                    503,
                )
        except EvidenceStoreError:
            raise
        except Exception:
            raise EvidenceStoreError(
                "EVIDENCE_STORAGE_UNAVAILABLE",
                "Evidence storage is unavailable.",
                503,
            ) from None
        finally:
            try:
                stream.close()
            except Exception:
                raise EvidenceStoreError(
                    "EVIDENCE_STORAGE_UNAVAILABLE",
                    "Evidence storage is unavailable.",
                    503,
                ) from None

    def retire_exact(self, key: str, *, sha256: str, size_bytes: int) -> bool:
        """Verify bytes, conditionally remove one unversioned object, verify absence.

        Only the offline disposal service may authorize this primitive. True
        means the object was read/verified before our conditional delete; False
        records that it was already missing. No versioned bucket, delete marker,
        wildcard ETag, governance bypass, prefix or batch deletion is admitted.
        """
        _validate_reader_arguments(sha256, size_bytes, MAX_EVIDENCE_BYTES)
        _validate_key(key, sha256)
        deadline = time.monotonic() + _RETIREMENT_SECONDS
        stream = None
        try:
            self._retirement_unversioned(deadline)
            try:
                response = self._client.get_object(Bucket=self._bucket, Key=key)
            except ClientError as exc:
                if _client_error_code(exc) not in {"NoSuchKey", "NotFound", "404"}:
                    raise
                self._retirement_absent(key, deadline)
                self._retirement_unversioned(deadline)
                return False
            stream = response["Body"]
            etag = response.get("ETag")
            if (
                response.get("VersionId") is not None
                or response.get("DeleteMarker")
                or not isinstance(etag, str)
                or _ETAG_PATTERN.fullmatch(etag) is None
                or etag == '"*"'
            ):
                raise _retirement_error("EVIDENCE_RETIREMENT_IDENTITY_UNAVAILABLE")
            digest = sha256_hash()
            total = 0
            while True:
                _retirement_time(deadline)
                chunk = stream.read(min(_CHUNK_SIZE, size_bytes - total + 1))
                _retirement_time(deadline)
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    raise _retirement_error("EVIDENCE_STORAGE_INTEGRITY")
                total += len(chunk)
                if total > size_bytes:
                    raise _retirement_error("EVIDENCE_STORAGE_INTEGRITY")
                digest.update(chunk)
            if total != size_bytes or digest.hexdigest() != sha256:
                raise _retirement_error("EVIDENCE_STORAGE_INTEGRITY")
            stream.close()
            stream = None
            self._retirement_unversioned(deadline)
            deleted = self._client.delete_object(
                Bucket=self._bucket, Key=key, IfMatch=etag
            )
            if (
                deleted.get("DeleteMarker")
                or deleted.get("VersionId") is not None
                or deleted.get("ResponseMetadata", {}).get("HTTPStatusCode") != 204
            ):
                raise _retirement_error("EVIDENCE_RETIREMENT_UNCONFIRMED")
            self._retirement_unversioned(deadline)
            self._retirement_absent(key, deadline)
            return True
        except EvidenceStoreError:
            raise
        except Exception:
            raise _retirement_error("EVIDENCE_RETIREMENT_UNAVAILABLE") from None
        finally:
            if stream is not None:
                with suppress(Exception):
                    stream.close()

    def _retirement_unversioned(self, deadline: float) -> None:
        _retirement_time(deadline)
        versioning = self._client.get_bucket_versioning(Bucket=self._bucket)
        _retirement_time(deadline)
        if versioning.get("Status") is not None:
            raise _retirement_error("EVIDENCE_RETIREMENT_VERSIONING_UNSUPPORTED")

    def _retirement_absent(self, key: str, deadline: float) -> None:
        _retirement_time(deadline)
        try:
            self._client.head_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            if _client_error_code(exc) in {"NoSuchKey", "NotFound", "404"}:
                _retirement_time(deadline)
                return
            raise
        raise _retirement_error("EVIDENCE_RETIREMENT_NOT_ABSENT")


def _retirement_error(code: str) -> EvidenceStoreError:
    return EvidenceStoreError(code, "Evidence retirement could not be verified.", 503)


def _retirement_time(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise _retirement_error("EVIDENCE_RETIREMENT_UNAVAILABLE")


def from_settings(settings: Settings) -> S3EvidenceStore:
    """Construct the S3 client on demand with bounded network timeouts/retries."""
    if not settings.s3_bucket:
        raise EvidenceStoreError(
            "EVIDENCE_STORAGE_NOT_CONFIGURED",
            "Evidence storage is not configured.",
            503,
        )

    access_key = settings.s3_access_key_id
    secret_key = settings.s3_secret_access_key
    if bool(access_key) != bool(secret_key):
        raise EvidenceStoreError(
            "EVIDENCE_STORAGE_NOT_CONFIGURED",
            "Evidence storage credentials are incomplete.",
            503,
        )
    if not settings.development and (not access_key or not secret_key):
        # boto3's ambient credential chain is convenient locally, but in
        # production the configured service credential must be explicit.
        raise EvidenceStoreError(
            "EVIDENCE_STORAGE_NOT_CONFIGURED",
            "Evidence storage credentials are not configured.",
            503,
        )

    try:
        config = _client_config(settings.s3_endpoint_url)
        if access_key and secret_key:
            client = boto3.client(
                "s3",
                region_name=settings.s3_region,
                endpoint_url=settings.s3_endpoint_url,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                config=config,
            )
        else:
            client = boto3.client(
                "s3",
                region_name=settings.s3_region,
                endpoint_url=settings.s3_endpoint_url,
                config=config,
            )
    except Exception:
        raise EvidenceStoreError(
            "EVIDENCE_STORAGE_NOT_CONFIGURED",
            "Evidence storage client could not be configured.",
            503,
        ) from None
    return S3EvidenceStore(client, settings.s3_bucket)


def _client_config(endpoint_url: str | None) -> Config:
    config = Config(
        connect_timeout=3,
        read_timeout=15,
        retries={"max_attempts": 3, "mode": "standard"},
        max_pool_connections=20,
    )
    if endpoint_url:
        config = config.merge(Config(s3={"addressing_style": "path"}))
    return config


def _validate_put_arguments(sha256: str, size_bytes: int, content_type: str) -> None:
    if not _SHA256_PATTERN.fullmatch(sha256):
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_DIGEST",
            "The evidence SHA-256 digest is invalid.",
            422,
        )
    if (
        isinstance(size_bytes, bool)
        or not isinstance(size_bytes, int)
        or not 0 <= size_bytes <= MAX_EVIDENCE_BYTES
    ):
        raise EvidenceStoreError(
            "EVIDENCE_TOO_LARGE",
            "The evidence payload exceeds the configured size limit.",
            413,
        )
    if content_type not in ALLOWED_CONTENT_TYPES:
        raise EvidenceStoreError(
            "EVIDENCE_UNSUPPORTED_CONTENT_TYPE",
            "The evidence content type is not supported.",
            415,
        )


def _validate_reader_arguments(sha256: str, size_bytes: int, max_bytes: int) -> None:
    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_DIGEST",
            "The evidence SHA-256 digest is invalid.",
            422,
        )
    if (
        isinstance(size_bytes, bool)
        or not isinstance(size_bytes, int)
        or not 0 <= size_bytes <= MAX_EVIDENCE_BYTES
    ):
        raise EvidenceStoreError(
            "EVIDENCE_STORAGE_INTEGRITY",
            "Stored evidence metadata failed integrity verification.",
            503,
        )
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or not 0 <= max_bytes <= MAX_EVIDENCE_BYTES
    ):
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_SIZE_LIMIT",
            "The evidence size limit is invalid.",
            422,
        )
    if size_bytes > max_bytes:
        raise EvidenceStoreError(
            "EVIDENCE_TOO_LARGE",
            "The evidence payload exceeds the configured size limit.",
            413,
        )


def _validate_key(key: str, digest: str) -> None:
    parts = key.split("/") if isinstance(key, str) else []
    if len(parts) != 3 or parts[1] != digest[:2] or parts[2] != digest:
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_OBJECT_KEY",
            "The evidence object key is invalid.",
            422,
        )
    try:
        canonical_org_id = str(UUID(parts[0]))
    except ValueError, AttributeError:
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_OBJECT_KEY",
            "The evidence object key is invalid.",
            422,
        ) from None
    if parts[0] != canonical_org_id:
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_OBJECT_KEY",
            "The evidence object key is invalid.",
            422,
        )


def _verified_seekable_payload(
    payload: IO[bytes],
    expected_sha256: str,
    expected_size: int,
) -> IO[bytes]:
    try:
        payload.tell()
        payload.seek(0)
    except Exception:
        return _spool_and_verify_payload(payload, expected_sha256, expected_size)

    digest = sha256_hash()
    total = 0
    try:
        while True:
            chunk = payload.read(min(_CHUNK_SIZE, expected_size - total + 1))
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise EvidenceStoreError(
                    "EVIDENCE_INVALID_PAYLOAD",
                    "The evidence payload is invalid.",
                    422,
                )
            total += len(chunk)
            if total > expected_size:
                raise EvidenceStoreError(
                    "EVIDENCE_DIGEST_MISMATCH",
                    "The evidence payload does not match its declared digest and size.",
                    422,
                )
            digest.update(chunk)
    except EvidenceStoreError:
        raise
    except Exception:
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_PAYLOAD",
            "The evidence payload is invalid.",
            422,
        ) from None

    try:
        payload.seek(0)
    except Exception:
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_PAYLOAD",
            "The evidence payload is invalid.",
            422,
        ) from None

    if total != expected_size or digest.hexdigest() != expected_sha256:
        raise EvidenceStoreError(
            "EVIDENCE_DIGEST_MISMATCH",
            "The evidence payload does not match its declared digest and size.",
            422,
        )
    return payload


def _spool_and_verify_payload(
    payload: IO[bytes],
    expected_sha256: str,
    expected_size: int,
) -> IO[bytes]:
    spool = SpooledTemporaryFile(max_size=_SPOOL_MEMORY_LIMIT, mode="w+b")
    digest = sha256_hash()
    total = 0
    try:
        while True:
            chunk = payload.read(min(_CHUNK_SIZE, expected_size - total + 1))
            if not chunk:
                break
            if not isinstance(chunk, bytes):
                raise EvidenceStoreError(
                    "EVIDENCE_INVALID_PAYLOAD",
                    "The evidence payload is invalid.",
                    422,
                )
            total += len(chunk)
            if total > expected_size:
                raise EvidenceStoreError(
                    "EVIDENCE_DIGEST_MISMATCH",
                    "The evidence payload does not match its declared digest and size.",
                    422,
                )
            digest.update(chunk)
            spool.write(chunk)
        if total != expected_size or digest.hexdigest() != expected_sha256:
            raise EvidenceStoreError(
                "EVIDENCE_DIGEST_MISMATCH",
                "The evidence payload does not match its declared digest and size.",
                422,
            )
        spool.seek(0)
        return spool
    except EvidenceStoreError:
        spool.close()
        raise
    except Exception:
        spool.close()
        raise EvidenceStoreError(
            "EVIDENCE_INVALID_PAYLOAD",
            "The evidence payload is invalid.",
            422,
        ) from None


def _client_error_code(error: ClientError) -> str:
    try:
        return str(error.response.get("Error", {}).get("Code", ""))
    except Exception:
        return ""
