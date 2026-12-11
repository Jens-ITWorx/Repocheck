from __future__ import annotations

import sys
import time
from collections.abc import Callable
from math import isfinite
from typing import TYPE_CHECKING, cast

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from repocheck_api.settings import Settings

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_s3.type_defs import CreateBucketConfigurationTypeDef


_CONNECT_TIMEOUT_SECONDS = 3
_READ_TIMEOUT_SECONDS = 5
_MAX_SDK_CALL_SECONDS = _CONNECT_TIMEOUT_SECONDS + _READ_TIMEOUT_SECONDS
_MAX_INITIALIZATION_BUDGET_SECONDS = 90.0
_MAX_WAIT_SECONDS = _MAX_INITIALIZATION_BUDGET_SECONDS - _MAX_SDK_CALL_SECONDS
_DEFAULT_WAIT_SECONDS = 80.0
_RETRY_INTERVAL_SECONDS = 1.0
_MAX_TRANSIENT_PROBES = 90
_TRANSIENT_ERROR_CODES = frozenset(
    {
        "InternalError",
        "RequestTimeout",
        "RequestTimeoutException",
        "ServiceUnavailable",
        "SlowDown",
    }
)
_ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "Forbidden",
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
    }
)


class BucketInitializationError(Exception):
    """A safe, stable failure while making the evidence bucket ready."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _client_config(endpoint_url: str | None) -> Config:
    """Use short, finite bootstrap calls and path-style custom endpoints.

    The outer readiness loop owns retries. One SDK attempt uses a 3-second
    connect timeout and a 5-second read timeout; the application retry window
    leaves room for one in-flight request at its end.
    """
    config = Config(
        connect_timeout=_CONNECT_TIMEOUT_SECONDS,
        read_timeout=_READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": 1, "mode": "standard"},
        max_pool_connections=4,
    )
    if endpoint_url:
        config = config.merge(Config(s3={"addressing_style": "path"}))
    return config


def _client_from_settings(settings: Settings) -> S3Client:
    if not settings.s3_bucket or not settings.s3_bucket.strip():
        raise BucketInitializationError(
            "BUCKET_INIT_NOT_CONFIGURED",
            "Evidence bucket configuration is incomplete.",
        )

    access_key = settings.s3_access_key_id
    secret_key = settings.s3_secret_access_key
    if bool(access_key) != bool(secret_key):
        raise BucketInitializationError(
            "BUCKET_INIT_NOT_CONFIGURED",
            "Evidence storage credentials are incomplete.",
        )
    if not settings.development and (not access_key or not secret_key):
        raise BucketInitializationError(
            "BUCKET_INIT_NOT_CONFIGURED",
            "Evidence storage credentials are not configured.",
        )

    endpoint_url = settings.s3_endpoint_url or None
    config = _client_config(endpoint_url)
    try:
        if access_key and secret_key:
            return boto3.client(
                "s3",
                region_name=settings.s3_region,
                endpoint_url=endpoint_url,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                config=config,
            )
        return boto3.client(
            "s3",
            region_name=settings.s3_region,
            endpoint_url=endpoint_url,
            config=config,
        )
    except Exception:
        raise BucketInitializationError(
            "BUCKET_INIT_NOT_CONFIGURED",
            "Evidence storage client could not be configured.",
        ) from None


def ensure_bucket(
    client: S3Client,
    bucket: str,
    region: str,
    *,
    timeout_seconds: float = _DEFAULT_WAIT_SECONDS,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Wait for the S3 endpoint, create only a confirmed-missing bucket.

    Only HeadBucket's confirmed 404/NoSuchBucket result permits creation.
    Existing buckets are never modified. An already-exists race is accepted
    only after another successful HeadBucket. Each SDK attempt has finite
    3-second connect and 5-second read timeouts, and the application retry
    window is capped at 82 seconds. DNS resolution and platform scheduling can
    add overhead beyond those configured limits.
    """
    if not bucket or not bucket.strip():
        raise BucketInitializationError(
            "BUCKET_INIT_NOT_CONFIGURED",
            "Evidence bucket configuration is incomplete.",
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int | float)
        or not isfinite(timeout_seconds)
        or not 0 < timeout_seconds <= _MAX_WAIT_SECONDS
    ):
        raise BucketInitializationError(
            "BUCKET_INIT_INVALID_TIMEOUT",
            "Evidence bucket readiness timeout is invalid.",
        )

    deadline = monotonic() + timeout_seconds
    already_exists_conflict = False
    transient_probes = 0

    while transient_probes < _MAX_TRANSIENT_PROBES:
        if monotonic() >= deadline:
            break
        try:
            client.head_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if _is_access_denied(exc):
                raise _access_denied() from None
            if _is_confirmed_missing_bucket(exc):
                if already_exists_conflict:
                    break
                if monotonic() >= deadline:
                    break
                try:
                    _create_bucket(client, bucket, region)
                    return
                except ClientError as create_error:
                    if _is_access_denied(create_error):
                        raise _access_denied() from None
                    if _is_create_conflict(create_error):
                        already_exists_conflict = True
                        transient_probes += 1
                        _wait_before_retry(monotonic, sleep, deadline)
                        continue
                    if not _is_transient_client_error(create_error):
                        break
                except BotoCoreError, OSError:
                    # A timed-out CreateBucket may have succeeded. Recheck with
                    # HeadBucket before deciding whether another create is safe.
                    pass
                except Exception:
                    break
                transient_probes += 1
                _wait_before_retry(monotonic, sleep, deadline)
                continue
            if not _is_transient_client_error(exc):
                break
        except BotoCoreError, OSError:
            pass
        except Exception:
            break

        transient_probes += 1
        _wait_before_retry(monotonic, sleep, deadline)

    raise BucketInitializationError(
        "BUCKET_INIT_UNAVAILABLE",
        "Evidence storage endpoint did not become ready.",
    )


def _create_bucket(client: S3Client, bucket: str, region: str) -> None:
    if region == "us-east-1":
        client.create_bucket(Bucket=bucket)
        return

    configuration = cast(
        "CreateBucketConfigurationTypeDef",
        {"LocationConstraint": region},
    )
    client.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration=configuration,
    )


def _wait_before_retry(
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
    deadline: float,
) -> None:
    remaining = deadline - monotonic()
    if remaining > 0:
        sleep(min(_RETRY_INTERVAL_SECONDS, remaining))


def _error_details(error: ClientError) -> tuple[str, int | None]:
    response = error.response
    error_detail = response.get("Error", {})
    metadata = response.get("ResponseMetadata", {})
    code_value = error_detail.get("Code", "")
    status_value = metadata.get("HTTPStatusCode")
    code = code_value if isinstance(code_value, str) else str(code_value)
    status = status_value if isinstance(status_value, int) else None
    return code, status


def _is_confirmed_missing_bucket(error: ClientError) -> bool:
    code, status = _error_details(error)
    return (status == 404 and code in {"404", "NotFound", "NoSuchBucket"}) or (
        status is None and code == "NoSuchBucket"
    )


def _is_access_denied(error: ClientError) -> bool:
    code, status = _error_details(error)
    return status == 403 or code in _ACCESS_DENIED_CODES


def _is_create_conflict(error: ClientError) -> bool:
    code, status = _error_details(error)
    return (
        status == 409
        and code
        in {"409", "Conflict", "BucketAlreadyExists", "BucketAlreadyOwnedByYou"}
    ) or (status is None and code in {"BucketAlreadyExists", "BucketAlreadyOwnedByYou"})


def _is_transient_client_error(error: ClientError) -> bool:
    code, status = _error_details(error)
    return status in {429, 500, 502, 503, 504} or code in _TRANSIENT_ERROR_CODES


def _access_denied() -> BucketInitializationError:
    return BucketInitializationError(
        "BUCKET_INIT_ACCESS_DENIED",
        "Evidence storage access was denied.",
    )


def main() -> int:
    try:
        settings = Settings.from_env()
        client = _client_from_settings(settings)
        if not settings.s3_bucket:
            raise BucketInitializationError(
                "BUCKET_INIT_NOT_CONFIGURED",
                "Evidence bucket configuration is incomplete.",
            )
        ensure_bucket(client, settings.s3_bucket, settings.s3_region)
    except BucketInitializationError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    except Exception:
        print("Evidence bucket initialization failed.", file=sys.stderr)
        return 1

    print("Evidence bucket is ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
