from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import suppress
from dataclasses import dataclass

from starlette.datastructures import FormData, Headers, UploadFile
from starlette.formparsers import (
    MultiPartException,
    MultiPartParser,
    parse_options_header,
)
from starlette.requests import ClientDisconnect, Request

from repocheck_api.scans.schemas import MAX_METADATA_BYTES, MAX_REPORT_BYTES

MAX_MULTIPART_HEADER_BYTES = 16 * 1024
MAX_MULTIPART_WIRE_OVERHEAD = 64 * 1024
MAX_OUTER_CONTENT_TYPE_BYTES = 2048
MAX_BOUNDARY_BYTES = 70


class MultipartRequestError(ValueError):
    def __init__(self, code: str, message: str, status_code: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class _MultipartTooLarge(Exception):
    pass


class _InvalidMultipart(Exception):
    pass


@dataclass(slots=True)
class ParsedScanMultipart:
    metadata: bytes
    report: UploadFile
    _form: FormData

    async def close(self) -> None:
        await self._form.close()


class _BoundedMultiPartParser(MultiPartParser):
    def __init__(
        self,
        headers: Headers,
        stream: AsyncGenerator[bytes],
        *,
        max_report_bytes: int,
    ) -> None:
        super().__init__(
            headers,
            stream,
            max_files=1,
            max_fields=1,
            max_part_size=MAX_METADATA_BYTES,
        )
        self.max_report_bytes = max_report_bytes
        self.part_count = 0
        self.part_header_bytes = 0
        self.metadata_bytes: bytes | None = None
        self.report_file: UploadFile | None = None
        self.metadata_size = 0
        self.report_size = 0
        self.seen_names: set[str] = set()
        self.terminal_complete = False

    def on_part_begin(self) -> None:
        self.part_count += 1
        if self.part_count > 2:
            raise _InvalidMultipart
        super().on_part_begin()

    def on_header_field(self, data: bytes, start: int, end: int) -> None:
        self.part_header_bytes += end - start
        if self.part_header_bytes > MAX_MULTIPART_HEADER_BYTES:
            raise _MultipartTooLarge
        super().on_header_field(data, start, end)

    def on_header_value(self, data: bytes, start: int, end: int) -> None:
        self.part_header_bytes += end - start
        if self.part_header_bytes > MAX_MULTIPART_HEADER_BYTES:
            raise _MultipartTooLarge
        super().on_header_value(data, start, end)

    def on_headers_finished(self) -> None:
        header_names = [name for name, _ in self._current_part.item_headers]
        if (
            header_names.count(b"content-disposition") != 1
            or header_names.count(b"content-type") > 1
            or any(
                name not in {b"content-disposition", b"content-type"}
                for name in header_names
            )
        ):
            raise _InvalidMultipart

        disposition, options = parse_options_header(
            self._current_part.content_disposition
        )
        field_name = options.get(b"name")
        has_filename = b"filename" in options
        if disposition != b"form-data" or field_name not in {b"metadata", b"report"}:
            raise _InvalidMultipart
        if field_name in {name.encode("ascii") for name in self.seen_names}:
            raise _InvalidMultipart
        if (field_name == b"metadata" and has_filename) or (
            field_name == b"report" and not has_filename
        ):
            raise _InvalidMultipart
        self.seen_names.add(field_name.decode("ascii"))
        super().on_headers_finished()

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        part_size = end - start
        if self._current_part.file is None:
            self.metadata_size += part_size
            if self.metadata_size > MAX_METADATA_BYTES:
                raise _MultipartTooLarge
        else:
            self.report_size += part_size
            if self.report_size > self.max_report_bytes:
                raise _MultipartTooLarge
        super().on_part_data(data, start, end)

    def on_part_end(self) -> None:
        if self._current_part.file is None:
            # Preserve the original bytes so metadata parsing can enforce UTF-8
            # strictly instead of Starlette's replacement-character decoding.
            self.metadata_bytes = bytes(self._current_part.data)
            self.items.append((self._current_part.field_name, ""))
            return

        self._file_parts_to_finish.append(self._current_part)
        self.items.append((self._current_part.field_name, self._current_part.file))
        self.report_file = self._current_part.file

    def on_end(self) -> None:
        self.terminal_complete = True


def _close_parser_files(parser: _BoundedMultiPartParser) -> None:
    # Close all tracked files, including an unfinished UploadFile that has not
    # reached on_part_end and therefore is absent from the returned FormData.
    for file in parser._files_to_close_on_error:
        with suppress(Exception):
            file.close()


def _one_header(request: Request, header: bytes) -> bytes | None:
    values = [
        value
        for name, value in request.scope.get("headers", [])
        if name.lower() == header
    ]
    if len(values) > 1:
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "The multipart request headers are invalid.",
            400,
        )
    return values[0] if values else None


def _check_request_headers(request: Request) -> tuple[bytes, bytes | None]:
    raw_headers: list[tuple[bytes, bytes]] = request.scope.get("headers", [])
    if (
        sum(len(name) + len(value) + 4 for name, value in raw_headers)
        > MAX_MULTIPART_HEADER_BYTES
    ):
        raise MultipartRequestError(
            "SCAN_REQUEST_HEADERS_TOO_LARGE",
            "The scan request headers exceed the allowed limit.",
            431,
        )

    content_types = [
        value for name, value in raw_headers if name.lower() == b"content-type"
    ]
    if len(content_types) != 1 or len(content_types[0]) > MAX_OUTER_CONTENT_TYPE_BYTES:
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "A valid multipart Content-Type header is required.",
            400,
        )
    raw_content_type = content_types[0]
    try:
        media_type, parameters = parse_options_header(raw_content_type)
    except ValueError, UnicodeDecodeError:
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "A valid multipart Content-Type header is required.",
            400,
        ) from None
    boundary = parameters.get(b"boundary")
    if (
        media_type.lower() != b"multipart/form-data"
        or boundary is None
        or not 1 <= len(boundary) <= MAX_BOUNDARY_BYTES
        or any(byte < 0x21 or byte > 0x7E for byte in boundary)
    ):
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "A valid multipart boundary is required.",
            400,
        )
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "Encoded multipart request bodies are not supported.",
            415,
        )
    return raw_content_type, _one_header(request, b"content-length")


def _declared_length(value: bytes | None, maximum: int) -> None:
    if value is None:
        return
    if not value.isdigit():
        raise MultipartRequestError(
            "SCAN_INVALID_CONTENT_LENGTH",
            "Content-Length must be a non-negative integer.",
            400,
        )
    normalized = value.lstrip(b"0") or b"0"
    max_text = str(maximum).encode("ascii")
    if len(normalized) > len(max_text) or (
        len(normalized) == len(max_text) and normalized > max_text
    ):
        raise MultipartRequestError(
            "SCAN_TOO_LARGE",
            "The scan upload exceeds the configured size limit.",
            413,
        )


async def parse_scan_multipart(
    request: Request,
    *,
    max_report_bytes: int,
) -> ParsedScanMultipart:
    """Parse exactly one text metadata field and one report file under byte caps.

    Call only after authentication and authorization. Request.stream() is wrapped
    before Starlette's parser so its file spooling can never exceed the wire cap.
    """
    raw_content_type, raw_content_length = _check_request_headers(request)
    effective_report_limit = min(max_report_bytes, MAX_REPORT_BYTES)
    wire_limit = (
        effective_report_limit + MAX_METADATA_BYTES + MAX_MULTIPART_WIRE_OVERHEAD
    )
    _declared_length(raw_content_length, wire_limit)
    header_content_type = request.headers.get("content-type", "")
    if (
        len(header_content_type.encode("latin-1", errors="ignore"))
        > MAX_OUTER_CONTENT_TYPE_BYTES
    ):
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "The multipart Content-Type header is too large.",
            400,
        )

    async def bounded_stream() -> AsyncGenerator[bytes]:
        actual_size = 0
        async for chunk in request.stream():
            actual_size += len(chunk)
            if actual_size > wire_limit:
                raise _MultipartTooLarge
            yield chunk

    parser = _BoundedMultiPartParser(
        Headers({"Content-Type": raw_content_type.decode("latin-1")}),
        bounded_stream(),
        max_report_bytes=effective_report_limit,
    )
    try:
        form = await parser.parse()
    except BaseException as exc:
        # Starlette also closes tracked files on BaseException in the pinned
        # parser version; close explicitly to keep cleanup local and robust to
        # parser implementation changes or partial callback failures.
        _close_parser_files(parser)
        if isinstance(exc, _MultipartTooLarge):
            raise MultipartRequestError(
                "SCAN_TOO_LARGE",
                "The scan upload exceeds the configured size limit.",
                413,
            ) from None
        if isinstance(exc, ClientDisconnect):
            raise MultipartRequestError(
                "SCAN_UPLOAD_INTERRUPTED",
                "The scan upload was interrupted.",
                400,
            ) from None
        if isinstance(
            exc, (_InvalidMultipart, MultiPartException, ValueError, UnicodeError)
        ):
            raise MultipartRequestError(
                "SCAN_INVALID_MULTIPART",
                "The multipart request must contain one metadata field and one report file.",
                400,
            ) from None
        raise

    if (
        not parser.terminal_complete
        or parser.part_count != 2
        or parser.seen_names != {"metadata", "report"}
        or parser.metadata_bytes is None
        or parser.report_file is None
    ):
        await form.close()
        _close_parser_files(parser)
        raise MultipartRequestError(
            "SCAN_INVALID_MULTIPART",
            "The multipart request must be complete and contain one metadata field and one report file.",
            400,
        )
    return ParsedScanMultipart(
        metadata=parser.metadata_bytes,
        report=parser.report_file,
        _form=form,
    )


__all__ = [
    "MAX_METADATA_BYTES",
    "MAX_MULTIPART_HEADER_BYTES",
    "MAX_MULTIPART_WIRE_OVERHEAD",
    "MAX_REPORT_BYTES",
    "MultipartRequestError",
    "ParsedScanMultipart",
    "parse_scan_multipart",
]
