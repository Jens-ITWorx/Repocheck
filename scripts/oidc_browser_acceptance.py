"""Isolated TLS/OIDC browser proof in managed or native full validation.

The provider, CA, accounts and control endpoint below exist only in this test
process. They do not create an Authentik registration or a deployment receipt.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import browser_acceptance as base
import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from demo_test_support import STANDALONE_PROJECT, guard_managed_demo
from qualification_browser_checks import (
    native_browser_environment,
    native_step,
    read_native_browser_checks,
)
from repocheck_api.identity.provision import provision_identity
from repocheck_api.models import BrowserSession, Project, ProjectMembership, User
from sqlalchemy import select

_FIXTURE_ROLES = {
    "A": ("subject-a", "ReadOnly", "viewer"),
    "B": ("subject-b", "ReadOnly", "viewer"),
    "administrator": ("subject-admin", "Administrator", "administrator"),
    "support": ("subject-support", "SupportAgent", "project_owner"),
}


def _certificates(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Repocheck isolated CI CA")]
    )
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "fixture-ca.pem", directory / "fixture-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path


class _ThreadedTLSServer(ThreadingHTTPServer):
    def __init__(self, address, handler, context: ssl.SSLContext):
        self._context = context
        super().__init__(address, handler)

    def process_request_thread(self, request, client_address):
        # A speculative or cancelled browser connection must not block accepts.
        try:
            request.settimeout(10)
            tls_request = self._context.wrap_socket(request, server_side=True)
        except OSError:
            self.close_request(request)
            return
        tls_request.settimeout(None)
        super().process_request_thread(tls_request, client_address)


@contextmanager
def _https_server(handler, cert: Path, key: Path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = _ThreadedTLSServer(("127.0.0.1", 0), handler, context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        # Never log callback query values or provider request bodies.
        pass

    def reply(
        self,
        status: int,
        payload: bytes,
        content_type: str = "application/json",
        *,
        location: str | None = None,
    ):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(payload)


def _provider_handler(state: dict, sessions):
    class Provider(_QuietHandler):
        def do_GET(self):
            url = urlsplit(self.path)
            origin, issuer = state["origin"], state["issuer"]
            if url.path == "/application/o/vulnweave/.well-known/openid-configuration":
                self.reply(
                    200,
                    json.dumps(
                        {
                            "issuer": issuer,
                            "authorization_endpoint": origin + "/authorize",
                            "token_endpoint": origin + "/token",
                            "jwks_uri": origin + "/jwks",
                            "id_token_signing_alg_values_supported": ["RS256"],
                            "code_challenge_methods_supported": ["S256"],
                            "response_types_supported": ["code"],
                            "token_endpoint_auth_methods_supported": [
                                "client_secret_basic"
                            ],
                        }
                    ).encode(),
                )
            elif url.path == "/jwks":
                self.reply(200, json.dumps({"keys": [state["jwk"]]}).encode())
            elif url.path == "/authorize":
                if "__Host-repocheck_" in self.headers.get("Cookie", ""):
                    raise RuntimeError(
                        "Application cookies reached the separate provider host"
                    )
                query = parse_qs(url.query, strict_parsing=True)
                required = {
                    "client_id",
                    "redirect_uri",
                    "response_type",
                    "code_challenge",
                    "code_challenge_method",
                    "state",
                    "nonce",
                    "scope",
                }
                if (
                    not required <= query.keys()
                    or any(len(value) != 1 for value in query.values())
                    or query["client_id"] != ["fixture-client"]
                    or query["redirect_uri"] != [state["redirect"]]
                    or query["response_type"] != ["code"]
                    or query["code_challenge_method"] != ["S256"]
                ):
                    self.reply(400, b"{}")
                    return
                transaction = secrets.token_urlsafe(32)
                with state["lock"]:
                    state["pending"][transaction] = query
                links = "".join(
                    f'<a href="/complete?{html.escape(urlencode({"transaction": transaction, "choice": choice}))}">Fixture {choice}</a><br>'
                    for choice in (*_FIXTURE_ROLES, "unknown", "bad-nonce")
                )
                self.reply(
                    200,
                    ("<!doctype html><h1>Isolated OIDC provider</h1>" + links).encode(),
                    "text/html; charset=utf-8",
                )
            elif url.path == "/complete":
                query = parse_qs(url.query)
                with state["lock"]:
                    transaction = state["pending"].pop(
                        query.get("transaction", [""])[0], None
                    )
                    if transaction is None:
                        self.reply(400, b"{}")
                        return
                    code = secrets.token_urlsafe(32)
                    state["codes"][code] = (transaction, query.get("choice", [""])[0])
                    state["private_values"].extend(
                        [code, transaction["state"][0], transaction["nonce"][0]]
                    )
                callback = (
                    state["redirect"]
                    + "?"
                    + urlencode({"code": code, "state": transaction["state"][0]})
                )
                self.reply(302, b"", location=callback)
            else:
                self.reply(404, b"{}")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192:
                self.reply(400, b"{}")
                return
            body = self.rfile.read(length)
            if self.path in {"/fixture/disable-a", "/fixture/revoke-support"}:
                if not hmac.compare_digest(
                    self.headers.get("Authorization", ""), "Bearer " + state["control"]
                ):
                    self.reply(403, b"{}")
                    return
                with sessions() as session, session.begin():
                    if self.path == "/fixture/disable-a":
                        session.get(User, state["user_a"]).disabled_at = datetime.now(
                            UTC
                        )
                    else:
                        grant = session.get(ProjectMembership, state["support_grant"])
                        if grant is None:
                            self.reply(409, b"{}")
                            return
                        session.delete(grant)
                self.reply(200, b"{}")
                return
            if self.path != "/token":
                self.reply(404, b"{}")
                return
            query = parse_qs(body.decode())
            with state["lock"]:
                saved = state["codes"].pop(query.get("code", [""])[0], None)
            basic = (
                "Basic "
                + base64.b64encode(
                    ("fixture-client:" + state["secret"]).encode()
                ).decode()
            )
            if (
                saved is None
                or not hmac.compare_digest(self.headers.get("Authorization", ""), basic)
                or query.get("grant_type") != ["authorization_code"]
                or query.get("redirect_uri") != [state["redirect"]]
            ):
                self.reply(400, b"{}")
                return
            transaction, choice = saved
            verifier = query.get("code_verifier", [""])[0]
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            if challenge != transaction["code_challenge"][0]:
                self.reply(400, b"{}")
                return
            nonce = (
                "invalid-fixture-nonce"
                if choice == "bad-nonce"
                else transaction["nonce"][0]
            )
            subject, provider_role, _ = _FIXTURE_ROLES.get(
                "A" if choice == "bad-nonce" else choice,
                ("unprovisioned-subject", "ReadOnly", "viewer"),
            )
            token = jwt.encode(
                {
                    "iss": state["issuer"],
                    "sub": subject,
                    "aud": "fixture-client",
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 600,
                    "nonce": nonce,
                    "roles": provider_role,
                },
                state["signing_key"],
                algorithm="RS256",
                headers={"kid": "isolated-fixture"},
            )
            state["private_values"].extend([verifier, token])
            state["exchanges"] += 1
            self.reply(
                200,
                json.dumps(
                    {
                        "id_token": token,
                        "access_token": "discarded-isolated-access-token",
                        "token_type": "Bearer",
                    }
                ).encode(),
            )

    return Provider


def _front_handler(web_url: str, state: dict):
    class Front(_QuietHandler):
        def forward(self):
            headers = {
                name: value
                for name, value in self.headers.items()
                if name.lower()
                not in {
                    "connection",
                    "transfer-encoding",
                    "accept-encoding",
                    "x-forwarded-proto",
                }
            }
            headers.update(
                {"x-forwarded-proto": "https", "accept-encoding": "identity"}
            )
            length = int(self.headers.get("Content-Length", "0"))
            if length > 8192:
                self.reply(413, b"{}")
                return
            with httpx.Client(
                trust_env=False, follow_redirects=False, timeout=30
            ) as client:
                response = client.request(
                    self.command,
                    web_url + self.path,
                    headers=headers,
                    content=self.rfile.read(length) if length else None,
                )
            self.send_response(response.status_code)
            for name, value in response.headers.multi_items():
                if name.lower() == "set-cookie" and value.startswith(
                    "__Host-repocheck_"
                ):
                    secret = value.split(";", 1)[0].partition("=")[2]
                    if secret:
                        with state["lock"]:
                            state["private_values"].append(secret)
                if name.lower() not in {
                    "connection",
                    "transfer-encoding",
                    "content-encoding",
                    "content-length",
                }:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(response.content)))
            # Navigation can cancel requests for assets from the previous page.
            with suppress(BrokenPipeError, ConnectionResetError):
                self.end_headers()
                self.wfile.write(response.content)

        do_GET = forward
        do_POST = forward

    return Front


def _require_oidc_context() -> None:
    if (
        STANDALONE_PROJECT in os.environ
        and not base.native_requested()
        and os.environ.get("GITEA_ACTIONS") != "true"
    ):
        guard_managed_demo(os.environ)
    else:
        base._require_context(require_actions=True)


def _oidc_main() -> None:
    _require_oidc_context()
    npm, node = shutil.which("npm"), shutil.which("node")
    if npm is None or node is None:
        raise SystemExit("managed Node runtime missing")
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key()))
    jwk.update(kid="isolated-fixture", alg="RS256", use="sig")
    state = {
        "lock": threading.Lock(),
        "pending": {},
        "codes": {},
        "private_values": [],
        "signing_key": signing_key,
        "jwk": jwk,
        "control": secrets.token_urlsafe(32),
        "secret": secrets.token_urlsafe(32),
        "exchanges": 0,
    }
    with (
        tempfile.TemporaryDirectory(prefix="vulnweave-oidc-ci-") as directory,
        base.isolated_scan_services() as services,
    ):
        primary, foreign = (
            base._seed(services, suffix="SSO-A"),
            base._seed(services, suffix="SSO-B"),
        )
        cert, key = _certificates(Path(directory))
        api_port, web_port = base._free_port(), base._free_port()
        api_url, web_url = (
            f"http://127.0.0.1:{api_port}",
            f"http://127.0.0.1:{web_port}",
        )
        with (
            _https_server(
                _provider_handler(state, services.sessions), cert, key
            ) as provider,
            _https_server(_front_handler(web_url, state), cert, key) as front,
        ):
            state["origin"] = f"https://127.0.0.1:{provider.server_port}"
            state["issuer"] = state["origin"] + "/application/o/vulnweave/"
            origin = f"https://localhost:{front.server_port}"
            state["redirect"] = origin + "/api/auth/callback/authentik"
            with services.sessions() as session, session.begin():
                project_a = session.get(Project, primary["project_id"])
                project_b = session.get(Project, foreign["project_id"])
                if project_a is None or project_b is None:
                    raise RuntimeError(
                        "Isolated OIDC project fixtures are unavailable."
                    )
                org_a = project_a.organisation_id
                org_b = project_b.organisation_id
                for choice, (subject, _, local_role) in _FIXTURE_ROLES.items():
                    user = provision_identity(
                        session,
                        issuer=state["issuer"],
                        subject=subject,
                        organisation_id=org_b if choice == "B" else org_a,
                        role=local_role,
                    )
                    if choice == "A":
                        state["user_a"] = user.id
                    if choice == "support":
                        state["support_grant"] = (org_a, user.id, project_a.id)
                        session.add(
                            ProjectMembership(
                                organisation_id=org_a,
                                user_id=user.id,
                                project_id=project_a.id,
                            )
                        )
            api_env = os.environ.copy()
            api_env.update(
                {
                    "REPOCHECK_ENV": "production",
                    "REPOCHECK_OIDC_ENABLED": "true",
                    "REPOCHECK_PUBLIC_ORIGIN": origin,
                    "REPOCHECK_OIDC_ISSUER": state["issuer"],
                    "REPOCHECK_OIDC_CLIENT_ID": "fixture-client",
                    "REPOCHECK_OIDC_CLIENT_SECRET": state["secret"],
                    "REPOCHECK_OIDC_CA_BUNDLE": str(cert),
                }
            )
            web_env = os.environ.copy()
            web_env.update(
                {
                    "REPOCHECK_API_BASE_URL": api_url,
                    "REPOCHECK_WEB_AUTH_MODE": "oidc",
                    "REPOCHECK_WEB_ALLOW_DEV_AUTH": "false",
                    "REPOCHECK_PUBLIC_ORIGIN": origin,
                    "REPOCHECK_OIDC_ISSUER": state["issuer"],
                }
            )
            with base._process(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
                    "repocheck_api.main:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(api_port),
                    "--no-access-log",
                ],
                env=api_env,
                name="oidc-api",
            ) as (api_process, api_log):
                base._wait_http(api_url + "/readyz", api_process, api_log)
                with base._process(
                    [
                        npm,
                        "run",
                        "start",
                        "-w",
                        "@repocheck/web",
                        "--",
                        "--hostname",
                        "127.0.0.1",
                        "--port",
                        str(web_port),
                    ],
                    env=web_env,
                    name="oidc-web",
                ) as (web_process, web_log):
                    base._wait_http(web_url + "/healthz", web_process, web_log)
                    browser_env = os.environ.copy()
                    browser_env.update(
                        {
                            "REPOCHECK_SSO_ORIGIN": origin,
                            "REPOCHECK_SSO_PROVIDER": state["origin"],
                            "REPOCHECK_SSO_CONTROL": state["control"],
                            "REPOCHECK_SSO_ORG_A": primary["organisation_name"],
                            "REPOCHECK_SSO_ORG_B": foreign["organisation_name"],
                            "REPOCHECK_SSO_PROJECT_A": primary["project_id"],
                            "REPOCHECK_SSO_PROJECT_B": foreign["project_id"],
                            "REPOCHECK_SSO_SCAN_A": primary["scan_id"],
                            "REPOCHECK_SSO_FINDING_A": primary["finding_id"],
                            "REPOCHECK_SSO_EVIDENCE_A": primary["evidence_id"],
                        }
                    )
                    subprocess.run(  # noqa: S603 — fixed reviewed browser entrypoint
                        [node, "apps/web/tests/oidc-browser.mjs"],
                        cwd=base.ROOT,
                        env=native_browser_environment(browser_env),
                        check=True,
                    )
                    read_native_browser_checks("oidc")
                    for log in (api_log, web_log):
                        content = log.read_text(encoding="utf-8", errors="replace")
                        if any(
                            value in content
                            for value in [
                                state["secret"],
                                state["control"],
                                *state["private_values"],
                            ]
                        ):
                            raise RuntimeError(
                                "OIDC fixture detected sensitive material in service logs"
                            )
            with services.sessions() as session:
                if (
                    session.scalar(
                        select(BrowserSession).where(
                            BrowserSession.revoked_at.is_not(None)
                        )
                    )
                    is None
                ):
                    raise RuntimeError("SSO fixture did not prove persisted revocation")
            if state["exchanges"] < 4:
                raise RuntimeError("SSO fixture did not complete signed code exchanges")
    if base.native_requested():
        base._require_context(require_actions=True)
    print(
        "Isolated TLS/RS256/PKCE SSO browser proof passed: real scoped data, cookie isolation, CSRF, revocation and disabled-user denial. Live Authentik acceptance remains separate.",
        flush=True,
    )


def main() -> None:
    _require_oidc_context()
    with native_step("oidc"):
        _oidc_main()


if __name__ == "__main__":
    main()
