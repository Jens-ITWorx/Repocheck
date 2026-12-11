"""Verified TLS for Collector requests and machine route preflight."""

from __future__ import annotations

import ssl
import sys

_SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"


def client_tls_context() -> ssl.SSLContext:
    if sys.platform != "win32":
        return ssl.create_default_context()

    # OpenSSL can prefer a stale cached intermediate from Windows' CA store
    # over a current one supplied by the server. Use the ROOT store for trust
    # anchors and build the chain from the peer's intermediates.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    roots = [
        ssl.DER_cert_to_PEM_cert(certificate)
        for certificate, encoding, trust in ssl.enum_certificates("ROOT")
        if encoding == "x509_asn" and (trust is True or _SERVER_AUTH_OID in trust)
    ]
    if roots:
        context.load_verify_locations(cadata="".join(roots))
    return context
