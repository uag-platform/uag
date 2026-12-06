"""ASGI 3.0 TLS peer-certificate extraction and custom Uvicorn HTTP/1.1 protocol."""

from __future__ import annotations

import asyncio
import ssl
from typing import Any, Callable, Mapping

from uvicorn.protocols.http.h11_impl import H11Protocol


def extract_peer_cert_pem_from_scope(scope: Mapping[str, Any]) -> str | None:
    """Extract leaf client PEM certificate from ASGI 3.0 extensions['tls'], if present."""
    extensions = scope.get("extensions")
    if not isinstance(extensions, Mapping):
        return None
    tls_ext = extensions.get("tls")
    if not isinstance(tls_ext, Mapping):
        return None

    chain = tls_ext.get("client_cert_chain")
    if isinstance(chain, (list, tuple)) and chain:
        leaf = chain[0]
        if isinstance(leaf, bytes):
            leaf = leaf.decode("ascii", errors="strict")
        if isinstance(leaf, str) and "BEGIN CERTIFICATE" in leaf:
            return leaf

    direct_pem = tls_ext.get("client_cert_pem")
    if isinstance(direct_pem, bytes):
        direct_pem = direct_pem.decode("ascii", errors="strict")
    if isinstance(direct_pem, str) and "BEGIN CERTIFICATE" in direct_pem:
        return direct_pem

    return None


class TlsPeerCertH11Protocol(H11Protocol):
    """Uvicorn H11Protocol that injects mTLS peer certificate into ASGI scope['extensions']['tls']."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._base_app: Callable[..., Any] = self.app

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_obj = transport.get_extra_info("ssl_object")
        tls_ext: dict[str, Any] | None = None
        if ssl_obj is not None:
            der = ssl_obj.getpeercert(binary_form=True)
            if der:
                pem = ssl.DER_cert_to_PEM_cert(der)
                tls_ext = {
                    "client_cert_chain": [pem],
                    "tls_version": ssl_obj.version(),
                    "cipher_suite": ssl_obj.cipher(),
                }

        base_app = self._base_app
        if tls_ext is None:
            self.app = base_app
            return

        async def _tls_scoped_app(
            scope: dict[str, Any], receive: Any, send: Any
        ) -> Any:
            scoped = dict(scope)
            extensions = dict(scoped.get("extensions") or {})
            extensions["tls"] = dict(tls_ext)
            scoped["extensions"] = extensions
            return await base_app(scoped, receive, send)

        self.app = _tls_scoped_app
