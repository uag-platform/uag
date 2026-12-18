"""SPIFFE / SPIRE X.509 SVID identity parsing and trust-policy verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
from pathlib import Path
import threading
from typing import Any, Mapping
from urllib.parse import unquote, urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from uag.core.models import utc_now
from uag.services.tls_asgi import extract_peer_cert_pem_from_scope


@dataclass(frozen=True)
class SpiffeIdentity:
    """Validated SPIFFE ID parsed into trust domain and workload path."""

    spiffe_id: str
    trust_domain: str
    workload_path: str


def parse_spiffe_id(uri: str) -> SpiffeIdentity:
    """Validate and parse a SPIFFE URI (spiffe://<trust-domain>/<path>)."""
    if not isinstance(uri, str) or not uri.startswith("spiffe://"):
        raise ValueError(f"Invalid SPIFFE URI: '{uri}'")
    parsed = urlparse(uri)
    if parsed.scheme != "spiffe" or not parsed.netloc:
        raise ValueError(f"SPIFFE URI missing trust domain: '{uri}'")
    if parsed.params or parsed.query or parsed.fragment or "@" in parsed.netloc:
        raise ValueError(f"SPIFFE URI contains disallowed components: '{uri}'")
    trust_domain = parsed.netloc.lower()
    if ":" in trust_domain or any(c.isspace() for c in trust_domain):
        raise ValueError(f"Invalid SPIFFE trust domain: '{trust_domain}'")
    path = parsed.path or ""
    if not path or path == "/" or "//" in path:
        raise ValueError(f"SPIFFE URI missing valid workload path: '{uri}'")
    segments = [seg for seg in path.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise ValueError(f"SPIFFE URI contains relative path segment: '{uri}'")
    canonical = f"spiffe://{trust_domain}/{'/'.join(segments)}"
    return SpiffeIdentity(
        spiffe_id=canonical,
        trust_domain=trust_domain,
        workload_path="/" + "/".join(segments),
    )


def _load_x509_cert(cert_pem: str | bytes) -> x509.Certificate:
    raw = cert_pem.encode("utf-8") if isinstance(cert_pem, str) else cert_pem
    return x509.load_pem_x509_certificate(raw)


def _load_x509_certs(bundle_pem: str | bytes) -> list[x509.Certificate]:
    raw = bundle_pem.encode("utf-8") if isinstance(bundle_pem, str) else bundle_pem
    certs = x509.load_pem_x509_certificates(raw)
    if not certs:
        raise ValueError("PEM trust bundle contains no X.509 certificates.")
    return certs


class SpiffeBundleWatcher:
    """Thread-safe mtime-cached file watcher for rotating SPIRE X.509 trust bundles."""

    def __init__(self, bundle_path: Path | str) -> None:
        self._path = Path(bundle_path)
        self._lock = threading.Lock()
        self._cached_mtime_ns: int | None = None
        self._cached_pem: str | None = None

    @property
    def bundle_path(self) -> Path:
        return self._path

    def get_bundle_pem(self) -> str | None:
        with self._lock:
            if not self._path.exists():
                return self._cached_pem
            mtime_ns = self._path.stat().st_mtime_ns
            if self._cached_mtime_ns != mtime_ns or self._cached_pem is None:
                self._cached_pem = self._path.read_text(encoding="utf-8")
                self._cached_mtime_ns = mtime_ns
            return self._cached_pem


def extract_spiffe_id_from_cert_pem(cert_pem: str | bytes) -> SpiffeIdentity:
    """Extract and validate the single SPIFFE URI SAN from an X.509 SVID PEM certificate."""
    cert = _load_x509_cert(cert_pem)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("X.509 certificate has no SubjectAlternativeName extension.") from exc

    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    spiffe_uris = [u for u in uris if isinstance(u, str) and u.startswith("spiffe://")]
    if len(spiffe_uris) != 1:
        raise ValueError(
            f"X.509 SVID must contain exactly one spiffe:// URI SAN (found {len(spiffe_uris)})."
        )
    return parse_spiffe_id(spiffe_uris[0])


def parse_xfcc_spiffe_id(xfcc_header: str) -> SpiffeIdentity | None:
    """Extract the first valid SPIFFE URI from an Envoy X-Forwarded-Client-Cert header."""
    if not xfcc_header:
        return None
    for part in xfcc_header.replace(";", ",").split(","):
        token = part.strip()
        if token.upper().startswith("URI="):
            raw_uri = token[4:].strip().strip('"')
            if raw_uri.startswith("spiffe://"):
                return parse_spiffe_id(raw_uri)
    return None


def extract_client_cert_pem_from_xfcc(xfcc_header: str) -> str | None:
    """Extract and URL-decode the Cert=... PEM field from an Envoy XFCC header."""
    if not xfcc_header:
        return None
    for part in xfcc_header.replace(";", ",").split(","):
        token = part.strip()
        if token.upper().startswith("CERT="):
            raw_cert = token[5:].strip().strip('"')
            if not raw_cert:
                return None
            decoded = unquote(raw_cert)
            if "BEGIN CERTIFICATE" in decoded:
                return decoded
            return raw_cert
    return None


def _verify_cert_signed_by_ca(leaf: x509.Certificate, ca_cert: x509.Certificate) -> None:
    ca_pub = ca_cert.public_key()
    if isinstance(ca_pub, ed25519.Ed25519PublicKey):
        ca_pub.verify(leaf.signature, leaf.tbs_certificate_bytes)
        return
    hash_alg = leaf.signature_hash_algorithm
    if hash_alg is None:
        raise ValueError("Leaf certificate missing signature hash algorithm.")
    if isinstance(ca_pub, rsa.RSAPublicKey):
        ca_pub.verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), hash_alg)
        return
    if isinstance(ca_pub, ec.EllipticCurvePublicKey):
        ca_pub.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(hash_alg))
        return
    raise ValueError(f"Unsupported CA public key type: {type(ca_pub).__name__}")


@dataclass(frozen=True)
class SpiffeTrustPolicy:
    """Trust policy enforcing SPIFFE trust domain, allowlisted workload IDs, and CA signature."""

    trust_domain: str
    allowed_spiffe_ids: frozenset[str] = frozenset()
    ca_cert_pem: str | None = None
    require_direct_tls: bool = False
    trusted_proxy_cidrs: tuple[str, ...] = ()
    allow_any_proxy_headers: bool = False
    ca_bundle_watcher: SpiffeBundleWatcher | None = field(
        default=None, compare=False, hash=False, repr=False
    )

    def _active_ca_bundle_pem(self) -> str | None:
        if self.ca_bundle_watcher is not None:
            watched = self.ca_bundle_watcher.get_bundle_pem()
            if watched is not None:
                return watched
        return self.ca_cert_pem

    def verify_spiffe_id(self, identity: SpiffeIdentity) -> tuple[bool, str]:
        """Validate a parsed SpiffeIdentity against trust_domain and allowed_spiffe_ids."""
        expected_domain = self.trust_domain.lower()
        if identity.trust_domain != expected_domain:
            return (
                False,
                f"SPIFFE trust domain '{identity.trust_domain}' does not match '{expected_domain}'.",
            )
        if self.allowed_spiffe_ids and identity.spiffe_id not in self.allowed_spiffe_ids:
            return (
                False,
                f"SPIFFE ID '{identity.spiffe_id}' is not in allowed_spiffe_ids.",
            )
        return (True, "ok")

    def verify_svid_pem(
        self, cert_pem: str | bytes, *, now: datetime | None = None
    ) -> tuple[bool, SpiffeIdentity | None, str]:
        try:
            cert = _load_x509_cert(cert_pem)
            identity = extract_spiffe_id_from_cert_pem(cert_pem)
        except Exception as exc:
            return (False, None, f"Invalid X.509 SVID: {exc}")

        current = now or utc_now()
        if current < cert.not_valid_before_utc or current > cert.not_valid_after_utc:
            return (False, identity, "X.509 SVID is outside its validity window.")

        active_bundle = self._active_ca_bundle_pem()
        if active_bundle is not None:
            try:
                ca_certs = _load_x509_certs(active_bundle)
            except Exception as exc:
                return (False, identity, f"Invalid SPIFFE CA trust bundle: {exc}")
            last_err: Exception | None = None
            verified_ca = False
            for ca_cert in ca_certs:
                try:
                    _verify_cert_signed_by_ca(cert, ca_cert)
                    verified_ca = True
                    break
                except Exception as exc:
                    last_err = exc
            if not verified_ca:
                return (
                    False,
                    identity,
                    f"X.509 SVID CA signature verification failed: {last_err}",
                )

        id_ok, id_msg = self.verify_spiffe_id(identity)
        if not id_ok:
            return (False, identity, id_msg)

        return (True, identity, "ok")

    def authenticate_headers(
        self,
        *,
        xfcc_header: str | None = None,
        client_cert_pem_header: str | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, SpiffeIdentity | None, str]:
        """Authenticate an inbound request using X-Client-Cert PEM or Envoy XFCC headers."""
        if client_cert_pem_header:
            cert_pem = unquote(client_cert_pem_header.strip())
            return self.verify_svid_pem(cert_pem, now=now)

        if xfcc_header:
            cert_from_xfcc = extract_client_cert_pem_from_xfcc(xfcc_header)
            if cert_from_xfcc is not None:
                return self.verify_svid_pem(cert_from_xfcc, now=now)
            if self._active_ca_bundle_pem() is not None:
                return (
                    False,
                    None,
                    "X-Forwarded-Client-Cert missing Cert PEM while SPIFFE CA verification is required.",
                )
            try:
                identity = parse_xfcc_spiffe_id(xfcc_header)
            except ValueError as exc:
                return (False, None, f"Invalid SPIFFE URI in XFCC header: {exc}")
            if identity is None:
                return (False, None, "X-Forwarded-Client-Cert missing valid spiffe:// URI.")
            id_ok, id_msg = self.verify_spiffe_id(identity)
            if not id_ok:
                return (False, identity, id_msg)
            return (True, identity, "ok")

        return (False, None, "Missing SPIFFE client identity header.")

    def authenticate_request(
        self,
        scope: Mapping[str, Any],
        *,
        xfcc_header: str | None = None,
        client_cert_pem_header: str | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, SpiffeIdentity | None, str]:
        """Authenticate inbound ASGI request via direct mTLS peer cert first, then trusted proxy headers."""
        peer_pem = extract_peer_cert_pem_from_scope(scope)
        if peer_pem is not None:
            return self.verify_svid_pem(peer_pem, now=now)

        if self.require_direct_tls:
            return (
                False,
                None,
                "Direct ASGI TLS client certificate is required (header-based SPIFFE auth disabled).",
            )

        if self.trusted_proxy_cidrs:
            client = scope.get("client")
            client_host = client[0] if isinstance(client, (tuple, list)) and client else None
            try:
                addr = ipaddress.ip_address(str(client_host))
                allowed = any(
                    addr in ipaddress.ip_network(cidr, strict=False)
                    for cidr in self.trusted_proxy_cidrs
                )
            except ValueError:
                allowed = False
            if not allowed:
                return (
                    False,
                    None,
                    f"SPIFFE proxy headers rejected from untrusted source IP '{client_host}'.",
                )
        elif not self.allow_any_proxy_headers:
            return (
                False,
                None,
                "SPIFFE header-based authentication requires explicit trusted_proxy_cidrs or direct ASGI TLS mTLS.",
            )

        return self.authenticate_headers(
            xfcc_header=xfcc_header,
            client_cert_pem_header=client_cert_pem_header,
            now=now,
        )
