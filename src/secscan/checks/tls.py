from __future__ import annotations

import asyncio
import contextlib
import ssl
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

from secscan.models import Finding, Severity

# Protocols below this are considered weak.
_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


def _parse_cert_datetime(value: str) -> datetime:
    # OpenSSL format, e.g. "Jun  1 12:00:00 2026 GMT".
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)


def _flatten_name(entries: Any) -> dict[str, str]:
    name: dict[str, str] = {}
    for rdn in entries or ():
        for key, value in rdn:
            name[key] = value
    return name


def certificate_from_der(der: bytes) -> dict[str, Any]:
    """Decode a DER certificate into the dict shape returned by ``SSLSocket.getpeercert()``.

    The scan connects without verification so it can also report on broken certificates,
    and in that mode the standard library only exposes the raw DER bytes.
    """
    cert = x509.load_der_x509_certificate(der)

    def name_entries(name: x509.Name, oid: x509.ObjectIdentifier, key: str) -> tuple:
        return tuple(((key, str(attr.value)),) for attr in name.get_attributes_for_oid(oid))

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        alt_names = tuple(("DNS", name) for name in san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        alt_names = ()

    return {
        "notAfter": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
        "subject": name_entries(cert.subject, NameOID.COMMON_NAME, "commonName"),
        "issuer": name_entries(cert.issuer, NameOID.ORGANIZATION_NAME, "organizationName"),
        "subjectAltName": alt_names,
    }


def analyze_certificate(
    host: str,
    cert: dict[str, Any],
    protocol: str | None,
    *,
    now: datetime | None = None,
) -> list[Finding]:
    """Evaluate a parsed peer certificate dict and negotiated protocol."""
    now = now or datetime.now(UTC)
    findings: list[Finding] = []

    not_after = cert.get("notAfter")
    if not_after:
        expiry = _parse_cert_datetime(not_after)
        days_left = (expiry - now).days
        if days_left < 0:
            findings.append(
                Finding(
                    title="TLS certificate expired",
                    severity=Severity.HIGH,
                    detail=f"Certificate for {host} expired {abs(days_left)} day(s) ago.",
                    category="tls",
                )
            )
        elif days_left < 15:
            findings.append(
                Finding(
                    title="TLS certificate expiring soon",
                    severity=Severity.MEDIUM,
                    detail=f"Certificate for {host} expires in {days_left} day(s).",
                    category="tls",
                )
            )
        else:
            findings.append(
                Finding(
                    title="TLS certificate validity",
                    severity=Severity.INFO,
                    detail=f"Certificate for {host} valid for {days_left} more day(s).",
                    category="tls",
                )
            )

    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    if issuer.get("organizationName"):
        findings.append(
            Finding(
                title="TLS certificate issuer",
                severity=Severity.INFO,
                detail=f"Issued by {issuer['organizationName']}.",
                category="tls",
            )
        )

    if not _hostname_matches(host, cert, subject):
        findings.append(
            Finding(
                title="TLS hostname mismatch",
                severity=Severity.HIGH,
                detail=f"Certificate does not match hostname {host!r}.",
                category="tls",
            )
        )

    if protocol and protocol in _WEAK_PROTOCOLS:
        findings.append(
            Finding(
                title="Weak TLS protocol",
                severity=Severity.HIGH,
                detail=f"{host} negotiated {protocol}; TLS 1.2+ is recommended.",
                category="tls",
            )
        )

    return findings


def _hostname_matches(host: str, cert: dict[str, Any], subject: dict[str, str]) -> bool:
    names = {value for key, value in cert.get("subjectAltName", ()) if key.lower() == "dns"}
    common_name = subject.get("commonName")
    if common_name:
        names.add(common_name)
    if not names:
        # Nothing to match against; do not raise a false positive.
        return True
    return any(_name_matches(host, name) for name in names)


def _name_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return host == pattern


async def run_tls_checks(host: str, port: int, timeout: float = 5.0) -> list[Finding]:
    """Open a TLS connection, read the peer certificate, and evaluate it."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context, server_hostname=host),
            timeout=timeout,
        )
    except (TimeoutError, OSError, ssl.SSLError):
        return []

    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            return []
        der = ssl_object.getpeercert(binary_form=True)
        protocol = ssl_object.version()
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    cert: dict[str, Any] = {}
    if der:
        with contextlib.suppress(ValueError):
            cert = certificate_from_der(der)
    if not cert:
        return [
            Finding(
                title="TLS certificate unavailable",
                severity=Severity.INFO,
                detail=f"Could not read a certificate from {host}:{port}.",
                category="tls",
            )
        ]
    return analyze_certificate(host, cert, protocol)
