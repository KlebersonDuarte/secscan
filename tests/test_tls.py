from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from secscan.checks.tls import analyze_certificate, certificate_from_der, run_tls_checks

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def make_certificate(
    *,
    common_name: str = "localhost",
    dns_names: tuple[str, ...] = ("localhost",),
    not_after: datetime | None = None,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA")])
    not_after = not_after or datetime.now(UTC) + timedelta(days=90)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_after - timedelta(days=365))
        .not_valid_after(not_after)
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256()), key


def der_of(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def titles(findings) -> set[str]:
    return {finding.title for finding in findings}


def test_certificate_from_der_matches_getpeercert_shape():
    cert, _ = make_certificate(
        common_name="example.com",
        dns_names=("example.com", "www.example.com"),
        not_after=datetime(2027, 3, 4, 5, 6, 7, tzinfo=UTC),
    )

    parsed = certificate_from_der(der_of(cert))

    assert parsed["notAfter"] == "Mar 04 05:06:07 2027 GMT"
    assert parsed["subject"] == ((("commonName", "example.com"),),)
    assert parsed["issuer"] == ((("organizationName", "Test CA"),),)
    assert parsed["subjectAltName"] == (("DNS", "example.com"), ("DNS", "www.example.com"))


def test_certificate_without_san_has_empty_alt_names():
    cert, _ = make_certificate(dns_names=())

    assert certificate_from_der(der_of(cert))["subjectAltName"] == ()


def test_expired_certificate_is_high_severity():
    cert, _ = make_certificate(not_after=NOW - timedelta(days=3))

    findings = analyze_certificate(
        "localhost", certificate_from_der(der_of(cert)), "TLSv1.3", now=NOW
    )

    assert "TLS certificate expired" in titles(findings)


def test_certificate_expiring_soon_is_reported():
    cert, _ = make_certificate(not_after=NOW + timedelta(days=5, hours=1))

    findings = analyze_certificate(
        "localhost", certificate_from_der(der_of(cert)), "TLSv1.3", now=NOW
    )

    assert "TLS certificate expiring soon" in titles(findings)


def test_hostname_mismatch_and_wildcard_rules():
    cert, _ = make_certificate(common_name="*.example.com", dns_names=("*.example.com",))
    parsed = certificate_from_der(der_of(cert))

    assert "TLS hostname mismatch" not in titles(
        analyze_certificate("api.example.com", parsed, None)
    )
    assert "TLS hostname mismatch" in titles(analyze_certificate("a.b.example.com", parsed, None))
    assert "TLS hostname mismatch" in titles(analyze_certificate("example.org", parsed, None))


def test_weak_protocol_is_reported():
    cert, _ = make_certificate()

    findings = analyze_certificate("localhost", certificate_from_der(der_of(cert)), "TLSv1.1")

    assert "Weak TLS protocol" in titles(findings)


@pytest.fixture
async def tls_server(tmp_path):
    cert, key = make_certificate(common_name="other.test", dns_names=("other.test",))
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    await server.wait_closed()


async def test_run_tls_checks_reads_an_untrusted_certificate(tls_server):
    findings = await run_tls_checks("127.0.0.1", tls_server, timeout=5)

    found = titles(findings)
    assert "TLS certificate unavailable" not in found
    assert "TLS certificate validity" in found
    assert "TLS hostname mismatch" in found
