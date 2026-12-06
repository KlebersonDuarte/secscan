from __future__ import annotations

import httpx
import pytest

from secscan.checks.http import (
    analyze_response,
    check_https_redirect,
    evaluate_cookie,
    parse_cookies,
    run_http_checks,
)
from secscan.models import Severity


def _response(headers: dict[str, str], url: str = "http://example.test/") -> httpx.Response:
    return httpx.Response(200, headers=headers, request=httpx.Request("GET", url))


def test_missing_security_headers_flagged():
    findings = analyze_response("http://example.test/", _response({}))
    titles = {f.title for f in findings}
    assert "Missing content-security-policy header" in titles
    assert "Missing strict-transport-security header" in titles
    csp = next(f for f in findings if "content-security-policy" in f.title)
    assert csp.severity is Severity.MEDIUM


def test_present_headers_not_flagged():
    headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=63072000",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "geolocation=()",
    }
    header_findings = [
        f
        for f in analyze_response("http://x.test/", _response(headers))
        if f.category == "http-headers"
    ]
    assert header_findings == []


def test_version_disclosure_detected():
    findings = analyze_response("http://x.test/", _response({"server": "nginx/1.25.3"}))
    disclosures = [f for f in findings if f.title.startswith("Version disclosure")]
    assert len(disclosures) == 1
    assert "nginx/1.25.3" in disclosures[0].detail


def test_server_header_without_version_not_flagged():
    findings = analyze_response("http://x.test/", _response({"server": "cloudflare"}))
    assert not any(f.title.startswith("Version disclosure") for f in findings)


def test_parse_and_evaluate_insecure_cookie():
    cookies = parse_cookies(["sid=abc123; Path=/"])
    assert len(cookies) == 1
    findings = evaluate_cookie("http://x.test/", cookies[0])
    titles = {f.title for f in findings}
    assert "Cookie sid missing Secure flag" in titles
    assert "Cookie sid missing HttpOnly flag" in titles
    assert "Cookie sid missing SameSite attribute" in titles


def test_secure_cookie_has_no_findings():
    cookies = parse_cookies(["sid=abc; Secure; HttpOnly; SameSite=Strict"])
    assert evaluate_cookie("http://x.test/", cookies[0]) == []


def test_https_redirect_missing_flagged():
    finding = check_https_redirect(_response({}, "http://x.test/"))
    assert finding is not None
    assert finding.severity is Severity.MEDIUM


def test_https_redirect_present_ok():
    resp = httpx.Response(
        301,
        headers={"location": "https://x.test/"},
        request=httpx.Request("GET", "http://x.test/"),
    )
    assert check_https_redirect(resp) is None


def test_https_scheme_skips_redirect_check():
    resp = _response({}, "https://x.test/")
    assert check_https_redirect(resp) is None


@pytest.mark.asyncio
async def test_run_http_checks_with_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[("server", "Apache/2.4.58"), ("set-cookie", "sid=1; Path=/")],
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await run_http_checks("example.test", 80, client=client)

    categories = {f.category for f in findings}
    assert "http-headers" in categories
    assert "cookies" in categories
    assert any(f.title.startswith("Version disclosure") for f in findings)


@pytest.mark.asyncio
async def test_run_http_checks_swallows_network_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        assert await run_http_checks("example.test", 80, client=client) == []
