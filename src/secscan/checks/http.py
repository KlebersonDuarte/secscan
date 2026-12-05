from __future__ import annotations

from http.cookies import SimpleCookie

import httpx

from secscan.models import Finding, Severity

# Security headers to check, with the severity assigned when missing.
SECURITY_HEADERS: dict[str, Severity] = {
    "content-security-policy": Severity.MEDIUM,
    "strict-transport-security": Severity.MEDIUM,
    "x-frame-options": Severity.LOW,
    "x-content-type-options": Severity.LOW,
    "referrer-policy": Severity.LOW,
    "permissions-policy": Severity.LOW,
}

_VERSION_DISCLOSURE_HEADERS = ("server", "x-powered-by")


def analyze_response(url: str, response: httpx.Response) -> list[Finding]:
    """Run every HTTP check against a fetched response."""
    headers = {k.lower(): v for k, v in response.headers.items()}
    findings: list[Finding] = []
    findings.extend(_check_security_headers(url, headers))
    findings.extend(_check_version_disclosure(url, headers))
    findings.extend(_check_cookies(url, response))
    return findings


def _check_security_headers(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for header, severity in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append(
                Finding(
                    title=f"Missing {header} header",
                    severity=severity,
                    detail=f"{url} does not set the {header} response header.",
                    category="http-headers",
                )
            )
    return findings


def _check_version_disclosure(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for header in _VERSION_DISCLOSURE_HEADERS:
        value = headers.get(header)
        if value and any(ch.isdigit() for ch in value):
            findings.append(
                Finding(
                    title=f"Version disclosure via {header}",
                    severity=Severity.LOW,
                    detail=f"{url} reveals software version in {header}: {value!r}.",
                    category="http-headers",
                )
            )
    return findings


def parse_cookies(set_cookie_values: list[str]) -> list[SimpleCookie]:
    cookies: list[SimpleCookie] = []
    for raw in set_cookie_values:
        jar: SimpleCookie = SimpleCookie()
        jar.load(raw)
        if jar:
            cookies.append(jar)
    return cookies


def evaluate_cookie(url: str, cookie: SimpleCookie) -> list[Finding]:
    findings: list[Finding] = []
    for name, morsel in cookie.items():
        attrs = {k.lower(): v for k, v in morsel.items()}
        if not morsel["secure"]:
            findings.append(
                Finding(
                    title=f"Cookie {name} missing Secure flag",
                    severity=Severity.MEDIUM,
                    detail=f"{url} sets cookie {name!r} without the Secure attribute.",
                    category="cookies",
                )
            )
        if not morsel["httponly"]:
            findings.append(
                Finding(
                    title=f"Cookie {name} missing HttpOnly flag",
                    severity=Severity.LOW,
                    detail=f"{url} sets cookie {name!r} without the HttpOnly attribute.",
                    category="cookies",
                )
            )
        if not attrs.get("samesite"):
            findings.append(
                Finding(
                    title=f"Cookie {name} missing SameSite attribute",
                    severity=Severity.LOW,
                    detail=f"{url} sets cookie {name!r} without a SameSite attribute.",
                    category="cookies",
                )
            )
    return findings


def _check_cookies(url: str, response: httpx.Response) -> list[Finding]:
    set_cookie_values = response.headers.get_list("set-cookie")
    findings: list[Finding] = []
    for cookie in parse_cookies(set_cookie_values):
        findings.extend(evaluate_cookie(url, cookie))
    return findings


def check_https_redirect(response: httpx.Response) -> Finding | None:
    """Flag an HTTP endpoint that does not redirect to HTTPS."""
    if response.url.scheme != "http":
        return None
    location = response.headers.get("location", "")
    redirects_to_https = (
        response.is_redirect and location.lower().startswith("https://")
    )
    if redirects_to_https:
        return None
    return Finding(
        title="No HTTP to HTTPS redirect",
        severity=Severity.MEDIUM,
        detail=f"{response.url} does not redirect plain HTTP to HTTPS.",
        category="http-transport",
    )


async def run_http_checks(
    host: str,
    port: int,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[Finding]:
    """Fetch an endpoint and return all HTTP findings. Network errors are swallowed."""
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{host}:{port}/"
    owns_client = client is None
    client = client or httpx.AsyncClient(
        verify=False,  # noqa: S501 - auditing hosts with self-signed certs is expected
        timeout=5.0,
        follow_redirects=False,
    )
    try:
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return []
        findings = analyze_response(url, response)
        redirect_finding = check_https_redirect(response)
        if redirect_finding is not None:
            findings.append(redirect_finding)
        return findings
    finally:
        if owns_client:
            await client.aclose()
