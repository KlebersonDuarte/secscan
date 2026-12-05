from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from secscan.checks.http import run_http_checks
from secscan.checks.tls import run_tls_checks
from secscan.models import PortResult, ScanReport, Target
from secscan.scanner.ports import scan_ports

# Open ports that warrant an HTTP probe even without a well-known mapping.
_HTTP_PORTS = {80, 81, 591, 2080, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 443}
_TLS_PORTS = {443, 465, 563, 636, 853, 993, 995, 8443}


def _is_http_port(result: PortResult) -> bool:
    if result.port in _HTTP_PORTS:
        return True
    return bool(result.service and "http" in result.service)


def _is_tls_port(result: PortResult) -> bool:
    if result.port in _TLS_PORTS:
        return True
    return bool(result.service and result.service.endswith("s") and "http" in result.service)


async def run_scan(
    target: Target,
    *,
    http: bool = True,
    tls: bool = True,
) -> ScanReport:
    """Scan a target's ports, then run HTTP and TLS checks on relevant open ports."""
    report = ScanReport(target=target)
    report.ports = await scan_ports(
        target.host,
        target.ports,
        timeout=target.timeout,
        concurrency=target.concurrency,
    )

    tasks = []
    for result in report.open_ports:
        if http and _is_http_port(result):
            tasks.append(run_http_checks(target.host, result.port))
        if tls and _is_tls_port(result):
            tasks.append(run_tls_checks(target.host, result.port, target.timeout))

    for findings in await asyncio.gather(*tasks):
        for finding in findings:
            report.add(finding)

    report.finished_at = datetime.now(UTC)
    return report
