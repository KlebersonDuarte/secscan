from __future__ import annotations

import asyncio
import contextlib

from secscan.models import PortResult
from secscan.scanner.services import identify_service

# Curated set used by the "top100" shorthand: the ports most worth probing on
# a general-purpose host.
TOP_100_PORTS: tuple[int, ...] = (
    7,
    20,
    21,
    22,
    23,
    25,
    26,
    37,
    53,
    79,
    80,
    81,
    88,
    106,
    110,
    111,
    113,
    119,
    135,
    139,
    143,
    144,
    179,
    199,
    389,
    427,
    443,
    444,
    445,
    465,
    513,
    514,
    515,
    543,
    544,
    548,
    554,
    587,
    631,
    646,
    873,
    990,
    993,
    995,
    1025,
    1026,
    1027,
    1028,
    1029,
    1110,
    1433,
    1521,
    1723,
    1755,
    1900,
    2000,
    2001,
    2049,
    2121,
    2717,
    3000,
    3128,
    3306,
    3389,
    3986,
    4899,
    5000,
    5009,
    5051,
    5060,
    5101,
    5190,
    5357,
    5432,
    5631,
    5666,
    5800,
    5900,
    6000,
    6001,
    6379,
    6646,
    7070,
    8000,
    8008,
    8009,
    8080,
    8081,
    8443,
    8888,
    9100,
    9200,
    9999,
    10000,
    11211,
    27017,
    32768,
    49152,
    49157,
)

_MAX_BANNER_BYTES = 256


def parse_port_spec(spec: str) -> list[int]:
    """Parse a port specification into a sorted list of unique ports.

    Accepts ``top100``, a range like ``1-1024`` and comma-separated values or
    ranges like ``22,80,443`` or ``80,443,8000-8100``.
    """
    spec = spec.strip().lower()
    if not spec:
        raise ValueError("empty port specification")
    if spec == "top100":
        return sorted(set(TOP_100_PORTS))

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, _, end_s = part.partition("-")
            start, end = _port(start_s), _port(end_s)
            if start > end:
                raise ValueError(f"invalid range: {part!r}")
            ports.update(range(start, end + 1))
        else:
            ports.add(_port(part))
    if not ports:
        raise ValueError(f"no ports parsed from {spec!r}")
    return sorted(ports)


def _port(value: str) -> int:
    try:
        port = int(value.strip())
    except ValueError as exc:
        raise ValueError(f"invalid port: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range (1-65535): {port}")
    return port


async def _grab_banner(reader: asyncio.StreamReader, timeout: float) -> str | None:
    try:
        data = await asyncio.wait_for(reader.read(_MAX_BANNER_BYTES), timeout=timeout)
    except (TimeoutError, OSError):
        return None
    if not data:
        return None
    return data.decode("utf-8", errors="replace").strip() or None


async def probe_port(host: str, port: int, timeout: float) -> PortResult:
    """Attempt a TCP connect to one port and, if open, grab a short banner."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (TimeoutError, OSError):
        return PortResult(port=port, is_open=False)

    banner = await _grab_banner(reader, timeout=min(timeout, 1.5))
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()

    service = identify_service(port, banner)
    return PortResult(port=port, is_open=True, service=service, banner=banner)


async def scan_ports(
    host: str,
    ports: list[int],
    timeout: float = 2.0,
    concurrency: int = 200,
) -> list[PortResult]:
    """Scan ``ports`` on ``host`` concurrently, bounded by a semaphore."""
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _guarded(port: int) -> PortResult:
        async with semaphore:
            return await probe_port(host, port, timeout)

    results = await asyncio.gather(*(_guarded(p) for p in ports))
    return sorted(results, key=lambda r: r.port)
