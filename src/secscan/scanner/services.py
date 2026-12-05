from __future__ import annotations

# Common port to service mapping. Not exhaustive; covers the ports a host
# audit most often cares about.
PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Substrings found in service banners, mapped to a canonical service name.
# Used when a port has no well-known mapping but the banner is revealing.
_BANNER_HINTS: tuple[tuple[str, str], ...] = (
    ("ssh", "ssh"),
    ("http", "http"),
    ("ftp", "ftp"),
    ("smtp", "smtp"),
    ("imap", "imap"),
    ("pop3", "pop3"),
    ("mysql", "mysql"),
    ("postgres", "postgresql"),
    ("redis", "redis"),
    ("mongodb", "mongodb"),
)


def service_for_port(port: int) -> str | None:
    return PORT_SERVICES.get(port)


def identify_service(port: int, banner: str | None) -> str | None:
    """Resolve a service name from the port map, falling back to banner hints."""
    known = service_for_port(port)
    if known:
        return known
    if not banner:
        return None
    lowered = banner.lower()
    for needle, name in _BANNER_HINTS:
        if needle in lowered:
            return name
    return None
