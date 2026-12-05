from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum


class Severity(IntEnum):
    """Ordered severity levels so findings can be compared and sorted."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name


@dataclass(slots=True)
class Target:
    host: str
    ports: list[int]
    timeout: float = 2.0
    concurrency: int = 200


@dataclass(slots=True)
class PortResult:
    port: int
    is_open: bool
    service: str | None = None
    banner: str | None = None


@dataclass(slots=True)
class Finding:
    title: str
    severity: Severity
    detail: str
    category: str = "general"
    target: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.severity, Severity):
            self.severity = Severity(self.severity)


@dataclass(slots=True)
class ScanReport:
    target: Target
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    ports: list[PortResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.is_open]

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def highest_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(f.severity for f in self.findings)

    def severity_counts(self) -> dict[Severity, int]:
        counts = {level: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def add(self, finding: Finding) -> None:
        if finding.target is None:
            finding.target = self.target.host
        self.findings.append(finding)
