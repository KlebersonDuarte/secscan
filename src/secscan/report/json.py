from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from secscan.models import ScanReport


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    """Convert a scan report into a JSON-serializable dictionary."""
    counts = {str(level): count for level, count in report.severity_counts().items()}
    return {
        "target": {
            "host": report.target.host,
            "ports": report.target.ports,
            "timeout": report.target.timeout,
            "concurrency": report.target.concurrency,
        },
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat() if report.finished_at else None,
        "duration_seconds": report.duration_seconds,
        "summary": {
            "open_ports": len(report.open_ports),
            "scanned_ports": len(report.ports),
            "findings": len(report.findings),
            "highest_severity": str(report.highest_severity),
            "severity_counts": counts,
        },
        "ports": [
            {
                "port": p.port,
                "open": p.is_open,
                "service": p.service,
                "banner": p.banner,
            }
            for p in report.ports
            if p.is_open
        ],
        "findings": [
            {
                "title": f.title,
                "severity": str(f.severity),
                "category": f.category,
                "detail": f.detail,
                "target": f.target,
            }
            for f in sorted(report.findings, key=lambda f: f.severity, reverse=True)
        ],
    }


def render_json(report: ScanReport) -> str:
    return json.dumps(report_to_dict(report), indent=2)


def write_json(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(render_json(report) + "\n", encoding="utf-8")
