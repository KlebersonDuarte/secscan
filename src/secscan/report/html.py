from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from secscan.models import ScanReport
from secscan.report.json import report_to_dict

_env = Environment(
    loader=PackageLoader("secscan.report", "templates"),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_html(report: ScanReport) -> str:
    """Render the scan report as a self-contained HTML document."""
    template = _env.get_template("report.html.j2")
    return template.render(**report_to_dict(report))


def write_html(report: ScanReport, path: str | Path) -> None:
    Path(path).write_text(render_html(report), encoding="utf-8")
