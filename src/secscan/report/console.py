from __future__ import annotations

from rich.console import Console
from rich.table import Table

from secscan.models import ScanReport, Severity

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.INFO: "cyan",
    Severity.LOW: "yellow",
    Severity.MEDIUM: "dark_orange",
    Severity.HIGH: "bold red",
}


def render_console(report: ScanReport, console: Console | None = None) -> None:
    """Print the scan report as Rich tables."""
    console = console or Console()
    console.print(f"[bold]SecScan report[/bold] for [bold]{report.target.host}[/bold]")
    if report.duration_seconds is not None:
        console.print(
            f"Scanned {len(report.ports)} port(s) in {report.duration_seconds:.2f}s"
        )

    _print_ports(report, console)
    _print_findings(report, console)
    _print_summary(report, console)


def _print_ports(report: ScanReport, console: Console) -> None:
    open_ports = report.open_ports
    if not open_ports:
        console.print("[dim]No open ports found.[/dim]")
        return
    table = Table(title="Open ports", title_justify="left", header_style="bold")
    table.add_column("Port", justify="right")
    table.add_column("Service")
    table.add_column("Banner", overflow="fold")
    for result in open_ports:
        table.add_row(
            str(result.port),
            result.service or "-",
            (result.banner or "").strip() or "-",
        )
    console.print(table)


def _print_findings(report: ScanReport, console: Console) -> None:
    if not report.findings:
        console.print("[green]No findings.[/green]")
        return
    table = Table(title="Findings", title_justify="left", header_style="bold")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Finding", overflow="fold")
    ordered = sorted(report.findings, key=lambda f: f.severity, reverse=True)
    for finding in ordered:
        style = _SEVERITY_STYLE.get(finding.severity, "white")
        table.add_row(
            f"[{style}]{finding.severity}[/{style}]",
            finding.category,
            f"{finding.title}: {finding.detail}",
        )
    console.print(table)


def _print_summary(report: ScanReport, console: Console) -> None:
    counts = report.severity_counts()
    parts = [f"{level}={counts[level]}" for level in reversed(Severity)]
    console.print("Summary: " + "  ".join(parts))
