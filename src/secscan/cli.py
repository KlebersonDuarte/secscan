from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console

from secscan import __version__
from secscan.models import Target
from secscan.report.console import render_console
from secscan.report.html import write_html
from secscan.report.json import write_json
from secscan.runner import run_scan
from secscan.scanner.ports import parse_port_spec

app = typer.Typer(
    add_completion=False,
    help="Defensive security auditing for hosts you own or are authorized to test.",
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"secscan {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """SecScan command-line interface."""


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Hostname or IP address to scan.")],
    ports: Annotated[
        str, typer.Option("--ports", "-p", help="Port spec: 1-1024, top100 or 22,80,443.")
    ] = "top100",
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Per-connection timeout in seconds.")
    ] = 2.0,
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Maximum concurrent connections.")
    ] = 200,
    json_out: Annotated[
        str | None, typer.Option("--json", help="Write a JSON report to this path.")
    ] = None,
    html_out: Annotated[
        str | None, typer.Option("--html", help="Write an HTML report to this path.")
    ] = None,
    no_http: Annotated[bool, typer.Option("--no-http", help="Skip HTTP checks.")] = False,
    no_tls: Annotated[bool, typer.Option("--no-tls", help="Skip TLS checks.")] = False,
) -> None:
    """Scan TARGET for open ports and common misconfigurations."""
    try:
        port_list = parse_port_spec(ports)
    except ValueError as exc:
        console.print(f"[red]Invalid --ports value:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    scan_target = Target(
        host=target,
        ports=port_list,
        timeout=timeout,
        concurrency=concurrency,
    )

    with console.status(f"Scanning {target} ({len(port_list)} ports)..."):
        report = asyncio.run(run_scan(scan_target, http=not no_http, tls=not no_tls))

    render_console(report, console)

    if json_out:
        write_json(report, json_out)
        console.print(f"[green]JSON report written to[/green] {json_out}")
    if html_out:
        write_html(report, html_out)
        console.print(f"[green]HTML report written to[/green] {html_out}")


if __name__ == "__main__":
    app()
