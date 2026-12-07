# secscan

A small defensive security auditing CLI: it scans a host you own (or are
authorized to test) for open ports and common misconfigurations, then reports
what it found as a console table, JSON, or a standalone HTML page.

> **Authorized use only.** `secscan` performs active connections against the
> target you point it at. Only run it against hosts you own or have explicit
> written permission to test. Port scanning systems without authorization may
> be illegal.

## What it checks

- **Open ports** — asynchronous TCP connect scan, bounded by a concurrency
  limit, with a short banner grab on each open port.
- **Service identification** — maps well-known ports to service names and
  falls back to banner hints (e.g. an `SSH-2.0-...` banner on a nonstandard
  port is still reported as `ssh`).
- **HTTP checks** — missing security headers (CSP, HSTS, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), software
  version disclosure via `Server` / `X-Powered-By`, insecure cookies (missing
  `Secure` / `HttpOnly` / `SameSite`), and plain HTTP that does not redirect to
  HTTPS.
- **TLS checks** — certificate expiry (expired / expiring soon), hostname
  mismatch (including wildcard matching), and weak negotiated protocols
  (TLS 1.1 and below).

Findings are graded on an ordered severity scale (`INFO` → `LOW` → `MEDIUM` →
`HIGH`) so the report can be sorted and summarized.

## Install

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (use: source .venv/bin/activate on Linux/macOS)
pip install -e ".[dev]"
```

## Usage

```bash
secscan scan example.com
secscan scan 192.168.0.10 --ports 1-1024
secscan scan example.com --ports 22,80,443 --json report.json --html report.html
```

Options:

| Option | Default | Description |
|--------|---------|-------------|
| `--ports`, `-p` | `top100` | `top100`, a range (`1-1024`), or a list (`22,80,443`). |
| `--timeout`, `-t` | `2.0` | Per-connection timeout, in seconds. |
| `--concurrency`, `-c` | `200` | Maximum number of concurrent connections. |
| `--json` | — | Also write a JSON report to this path. |
| `--html` | — | Also write a standalone HTML report to this path. |
| `--no-http` | off | Skip HTTP checks. |
| `--no-tls` | off | Skip TLS checks. |

## How it works

```text
CLI (Typer)
   │
   ▼ run_scan (async orchestration)
   ├── scan_ports        connect scan + banner grab, bounded by a semaphore
   ├── run_http_checks   headers, cookies, version disclosure, HTTPS redirect
   └── run_tls_checks    certificate expiry, hostname match, protocol version
   │
   ▼ reporters
   console (Rich) · JSON · HTML (Jinja2)
```

The scan is fully asynchronous: every port probe and every HTTP/TLS check runs
as a coroutine, with the port scan limited by a semaphore so a wide scan does
not open thousands of sockets at once.

## Project layout

```text
src/secscan/
├── cli.py            # Typer command-line interface
├── runner.py         # orchestrates the scan and its checks
├── models.py         # Target, PortResult, Finding, ScanReport, Severity
├── scanner/          # async port scanner and service identification
├── checks/           # HTTP and TLS security checks
└── report/           # console, JSON and HTML reporters
```

## Development

```bash
pytest              # tests run fully offline (HTTP checks use a mock transport)
ruff check .
ruff format --check .
```

The same checks run in GitHub Actions on Python 3.12 and 3.13 for every push and pull request.

## License

MIT — see [LICENSE](LICENSE).
