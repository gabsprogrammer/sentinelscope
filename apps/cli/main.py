"""
SentinelScope - CLI Application
Command-line interface using Typer with Rich output.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import print as rprint

from packages.common.allowlist import AllowlistManager
from packages.common.config import settings
from packages.common.database import init_db
from packages.common.logging import get_logger

logger = get_logger(__name__)
console = Console()
app = typer.Typer(
    name="sentinelscope",
    help="🛡️ SentinelScope — Defensive Security Auditing Platform",
    add_completion=False,
    no_args_is_help=True,
)

BANNER = """
[bold cyan]╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🛡️  [bold white]S E N T I N E L S C O P E[/bold white]                              ║
║                                                               ║
║   [dim]Defensive Security Auditing & Triage Platform[/dim]              ║
║   [dim]For authorized web applications only[/dim]                       ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝[/bold cyan]
"""

LEGAL_NOTICE = (
    "[yellow]⚠️  LEGAL NOTICE:[/yellow] SentinelScope is a [bold]defensive[/bold] tool.\n"
    "   • Only scan targets you [bold]own[/bold] or have [bold]written authorization[/bold] to audit.\n"
    "   • This tool does [bold red]NOT[/bold red] perform exploitation, brute force, or active attacks.\n"
    "   • Results are [bold]heuristic[/bold] and require human validation.\n"
    "   • Unauthorized scanning is [bold red]illegal[/bold red] and [bold red]unethical[/bold red].\n"
)


# ─── Init Command ────────────────────────────────────────────────────
@app.command()
def init():
    """Initialize SentinelScope configuration and database."""
    console.print(BANNER)
    console.print(LEGAL_NOTICE)
    console.print()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Initializing database...", total=None)
        init_db()
        Path("data").mkdir(exist_ok=True)
        Path("reports").mkdir(exist_ok=True)
        progress.update(task, description="✅ Database initialized")

        task2 = progress.add_task("Checking allowlist...", total=None)
        allowlist = AllowlistManager()
        progress.update(task2, description=f"✅ Allowlist loaded ({allowlist.count} domains)")

    console.print()
    console.print(Panel(
        "[green]SentinelScope initialized successfully![/green]\n\n"
        "Next steps:\n"
        "  1. [cyan]sentinelscope allowlist add example.com[/cyan] — Add authorized domains\n"
        "  2. [cyan]sentinelscope scan url https://example.com[/cyan] — Scan a URL\n"
        "  3. [cyan]sentinelscope scan code ./my-project[/cyan] — Analyze local code",
        title="🚀 Ready",
        border_style="green",
    ))


# ─── Allowlist Commands ──────────────────────────────────────────────
allowlist_app = typer.Typer(help="Manage authorized target domains")
app.add_typer(allowlist_app, name="allowlist")


@allowlist_app.command("add")
def allowlist_add(domain: str = typer.Argument(..., help="Domain to authorize")):
    """Add a domain to the authorized allowlist."""
    console.print(BANNER)
    allowlist = AllowlistManager()
    if allowlist.add_domain(domain):
        console.print(f"[green]✅ Domain '{domain}' added to allowlist.[/green]")
    else:
        console.print(f"[red]❌ Failed to add domain '{domain}'.[/red]")
        raise typer.Exit(1)


@allowlist_app.command("remove")
def allowlist_remove(domain: str = typer.Argument(..., help="Domain to remove")):
    """Remove a domain from the allowlist."""
    allowlist = AllowlistManager()
    if allowlist.remove_domain(domain):
        console.print(f"[green]✅ Domain '{domain}' removed from allowlist.[/green]")
    else:
        console.print(f"[yellow]⚠️ Domain '{domain}' was not in the allowlist.[/yellow]")


@allowlist_app.command("list")
def allowlist_list():
    """List all authorized domains."""
    allowlist = AllowlistManager()
    domains = allowlist.list_domains()

    table = Table(title="🛡️ Authorized Domains", show_lines=True)
    table.add_column("#", style="dim", width=4)
    table.add_column("Domain", style="cyan bold")

    if not domains:
        console.print("[yellow]No domains authorized. Use 'sentinelscope allowlist add <domain>' to add one.[/yellow]")
        return

    for i, domain in enumerate(domains, 1):
        table.add_row(str(i), domain)

    console.print(table)


# ─── Scan Commands ───────────────────────────────────────────────────
scan_app = typer.Typer(help="Run security scans")
app.add_typer(scan_app, name="scan")


@scan_app.command("url")
def scan_url(
    url: str = typer.Argument(..., help="URL to scan"),
):
    """Scan an authorized URL (passive analysis only)."""
    console.print(BANNER)
    console.print(LEGAL_NOTICE)
    console.print()

    from packages.core.scanner import Scanner
    from packages.core.target_intake import TargetIntakeError
    from packages.reporting.generator import ReportGenerator
    from packages.core.risk_scorer import RiskScorer

    scanner = Scanner()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task(f"Scanning {url}...", total=None)

        try:
            result = asyncio.run(scanner.scan_url(url))
        except TargetIntakeError as e:
            progress.stop()
            console.print(f"\n[red]🚫 SCAN BLOCKED[/red]\n{str(e)}")
            raise typer.Exit(1)
        except Exception as e:
            progress.stop()
            console.print(f"\n[red]❌ Scan failed: {str(e)}[/red]")
            raise typer.Exit(1)

        progress.update(task, description="✅ Scan complete!")

    # Generate reports
    reporter = ReportGenerator()
    report_paths = reporter.generate_all(result)

    # Display results
    risk_label = RiskScorer.get_risk_label(result.risk_score)
    risk_color = "green" if result.risk_score <= 20 else "yellow" if result.risk_score <= 40 else "orange1" if result.risk_score <= 60 else "red"

    console.print()
    console.print(Panel(
        f"[bold]Risk Score: [{risk_color}]{result.risk_score:.0f}/100 ({risk_label})[/{risk_color}][/bold]\n"
        f"Findings: {result.total_findings}\n"
        f"Duration: {result.duration_seconds}s",
        title=f"📊 Results — {url}",
        border_style=risk_color,
    ))

    # Severity table
    if result.findings_by_severity:
        table = Table(title="Findings by Severity")
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")
        severity_colors = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "blue", "info": "dim"}
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = result.findings_by_severity.get(sev, 0)
            if count > 0:
                table.add_row(f"[{severity_colors[sev]}]{sev.upper()}[/{severity_colors[sev]}]", str(count))
        console.print(table)

    # AI indicators summary
    if result.ai_indicators:
        console.print(f"\n[bold magenta]🤖 AI/LLM Indicators: {len(result.ai_indicators)}[/bold magenta]")
        for ind in result.ai_indicators[:5]:
            console.print(f"  • [{ind.confidence_level.value}] {ind.description}")

    # Report paths
    console.print(f"\n[dim]Reports saved to:[/dim]")
    for fmt, path in report_paths.items():
        console.print(f"  📄 {fmt}: [cyan]{path}[/cyan]")


@scan_app.command("code")
def scan_code(
    path: str = typer.Argument(..., help="Path to code directory or file"),
):
    """Run SAST analysis on local code."""
    console.print(BANNER)
    console.print()

    from packages.core.scanner import Scanner
    from packages.core.target_intake import TargetIntakeError
    from packages.reporting.generator import ReportGenerator
    from packages.core.risk_scorer import RiskScorer

    scanner = Scanner()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task(f"Analyzing {path}...", total=None)

        try:
            result = asyncio.run(scanner.scan_code(path))
        except TargetIntakeError as e:
            progress.stop()
            console.print(f"\n[red]❌ {str(e)}[/red]")
            raise typer.Exit(1)
        except Exception as e:
            progress.stop()
            console.print(f"\n[red]❌ Scan failed: {str(e)}[/red]")
            raise typer.Exit(1)

        progress.update(task, description="✅ Analysis complete!")

    reporter = ReportGenerator()
    report_paths = reporter.generate_all(result)

    risk_label = RiskScorer.get_risk_label(result.risk_score)
    risk_color = "green" if result.risk_score <= 20 else "yellow" if result.risk_score <= 40 else "orange1" if result.risk_score <= 60 else "red"

    console.print()
    console.print(Panel(
        f"[bold]Risk Score: [{risk_color}]{result.risk_score:.0f}/100 ({risk_label})[/{risk_color}][/bold]\n"
        f"Total Findings: {result.total_findings}",
        title=f"📊 SAST Results — {path}",
        border_style=risk_color,
    ))

    for sast in result.sast_results:
        console.print(f"  📝 {sast.language.upper()}: {sast.files_scanned} files, {len(sast.findings)} findings ({sast.scan_duration_seconds}s)")

    # Top findings
    all_findings = result.all_findings
    if all_findings:
        table = Table(title="Top Findings")
        table.add_column("Severity")
        table.add_column("Title")
        table.add_column("Location", style="dim")
        severity_colors = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "blue", "info": "dim"}
        for f in all_findings[:15]:
            color = severity_colors.get(f.severity.value, "white")
            table.add_row(
                f"[{color}]{f.severity.value.upper()}[/{color}]",
                f.title,
                f.location[-60:] if len(f.location) > 60 else f.location,
            )
        console.print(table)

    console.print(f"\n[dim]Reports saved to:[/dim]")
    for fmt, path_val in report_paths.items():
        console.print(f"  📄 {fmt}: [cyan]{path_val}[/cyan]")


# ─── Report Commands ─────────────────────────────────────────────────
report_app = typer.Typer(help="View and manage reports")
app.add_typer(report_app, name="report")


@report_app.command("open")
def report_open(
    scan_id: str = typer.Argument("latest", help="Scan ID or 'latest'"),
):
    """Open an HTML report in the browser."""
    import webbrowser

    reports_dir = settings.resolved_reports_dir
    if scan_id == "latest":
        html_files = sorted(reports_dir.glob("report_*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not html_files:
            console.print("[yellow]No reports found. Run a scan first.[/yellow]")
            raise typer.Exit(1)
        report_path = html_files[0]
    else:
        report_path = reports_dir / f"report_{scan_id[:8]}.html"

    if not report_path.exists():
        console.print(f"[red]Report not found: {report_path}[/red]")
        raise typer.Exit(1)

    console.print(f"[cyan]Opening report: {report_path}[/cyan]")
    webbrowser.open(str(report_path))


# ─── Dashboard Command ──────────────────────────────────────────────
@app.command()
def dashboard():
    """Start the web dashboard."""
    console.print(BANNER)
    console.print("[cyan]Starting SentinelScope dashboard...[/cyan]")
    console.print("[dim]API: http://localhost:8000[/dim]")
    console.print("[dim]Dashboard: http://localhost:5173[/dim]")
    console.print()
    console.print("[yellow]To start the dashboard, run:[/yellow]")
    console.print("  [cyan]cd apps/web && npm run dev[/cyan]")


# ─── Diff Command ────────────────────────────────────────────────────
@app.command()
def diff(
    scan_id_1: str = typer.Argument(..., help="First scan ID"),
    scan_id_2: str = typer.Argument(..., help="Second scan ID"),
):
    """Compare findings between two scans."""
    from packages.common.database import get_session, DBScan
    import json

    with get_session() as session:
        scan1 = session.get(DBScan, scan_id_1)
        scan2 = session.get(DBScan, scan_id_2)

        if not scan1 or not scan2:
            console.print("[red]One or both scan IDs not found.[/red]")
            raise typer.Exit(1)

        r1 = json.loads(scan1.result_json) if scan1.result_json else {}
        r2 = json.loads(scan2.result_json) if scan2.result_json else {}

    console.print(Panel(
        f"Scan 1: {scan_id_1[:8]} (Score: {r1.get('risk_score', 'N/A')})\n"
        f"Scan 2: {scan_id_2[:8]} (Score: {r2.get('risk_score', 'N/A')})",
        title="📊 Scan Comparison",
        border_style="cyan",
    ))

    s1_findings = set(f.get("title", "") for f in r1.get("security_findings", []))
    s2_findings = set(f.get("title", "") for f in r2.get("security_findings", []))

    new_findings = s2_findings - s1_findings
    resolved = s1_findings - s2_findings
    unchanged = s1_findings & s2_findings

    if new_findings:
        console.print(f"\n[red]🆕 New Findings ({len(new_findings)}):[/red]")
        for f in new_findings:
            console.print(f"  • {f}")

    if resolved:
        console.print(f"\n[green]✅ Resolved ({len(resolved)}):[/green]")
        for f in resolved:
            console.print(f"  • {f}")

    if unchanged:
        console.print(f"\n[dim]⏸️ Unchanged ({len(unchanged)})[/dim]")


if __name__ == "__main__":
    app()
