#!/usr/bin/env python3
"""
JIRA SCANNER - Advanced Jira Vulnerability Scanner
Usage: python jira_scanner.py <URL> [options]
"""
import sys, os, time, argparse
from datetime import datetime

# Force UTF-8 on Windows
if sys.platform == 'win32':
    os.system('')  # enable VT100
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
from rich.columns import Columns
from rich.text import Text
from rich import box

from core import Scanner
from checks import CVE_CHECKS, GENERIC_CHECKS, ENUM_CHECKS, ALL_CHECKS

console = Console()

BANNER = """[bold cyan]
     _ ___ ____   _      ____   ____    _    _   _ 
    | |_ _|  _ \ / \    / ___| / ___|  / \  | \ | |
    | || || |_) / _ \   \___ \| |     / _ \ |  \| |
 _  | || ||  _ / ___ \   ___) | |___ / ___ \| |\  |
| |_| |___|_| /_/   \_\ |____/ \____/_/   \_\_| \_|[/]
[dim]  Advanced Jira Vulnerability Scanner v2.0[/]
[dim]  -----------------------------------------[/]"""

SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH":     "bold red",
    "MEDIUM":   "bold yellow",
    "LOW":      "bold cyan",
    "INFO":     "dim",
}

def print_target_info(scanner):
    """Print target recon info."""
    title, version, deploy = scanner.detect_platform()
    waf = scanner.detect_waf()
    missing_hdrs = scanner.analyze_headers()

    info_table = Table(show_header=False, box=box.SIMPLE, padding=(0,2))
    info_table.add_column("Key", style="bold cyan", width=22)
    info_table.add_column("Value")

    info_table.add_row("Target", scanner.base)
    info_table.add_row("Server Title", title or "Unknown")
    info_table.add_row("Version", version or "Unknown")
    info_table.add_row("Platform", deploy)
    info_table.add_row("WAF/CDN", f"[yellow]{waf}[/]" if waf else "[green]None detected[/]")
    info_table.add_row("Missing Sec Headers", f"[yellow]{', '.join(missing_hdrs)}[/]" if missing_hdrs else "[green]All present[/]")
    info_table.add_row("Threads", str(scanner.threads))
    info_table.add_row("Scan Started", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if missing_hdrs:
        scanner.add("Misconfiguration", "LOW", "N/A",
                     f"Missing security headers: {', '.join(missing_hdrs)}",
                     scanner.base,
                     f"{len(missing_hdrs)} headers missing")

    console.print(Panel(info_table, title="[bold][*] Target Reconnaissance[/]",
                        border_style="cyan", padding=(1,2)))

def run_checks(scanner, checks, group_name):
    """Run a group of checks with progress bar."""
    with Progress(
        SpinnerColumn("dots"),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(bar_width=40, style="cyan", complete_style="green"),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(group_name, total=len(checks))
        before = len(scanner.findings)

        for check_fn in checks:
            doc = check_fn.__doc__ or check_fn.__name__
            progress.update(task, description=f"  {doc[:55]}")
            try:
                check_fn(scanner)
            except Exception:
                pass
            progress.advance(task)

        after = len(scanner.findings)
        new = after - before
        if new:
            console.print(f"    [green]→ {new} finding(s) from this group[/]")
        else:
            console.print(f"    [dim]→ No findings from this group[/]")

def print_results(scanner):
    """Print findings table."""
    findings = scanner.sorted_findings()
    if not findings:
        console.print(Panel("[bold green]✓ No vulnerabilities found — target appears hardened.[/]",
                            border_style="green"))
        return

    table = Table(title="Findings", box=box.HEAVY_EDGE, border_style="bright_blue",
                  show_lines=True, padding=(0,1))
    table.add_column("#", style="dim", width=3)
    table.add_column("Severity", width=10, justify="center")
    table.add_column("CVE", width=16)
    table.add_column("Category", width=18)
    table.add_column("Title", width=50)
    table.add_column("Details", width=40)

    for i, f in enumerate(findings, 1):
        sev_text = Text(f.severity, style=SEV_STYLE.get(f.severity, ""))
        table.add_row(str(i), sev_text, f.cve, f.category, f.title, f.details[:80] if f.details else "")

    console.print(table)

def print_summary(scanner):
    """Print summary cards."""
    sc = scanner.summary_counts()
    cards = []
    for sev, style, icon in [
        ("CRITICAL", "red", "[!]"),
        ("HIGH", "red", "[+]"),
        ("MEDIUM", "yellow", "[~]"),
        ("LOW", "cyan", "[-]"),
        ("INFO", "dim", "[.]"),
    ]:
        count = sc.get(sev, 0)
        panel = Panel(
            f"[bold]{count}[/]",
            title=f"{icon} {sev}",
            border_style=style if count > 0 else "dim",
            width=14,
            padding=(0, 2),
        )
        cards.append(panel)

    console.print()
    console.print(Columns(cards, equal=True, expand=True))
    console.print(f"\n  [bold]Total findings: {len(scanner.findings)}[/]")

def main():
    parser = argparse.ArgumentParser(
        description="JIRA SCANNER — Advanced Jira Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python jira_scanner.py https://jira.example.com
  python jira_scanner.py https://jira.example.com --auth-token XXXX
  python jira_scanner.py https://jira.example.com --profile deep --threads 20
  python jira_scanner.py https://jira.example.com --cookie "JSESSIONID=abc123"
        """
    )
    parser.add_argument("url", help="Target Jira instance URL")
    parser.add_argument("--auth-token", help="API bearer token for authenticated scanning")
    parser.add_argument("--cookie", help="Session cookie string (e.g. JSESSIONID=...)")
    parser.add_argument("--threads", type=int, default=10, help="Concurrent threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds (default: 15)")
    parser.add_argument("--delay", type=float, default=0, help="Delay between requests in seconds (rate limiting)")
    parser.add_argument("--profile", choices=["quick","normal","deep"], default="normal",
                        help="Scan profile: quick (CVEs only), normal (CVEs+generic), deep (everything)")
    parser.add_argument("--output", choices=["json","html","both"], default="both", help="Report format (default: both)")
    parser.add_argument("--no-color", action="store_true", help="Disable colors")
    args = parser.parse_args()

    if args.no_color:
        console._force_terminal = False

    base = args.url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        base = "https://" + base

    console.print(BANNER)

    scanner = Scanner(
        base_url=base,
        timeout=args.timeout,
        threads=args.threads,
        auth_token=args.auth_token,
        cookie=args.cookie,
        delay=args.delay,
    )

    # Connectivity check
    console.print("\n  [bold cyan]Checking target connectivity...[/]")
    if not scanner.check_alive():
        console.print("[bold red]  ✗ Target is not reachable. Aborting.[/]")
        sys.exit(1)
    console.print("  [green]✓ Target is alive[/]\n")

    # Recon
    print_target_info(scanner)
    console.print()

    # Select checks based on profile
    if args.profile == "quick":
        groups = [("CVE Checks", CVE_CHECKS)]
    elif args.profile == "normal":
        groups = [("CVE Checks", CVE_CHECKS), ("Generic Checks", GENERIC_CHECKS)]
    else:  # deep
        groups = [("CVE Checks", CVE_CHECKS), ("Generic Checks", GENERIC_CHECKS),
                  ("Enumeration & Recon", ENUM_CHECKS)]

    total = sum(len(c) for _, c in groups)
    console.print(f"  [bold]Running {total} checks across {len(groups)} group(s) [{args.profile} profile][/]\n")

    start = time.time()
    for name, checks in groups:
        console.print(f"\n  [bold magenta]== {name} ==[/]")
        if args.threads > 1 and len(checks) > 3:
            scanner.run_parallel(checks)
            new_in_group = len([f for f in scanner.findings if f.category])  # just trigger count
            console.print(f"    [green]→ Completed {len(checks)} checks (parallel)[/]")
        else:
            run_checks(scanner, checks, name)

    elapsed = time.time() - start

    # Results
    console.print(f"\n{'='*70}")
    print_results(scanner)
    print_summary(scanner)

    # Save reports
    console.print()
    if args.output in ("json", "both"):
        jpath = scanner.save_json()
        console.print(f"  [green][+] JSON report saved:[/] [bold]{jpath}[/]")
    if args.output in ("html", "both"):
        hpath = scanner.save_html()
        console.print(f"  [green][+] HTML report saved:[/] [bold]{hpath}[/]")

    console.print(f"\n  [dim]Scan completed in {elapsed:.1f}s[/]\n")

if __name__ == "__main__":
    main()
