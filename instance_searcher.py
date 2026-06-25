#!/usr/bin/env python3
"""
JIRA INSTANCE SEARCHER — Discover Public Jira Targets globally
Supports Shodan, FOFA, and a Free (no-API-key-required) Search engine.
"""
import sys, os, time, argparse, re, json, urllib.parse, requests
from urllib.parse import urlparse, urlunparse

# Force UTF-8 on Windows
if sys.platform == 'win32':
    os.system('')  # enable VT100
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.columns import Columns
from rich.text import Text
from rich import box

console = Console()

BANNER = """[bold magenta]
     _ ___ ____   _      ____  _____    _    ____   ____ _   _ _____ ____  
    | |_ _|  _ \ / \    / ___|| ____|  / \  |  _ \ / ___| | | | ____|  _ \ 
    | || || |_) / _ \   \___ \|  _|   / _ \ | |_) | |   | |_| |  _| | |_) |
 _  | || ||  _ / ___ \   ___) | |___ / ___ \|  _ <| |___|  _  | |___|  _ < 
| |_| |___|_| /_/   \_\ |____/|_____/_/   \_\_| \_\\\\____|_| |_|_____|_| \_\\[/]
[dim]  Global Public Jira Instance Discovery Tool v1.0[/]
[dim]  ----------------------------------------------[/]"""

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}

def clean_jira_url(raw_url):
    """Clean and extract the base Jira URL."""
    try:
        if not raw_url.startswith(("http://", "https://")):
            raw_url = "https://" + raw_url
        parsed = urlparse(raw_url)
        # Reconstruct base URL without path
        base = f"{parsed.scheme}://{parsed.netloc}"
        return base.rstrip("/")
    except:
        return None

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  SEARCH ENGINES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def search_free_ddg(query, limit=50):
    """Scrape DuckDuckGo HTML search results for free, no-API-key-required Jira harvesting."""
    discovered = []
    # DuckDuckGo HTML interface is lightweight and scraper-friendly
    url = f"https://html.duckduckgo.com/html/?q={urllib.parse.quote(query)}"
    
    with Progress(SpinnerColumn("dots2", style="magenta"), TextColumn("[bold magenta]{task.description}"), console=console) as progress:
        task = progress.add_task("Querying DuckDuckGo...", total=1)
        
        try:
            r = requests.get(url, headers=HEADERS, timeout=15)
            if r.status_code == 200:
                body = r.text
                # DuckDuckGo redirect links contain uddg=TARGET_URL
                matches = re.findall(r'uddg=([^&"\'\s>]+)', body)
                for m in matches:
                    decoded = urllib.parse.unquote(m)
                    # Filter out DDG internal links and keep base Jira URLs
                    if not any(x in decoded for x in ["duckduckgo.com", "google.com", "wikipedia.org", "w3.org"]):
                        base = clean_jira_url(decoded)
                        if base and base not in discovered:
                            discovered.append(base)
                            if len(discovered) >= limit:
                                break
            else:
                console.print(f"[red]✗ DuckDuckGo returned HTTP status {r.status_code}[/]")
        except Exception as e:
            console.print(f"[red]✗ Network error during DuckDuckGo search: {e}[/]")
        
        progress.update(task, completed=1)
    return discovered

def search_shodan(query, api_key, limit=50):
    """Query Shodan API to find public Jira hosts."""
    discovered = []
    if not api_key:
        console.print("[bold red]✗ Shodan API Key is required for Shodan searches. Use --key <KEY> or set SHODAN_API_KEY env var.[/]")
        return []

    url = "https://api.shodan.io/shodan/host/search"
    params = {
        "key": api_key,
        "query": query,
        "minify": "true"
    }

    with Progress(SpinnerColumn("dots2", style="magenta"), TextColumn("[bold magenta]{task.description}"), console=console) as progress:
        task = progress.add_task("Querying Shodan API...", total=1)
        
        try:
            r = requests.get(url, params=params, timeout=20)
            if r.status_code == 200:
                data = r.json()
                matches = data.get("matches", [])
                for m in matches:
                    ip = m.get("ip_str")
                    port = m.get("port")
                    hostnames = m.get("hostnames", [])
                    
                    # Prefer hostnames if available, fallback to IP:Port
                    domain = hostnames[0] if hostnames else f"{ip}:{port}"
                    scheme = "https" if port in (443, 8443) else "http"
                    base = clean_jira_url(f"{scheme}://{domain}")
                    
                    # Extra metadata to store for Shodan display
                    if base and base not in [d["url"] for d in discovered]:
                        discovered.append({
                            "url": base,
                            "ip": ip,
                            "port": port,
                            "org": m.get("org", "Unknown"),
                            "country": m.get("location", {}).get("country_name", "Unknown")
                        })
                        if len(discovered) >= limit:
                            break
            else:
                try:
                    err = r.json().get("error", r.text)
                except:
                    err = r.text
                console.print(f"[red]✗ Shodan API returned error ({r.status_code}): {err}[/]")
        except Exception as e:
            console.print(f"[red]✗ Network error during Shodan API query: {e}[/]")
        
        progress.update(task, completed=1)
    return discovered

def search_fofa(query, api_key, limit=50):
    """Query FOFA API for public Jira instances."""
    discovered = []
    if not api_key:
        console.print("[bold red]✗ FOFA API Key is required. Use --key <KEY> or set FOFA_API_KEY env var.[/]")
        return []

    # FOFA API format requires email and key
    # Format key as email:api_key
    if ":" not in api_key:
        console.print("[bold red]✗ FOFA key must be in the format 'email:api_key'[/]")
        return []
    
    email, key = api_key.split(":", 1)
    url = "https://fofa.info/api/v1/search/all"
    q_base64 = urllib.parse.quote(base64_encode(query))
    
    params = {
        "email": email,
        "key": key,
        "qbase64": q_base64,
        "size": limit,
        "fields": "host,ip,port,country_name,as_organization"
    }

    with Progress(SpinnerColumn("dots2", style="magenta"), TextColumn("[bold magenta]{task.description}"), console=console) as progress:
        task = progress.add_task("Querying FOFA API...", total=1)
        
        try:
            r = requests.get(url, params=params, timeout=20)
            if r.status_code == 200:
                data = r.json()
                if not data.get("error", False):
                    results = data.get("results", [])
                    for res in results:
                        host, ip, port, country, org = res[:5]
                        # Clean host url
                        base = clean_jira_url(host if host.startswith(("http://", "https://")) else f"http://{host}")
                        if base and base not in [d["url"] for d in discovered]:
                            discovered.append({
                                "url": base,
                                "ip": ip,
                                "port": port,
                                "org": org or "Unknown",
                                "country": country or "Unknown"
                            })
                else:
                    console.print(f"[red]✗ FOFA API error: {data.get('errmsg')}[/]")
            else:
                console.print(f"[red]✗ FOFA API returned HTTP {r.status_code}[/]")
        except Exception as e:
            console.print(f"[red]✗ Network error during FOFA API query: {e}[/]")
            
        progress.update(task, completed=1)
    return discovered

def base64_encode(s):
    import base64
    return base64.b64encode(s.encode('utf-8')).decode('utf-8')

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  MAIN RUNNER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def main():
    parser = argparse.ArgumentParser(
        description="JIRA INSTANCE SEARCHER — Discover Public Jira Targets Globally",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Search using free DuckDuckGo dorks (No API key required!)
  python instance_searcher.py --engine free
  
  # Search specifically for Wallboards via DDG
  python instance_searcher.py --engine free --query "inurl:/plugins/servlet/wallboard/"

  # Search using Shodan API
  python instance_searcher.py --engine shodan --key YOUR_SHODAN_KEY
  
  # Search using FOFA API
  python instance_searcher.py --engine fofa --key "email@example.com:fofa_key"
        """
    )
    parser.add_argument("--engine", choices=["free", "shodan", "fofa"], default="free",
                        help="Search engine to use: free (DuckDuckGo scraper), shodan, or fofa (default: free)")
    parser.add_argument("--query", help="Custom search query (uses optimal defaults if omitted)")
    parser.add_argument("--key", help="API Key (Shodan API key, or FOFA 'email:key')")
    parser.add_argument("--limit", type=int, default=30, help="Max results to return (default: 30)")
    parser.add_argument("--output", default="discovered_targets.txt", help="File to save clean target URLs (default: discovered_targets.txt)")
    parser.add_argument("--scan", action="store_true", help="Automatically feed discovered targets into the Jira Scanner")
    args = parser.parse_args()

    console.print(BANNER)

    # Resolve API Key
    api_key = args.key
    if not api_key:
        if args.engine == "shodan":
            api_key = os.environ.get("SHODAN_API_KEY")
        elif args.engine == "fofa":
            api_key = os.environ.get("FOFA_API_KEY")

    # Resolve Default Query
    query = args.query
    if not query:
        if args.engine == "free":
            # Best DuckDuckGo dork combining wallboards and dashboards
            query = 'inurl:/plugins/servlet/wallboard/ | inurl:dashboard.jspa | intext:"Powered by a free Atlassian Jira community"'
        elif args.engine == "shodan":
            # Optimal Shodan Jira query
            query = 'http.component:"Atlassian Jira" OR http.title:"Jira"'
        elif args.engine == "fofa":
            # FOFA Jira query
            query = 'app="Atlassian-JIRA" || title="Jira"'

    console.print(Panel(
        f"[bold cyan][*] Search Configuration[/]\n"
        f"  • Engine:     [bold green]{args.engine.upper()}[/]\n"
        f"  • Query:      [yellow]{query}[/]\n"
        f"  • Limit:      {args.limit} results\n"
        f"  • Output:     [dim]{args.output}[/]",
        border_style="cyan"
    ))

    # Run search
    results = []
    if args.engine == "free":
        results = search_free_ddg(query, limit=args.limit)
    elif args.engine == "shodan":
        results = search_shodan(query, api_key, limit=args.limit)
    elif args.engine == "fofa":
        results = search_fofa(query, api_key, limit=args.limit)

    if not results:
        console.print("[bold red]✗ No targets discovered. Try adjusting your query or check your API keys.[/]\n")
        sys.exit(0)

    # Print Results Table
    table = Table(title=f"Discovered Public Jira Instances ({len(results)} found)", box=box.HEAVY_EDGE, border_style="magenta", show_lines=True)
    
    if args.engine in ("shodan", "fofa"):
        table.add_column("#", style="dim", width=3)
        table.add_column("Target URL", style="bold green", width=40)
        table.add_column("IP Address", width=15)
        table.add_column("Port", justify="center", width=8)
        table.add_column("Country", width=18)
        table.add_column("Organization", width=35)
        
        for i, r in enumerate(results, 1):
            table.add_row(str(i), r["url"], r["ip"], str(r["port"]), r["country"], r["org"][:35])
        urls_to_save = [r["url"] for r in results]
    else:
        table.add_column("#", style="dim", width=4)
        table.add_column("Target URL", style="bold green", width=80)
        for i, url in enumerate(results, 1):
            table.add_row(str(i), url)
        urls_to_save = results

    console.print()
    console.print(table)
    console.print()

    # Save to file
    try:
        with open(args.output, "w", encoding="utf-8") as fp:
            for url in urls_to_save:
                fp.write(url + "\n")
        console.print(f"[green][+] Discovered targets saved to:[/] [bold]{args.output}[/]\n")
    except Exception as e:
        console.print(f"[red]✗ Failed to write targets to file: {e}[/]\n")

    # Interactive Scanning Integration
    if args.scan:
        console.print(f"[bold magenta][*] Launching Jira Scanner against {len(urls_to_save)} targets...[/]")
        for url in urls_to_save:
            console.print(f"\n[bold cyan][→] Scanning: {url}[/]")
            # Run scanner script inside workspace
            os.system(f"python jira_scanner.py {url} --profile normal")
    else:
        console.print(Panel(
            f"[bold green][✓] Ready to Scan![/]\n"
            f"You can scan all discovered targets using this command:\n"
            f"[bold yellow]for /f %i in ({args.output}) do python jira_scanner.py %i --profile normal[/]\n"
            f"Or re-run this tool with the [bold]--scan[/] flag to scan them sequentially.",
            border_style="green",
            title="Next Steps"
        ))

if __name__ == "__main__":
    main()
