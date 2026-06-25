# Jira Scanner & Reconnaissance Suite

A modular, multi-threaded security scanner and passive reconnaissance toolset for Atlassian Jira instances (supporting Server, Data Center, and Cloud deployments). 

This suite consists of two core utilities:
1. **`jira_scanner.py`**: An active, multi-threaded vulnerability scanner that evaluates targets for security misconfigurations, missing security headers, unauthenticated REST API endpoints, and known CVEs.
2. **`instance_searcher.py`**: A passive target discovery engine that harvests public Jira hosts globally using Shodan, FOFA, or an API-keyless DuckDuckGo scraper.

---

## Technical Features

* **Advanced Reconnaissance**: Detects Jira deployment type (Cloud vs. Server/DC), version disclosure, active WAFs/CDNs (Cloudflare, Akamai, AWS WAF, etc.), and evaluates security headers.
* **Robust False-Positive Filtering**: Implements heuristic analysis (`AUTH_WALL_INDICATORS`) to distinguish between actual exposed endpoints and login portals, SSO redirects, or custom access-denied pages.
* **Multi-Threaded Performance**: Features parallel execution of active checks with configurable thread counts and rate-limiting delays to bypass simple threshold-based blocks.
* **Granular Scan Profiles**:
  * `quick`: Runs critical CVE checks only.
  * `normal`: Runs CVE checks plus generic security misconfiguration checks.
  * `deep`: Runs all checks, including extensive data enumeration (users, projects, dashboards, issues).
* **Passive Harvesting**: Queries search engines to compile target lists, with an interactive option to chain findings directly into the vulnerability scanner.
* **Dual Reporting**: Generates structured `JSON` files for automated ingestion and clean, interactive `HTML` reports for manual review.

---

## Screenshots in Action

### 1. Target Reconnaissance & Scan Initialization
The scanner performs an initial alive check, detects platform metadata, identifies the active Web Application Firewall (WAF), lists missing security headers, and spins up the multi-threaded execution pool.

![Scan Target Reconnaissance](images/1.jpg)

### 2. Scan Results & Severity Summary
Findings are presented in a clean, structured terminal table with severity badges, CVE references, and exact endpoint details. A card-based summary displays total counts categorized from low to critical.

![Scan Results Table](images/2.jpg)

---

## Installation

### Prerequisites
* Python 3.8 or higher

### Step 1: Clone and Navigate to the Repository
```bash
git clone https://github.com/nomorebreach/JiraScanner.git
cd jira_scanner
```

### Step 2: Install Dependencies
Install the required packages using pip:
```bash
pip install -r requirements.txt
```

*Note: The suite relies on `requests` for HTTP interaction, `urllib3` for connection pooling, and `rich` for terminal rendering.*

---

## Usage Guide

### 1. Active Vulnerability Scanning (`jira_scanner.py`)

Run the scanner by providing the target URL. By default, it runs the `normal` profile and outputs both JSON and HTML reports.

```bash
# Basic scan (default: normal profile, parallel threads)
python jira_scanner.py https://jira.example.com

# Deep scan with custom thread pool and response timeout
python jira_scanner.py https://jira.example.com --profile deep --threads 15 --timeout 20

# Scanning behind authenticated sessions (supports Bearer tokens or cookies)
python jira_scanner.py https://jira.example.com --cookie "JSESSIONID=A1B2C3D4E5F6"
python jira_scanner.py https://jira.example.com --auth-token "eyJhbGciOi..."

# Rate-limited scan (adds a delay between requests to prevent WAF blocks)
python jira_scanner.py https://jira.example.com --delay 0.5
```

#### Command-Line Arguments
| Argument       | Description                                                                    | Default    |
| :------------- | :----------------------------------------------------------------------------- | :--------- |
| `url`          | The target Jira instance URL (e.g., `https://jira.domain.com`).                | *Required* |
| `--profile`    | Scan depth: `quick` (CVEs only), `normal` (CVEs+Generic), `deep` (everything). | `normal`   |
| `--threads`    | Number of concurrent worker threads.                                           | `10`       |
| `--timeout`    | HTTP request timeout in seconds.                                               | `15`       |
| `--delay`      | Delay in seconds between requests (rate limiting).                             | `0`        |
| `--cookie`     | Raw session cookie string (e.g. `JSESSIONID=...`).                             | *None*     |
| `--auth-token` | API Bearer token for authenticated scanning.                                   | *None*     |
| `--output`     | Output report formats: `json`, `html`, or `both`.                              | `both`     |
| `--no-color`   | Disable Rich colored terminal output.                                          | `False`    |

---

### 2. Passive Target Discovery (`instance_searcher.py`)

Harvest public Jira targets globally. This tool compiles clean URL lists and can automatically feed them to `jira_scanner.py`.

```bash
# Passive harvesting using DuckDuckGo HTML dorking (No API keys required)
python instance_searcher.py --engine free --limit 50

# Global harvesting via Shodan (requires API key)
python instance_searcher.py --engine shodan --key "YOUR_SHODAN_API_KEY" --limit 100

# Global harvesting via FOFA (requires 'email:key')
python instance_searcher.py --engine fofa --key "email@example.com:fofa_key"

# Harvest and immediately run a sequential scan on all discovered targets
python instance_searcher.py --engine free --limit 20 --scan
```

#### Bulk Scanning Discovered Targets
When target harvesting completes, you can run a bulk scan against the output file:
* **Windows (PowerShell)**:
  ```powershell
  Get-Content discovered_targets.txt | ForEach-Object { python jira_scanner.py $_ --profile normal }
  ```
* **Linux / macOS (Bash)**:
  ```bash
  while read -r target; do python jira_scanner.py "$target" --profile normal; done < discovered_targets.txt
  ```

---

## Detection Coverage

### 1. CVE Checks (`CVE_CHECKS`)
* **CVE-2019-8449**: User enumeration via `groupuserpicker` REST endpoint.
* **CVE-2019-8451**: SSRF/Internal network scanning via `makeRequest` gadget proxy.
* **CVE-2019-11581**: Pre-auth RCE/SSTI via the `ContactAdministrators` contact form.
* **CVE-2019-3396**: Remote Code Execution (RCE) / Path Traversal in the Confluence Widget Connector.
* **CVE-2018-20824**: Reflected Cross-Site Scripting (XSS) in the Wallboard dashboard component.
* **CVE-2020-14181**: Unauthenticated user enumeration via `ViewUserHover` parameters.
* **CVE-2017-9506**: SSRF and Open Redirect via OAuth icon proxy endpoints.
* **CVE-2019-3403**: Unauthenticated user enumeration and disclosure via `user/picker`.
* **CVE-2019-8442**: Local file disclosure of `META-INF` and `pom.xml` build configs.
* **CVE-2019-3402**: Reflected XSS within `ConfigurePortalPages` dashboard parameters.
* **CVE-2020-14179**: Information disclosure leaking custom field names and database IDs via `QueryComponent`.
* **CVE-2020-36289**: User enumeration via `QueryComponentRendererValue`.
* **CVE-2021-26086**: Local File Inclusion (LFI) exposing `WEB-INF` web configurations.
* **CVE-2022-0540**: Authentication bypass via Insight plugin request path manipulation.

### 2. Generic & Extended Checks (`GENERIC_CHECKS`)
* **Exposed Administrative Consoles**: Validates access to configuration consoles, announcement banners, canned scripts, and user browsers.
* **Open Registration Check**: Verifies if registration (`Signup!default.jspa`) is publicly open.
* **CORS Misconfiguration**: Detects reflected origins (`Access-Control-Allow-Origin` hijacking) and wildcard policies on sensitive endpoints.
* **Exposed Debug Endpoints**: Scans for internal tools, auditing records, cluster configurations, and CGI environment scripts (`printenv.pl`).
* **Dangerous HTTP Methods**: Checks for enabled `PUT`, `DELETE`, `TRACE`, or `CONNECT` methods on the root application path.
* **Confluence Integration Exposure**: Scans for exposed local Confluence paths.

### 3. Enumeration & Information Leakage (`ENUM_CHECKS`)
* **Project Enumeration**: Queries API endpoints to dump project metadata, keys, and names.
* **Project Key Brute-Force**: Evaluates 20+ common project shorthand key combinations.
* **Deep User Enumeration**: Aggregates user listings from group members and query searches.
* **Issue Data Leakage**: Verifies if unauthenticated JQL search queries expose issue summaries, statuses, and assignees.
* **Attachment Exposure**: Scans for unauthenticated access to attached media, files, and directory listings.
* **REST API Surface Mapping**: Tests exposure across 11 core Atlassian REST paths.

---

## Output Formats

### HTML Report
Standalone, styled report with responsive styling and a dark theme. High-severity findings are highlighted at the top, followed by a filterable results table.

### JSON Schema
Perfect for integration into automated pipelines (e.g., CI/CD or custom security dashboards).
```json
{
  "target": "https://jira.example.com",
  "scan_time": "2026-06-25T12:16:36.123456",
  "platform": "Cloud",
  "version": "1001.0.0-SNAPSHOT",
  "waf": true,
  "authenticated": false,
  "auth_user": null,
  "proxy": null,
  "total": 5,
  "summary": {
    "CRITICAL": 0,
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 4,
    "INFO": 0
  },
  "findings": [
    {
      "category": "Info Disclosure",
      "severity": "MEDIUM",
      "cve": "CVE-2020-14179",
      "title": "QueryComponent leaks custom fields (0 found)",
      "url": "https://jira.example.com/secure/QueryComponent!Default.jspa",
      "details": "Fields: ...",
      "evidence": "...",
      "confidence": "HIGH",
      "timestamp": "2026-06-25T12:16:30.456789"
    }
  ]
}
```

---

## Disclaimer

> [!WARNING]
> This tool is designed exclusively for authorized security auditing, vulnerability research, and penetration testing on systems you own or have explicit written permission to scan. Unauthorized scanning of third-party systems is illegal and violates Atlassian's Terms of Service. The developers assume no liability and are not responsible for any misuse, damage, or legal consequences caused by this software.
