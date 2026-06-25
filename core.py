"""Core engine — HTTP helpers, result tracking, report generation."""
import re, json, time, urllib3, requests
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  AUTH-WALL / FALSE-POSITIVE DETECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

AUTH_WALL_INDICATORS = [
    "login-form", "log in to continue", "log in to jira", "you must log in",
    "please log in", "sign in to continue", "sign in to your account",
    "authentication required", "you are not logged in",
    "id.atlassian.com", "accounts.google.com", "login.microsoftonline.com",
    "auth.atlassian.com", "login?dest-url=", "os_destination=",
    "websudo", "authenticate to continue", "administrator access required",
    "permission denied", "you do not have permission", "access denied",
    "not authorized", "you need to be a site administrator",
    "you don't have access", "contact your jira administrators",
    "com.atlassian.jira.security", "login.jsp", "loginpage",
    "seraph_loginpage", "os_username", "os_password",
]

STRONG_AUTH_INDICATORS = [
    "os_password", "websudo", "id.atlassian.com", "seraph_loginpage",
    "login-form", "log in to continue",
]

def is_auth_wall(response, strict=False):
    """Detect if a response is a login/auth gate rather than real content."""
    if response is None:
        return True
    if response.status_code in (401, 403):
        return True
    if response.status_code in (301, 302, 303, 307, 308):
        loc = response.headers.get("Location", "").lower()
        if any(kw in loc for kw in ["login", "auth", "signin", "sso", "id.atlassian.com", "os_destination"]):
            return True
    if response.status_code != 200:
        return False
    body = (response.text or "").lower()
    hits = sum(1 for ind in AUTH_WALL_INDICATORS if ind in body)
    if strict:
        has_strong = any(s in body for s in STRONG_AUTH_INDICATORS)
        return hits >= 2 or has_strong
    return hits >= 1

def has_json_data(response):
    """Check if response contains valid JSON with actual data."""
    if response is None or response.status_code != 200:
        return False
    try:
        data = response.json()
        return bool(data) if isinstance(data, dict) else len(data) > 0 if isinstance(data, list) else data is not None
    except (ValueError, TypeError):
        return False

class Finding:
    def __init__(self, category, severity, cve, title, url, details="", evidence="", confidence="HIGH"):
        self.category=category; self.severity=severity; self.cve=cve
        self.title=title; self.url=url; self.details=details; self.evidence=evidence
        self.confidence=confidence; self.timestamp=datetime.now().isoformat()
    def to_dict(self):
        return vars(self)

SEV_ORDER={"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}

class Scanner:
    def __init__(self, base_url, timeout=15, threads=10, auth_token=None,
                 cookie=None, delay=0, proxy=None, username=None, api_token=None):
        self.base=base_url.rstrip("/")
        self.timeout=timeout
        self.threads=threads
        self.delay=delay
        self.findings=[]
        self.sess=requests.Session()
        self.sess.verify=False
        self.sess.headers.update({
            "User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
            "Accept":"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language":"en-US,en;q=0.5",
        })
        if auth_token:
            self.sess.headers["Authorization"]=f"Bearer {auth_token}"
        if username and api_token:
            self.sess.auth=(username, api_token)
        if cookie:
            self.sess.headers["Cookie"]=cookie
        if proxy:
            self.sess.proxies={"http":proxy,"https":proxy}
        self.proxy=proxy
        self.is_cloud=None
        self.version=None
        self.server_headers={}
        self.waf_detected=False
        self.authenticated=False
        self.auth_user=None

    def add(self, category, severity, cve, title, url, details="", evidence="", confidence="HIGH"):
        self.findings.append(Finding(category,severity,cve,title,url,details,evidence,confidence))

    def is_auth_wall(self, response, strict=False):
        """Check if response is a login/auth gate."""
        return is_auth_wall(response, strict)


    def get(self, path_or_url, **kw):
        if self.delay: time.sleep(self.delay)
        url=path_or_url if path_or_url.startswith("http") else urljoin(self.base,path_or_url)
        try: return self.sess.get(url, timeout=self.timeout, allow_redirects=False, **kw), url
        except: return None, url

    def get_follow(self, path_or_url, **kw):
        """GET with redirect following — for final page analysis."""
        if self.delay: time.sleep(self.delay)
        url=path_or_url if path_or_url.startswith("http") else urljoin(self.base,path_or_url)
        try: return self.sess.get(url, timeout=self.timeout, allow_redirects=True, **kw), url
        except: return None, url

    def post(self, path, **kw):
        if self.delay: time.sleep(self.delay)
        url=urljoin(self.base,path)
        try: return self.sess.post(url, timeout=self.timeout, allow_redirects=False, **kw), url
        except: return None, url

    def head_req(self, path):
        url=urljoin(self.base,path)
        try: return self.sess.head(url, timeout=self.timeout, allow_redirects=False), url
        except: return None, url

    def check_alive(self):
        r,_=self.get("/")
        if not r: return False
        self.server_headers=dict(r.headers)
        return True

    def verify_auth(self):
        """Check if the current session is authenticated."""
        r,_=self.get("/rest/api/2/myself")
        if r and r.status_code==200:
            try:
                data=r.json()
                self.authenticated=True
                self.auth_user=data.get("displayName",data.get("name",data.get("accountId","Unknown")))
                return True, self.auth_user
            except: pass
        return False, None

    def detect_platform(self):
        """Detect Cloud vs Server/DC and version."""
        r,url=self.get("/rest/api/2/serverInfo")
        if r and r.status_code==200:
            try:
                d=r.json()
                self.version=d.get("version","")
                deploy=d.get("deploymentType","")
                self.is_cloud="Cloud" in deploy
                return d.get("serverTitle","Jira"), self.version, deploy
            except: pass
        r2,_=self.get("/login.jsp")
        if r2 and r2.status_code==200:
            m=re.search(r'version["\s:>]+(\d+\.\d+[\.\d]*)',r2.text or "",re.I)
            if m: self.version=m.group(1)
        if "atlassian.net" in self.base: self.is_cloud=True
        return None, self.version, "Cloud" if self.is_cloud else "Server/DC"

    def detect_waf(self):
        sigs={"Cloudflare":"cf-ray","Akamai":"x-akamai","Incapsula":"x-cdn",
              "AWS WAF":"x-amz","Fastly":"x-fastly","Sucuri":"x-sucuri"}
        hdrs=" ".join(f"{k}:{v}" for k,v in self.server_headers.items()).lower()
        detected=[name for name,sig in sigs.items() if sig in hdrs]
        if detected: self.waf_detected=True
        return ", ".join(detected) if detected else None

    def analyze_headers(self):
        """Check security headers."""
        missing=[]
        checks={"Strict-Transport-Security":"HSTS","Content-Security-Policy":"CSP",
                "X-Content-Type-Options":"X-Content-Type-Options",
                "X-Frame-Options":"X-Frame-Options","X-XSS-Protection":"X-XSS-Protection",
                "Referrer-Policy":"Referrer-Policy","Permissions-Policy":"Permissions-Policy"}
        lower_headers=[h.lower() for h in self.server_headers]
        for hdr,name in checks.items():
            if hdr.lower() not in lower_headers:
                missing.append(name)
        # Cookie security flags
        sc=self.server_headers.get("Set-Cookie","")
        if sc:
            issues=[]
            if "httponly" not in sc.lower(): issues.append("missing HttpOnly")
            if "secure" not in sc.lower(): issues.append("missing Secure")
            if "samesite" not in sc.lower(): issues.append("missing SameSite")
            if issues:
                self.add("Misconfiguration","LOW","N/A",
                         f"Cookie security flags: {', '.join(issues)}",self.base,f"Set-Cookie header present but flags missing")
        return missing

    def run_parallel(self, checks):
        """Run check functions in parallel."""
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futs={pool.submit(fn, self): fn.__doc__ or fn.__name__ for fn in checks}
            for f in as_completed(futs):
                try: f.result()
                except: pass

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: SEV_ORDER.get(f.severity,5))

    def summary_counts(self):
        c={s:0 for s in SEV_ORDER}
        for f in self.findings: c[f.severity]=c.get(f.severity,0)+1
        return c

    def save_json(self, path=None):
        ts=datetime.now().strftime("%Y%m%d_%H%M%S")
        path=path or f"jira_scan_{ts}.json"
        report={"target":self.base,"scan_time":datetime.now().isoformat(),
                "platform":"Cloud" if self.is_cloud else "Server/DC","version":self.version,
                "waf":self.waf_detected,"authenticated":self.authenticated,"auth_user":self.auth_user,
                "proxy":self.proxy,"total":len(self.findings),"summary":self.summary_counts(),
                "findings":[f.to_dict() for f in self.sorted_findings()]}
        with open(path,"w") as fp: json.dump(report,fp,indent=2)
        return path

    def save_html(self, path=None):
        ts=datetime.now().strftime("%Y%m%d_%H%M%S")
        path=path or f"jira_scan_{ts}.html"
        sc=self.summary_counts()
        rows=""
        for f in self.sorted_findings():
            sc_cls=f.severity.lower()
            conf_cls=f.confidence.lower() if hasattr(f,'confidence') else 'high'
            rows+=f'<tr class="{sc_cls}"><td><span class="badge {sc_cls}">{f.severity}</span></td><td>{f.cve}</td><td>{f.category}</td><td>{f.title}</td><td class="url"><a href="{f.url}" target="_blank">{f.url[:80]}</a></td><td>{f.details}</td><td><span class="conf conf-{conf_cls}">{f.confidence}</span></td></tr>\n'
        html=f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Jira Scan Report - {self.base}</title><style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a0f;color:#c9d1d9;min-height:100vh}}
.wrap{{max-width:1400px;margin:0 auto;padding:2rem}}
h1{{font-size:1.8rem;background:linear-gradient(135deg,#58a6ff,#bc8cff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:.5rem}}
.meta{{color:#8b949e;margin-bottom:1rem;font-size:.9rem}} .meta strong{{color:#c9d1d9}}
.auth-bar{{background:#161b22;border:1px solid #21262d;border-radius:10px;padding:.8rem 1.2rem;margin-bottom:1.5rem;font-size:.85rem;display:flex;gap:2rem;flex-wrap:wrap}}
.auth-bar .lbl{{color:#8b949e}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:1rem;margin-bottom:2rem}}
.card{{background:#161b22;border:1px solid #21262d;border-radius:12px;padding:1.5rem;text-align:center;transition:transform .2s}} .card:hover{{transform:translateY(-2px)}}
.card .num{{font-size:2rem;font-weight:700}} .card .lbl{{font-size:.8rem;text-transform:uppercase;letter-spacing:1px;color:#8b949e;margin-top:.25rem}}
.card.critical .num{{color:#ff4757}} .card.high .num{{color:#ff6b35}} .card.medium .num{{color:#ffa502}} .card.low .num{{color:#58a6ff}} .card.info .num{{color:#8b949e}}
table{{width:100%;border-collapse:collapse;background:#161b22;border-radius:12px;overflow:hidden;border:1px solid #21262d}}
th{{background:#1c2333;padding:.75rem 1rem;text-align:left;font-size:.8rem;text-transform:uppercase;letter-spacing:1px;color:#8b949e;border-bottom:2px solid #21262d}}
td{{padding:.75rem 1rem;border-bottom:1px solid #21262d;font-size:.85rem;vertical-align:top;max-width:300px;word-break:break-all}}
tr:hover{{background:#1c2333}} .url a{{color:#58a6ff;text-decoration:none}} .url a:hover{{text-decoration:underline}}
.badge{{padding:3px 10px;border-radius:20px;font-size:.7rem;font-weight:700;text-transform:uppercase}}
.badge.critical{{background:#ff475722;color:#ff4757;border:1px solid #ff475744}}
.badge.high{{background:#ff6b3522;color:#ff6b35;border:1px solid #ff6b3544}}
.badge.medium{{background:#ffa50222;color:#ffa502;border:1px solid #ffa50244}}
.badge.low{{background:#58a6ff22;color:#58a6ff;border:1px solid #58a6ff44}}
.badge.info{{background:#8b949e22;color:#8b949e;border:1px solid #8b949e44}}
.conf{{padding:2px 8px;border-radius:10px;font-size:.65rem;font-weight:600;text-transform:uppercase}}
.conf-high{{background:#2ea04322;color:#2ea043}} .conf-medium{{background:#ffa50222;color:#ffa502}} .conf-low{{background:#8b949e22;color:#8b949e}}
.empty{{text-align:center;padding:3rem;color:#8b949e}}
</style></head><body><div class="wrap">
<h1>Jira Vulnerability Scan Report</h1>
<div class="meta">Target: <strong>{self.base}</strong> &middot; Platform: {"Cloud" if self.is_cloud else "Server/DC"} &middot; Version: {self.version or "Unknown"} &middot; {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
<div class="auth-bar"><span><span class="lbl">Auth:</span> {"Authenticated as <strong>" + (self.auth_user or "?") + "</strong>" if self.authenticated else "Unauthenticated"}</span><span><span class="lbl">Proxy:</span> {self.proxy or "None"}</span><span><span class="lbl">WAF:</span> {"Detected" if self.waf_detected else "None"}</span></div>
<div class="cards">
<div class="card critical"><div class="num">{sc.get("CRITICAL",0)}</div><div class="lbl">Critical</div></div>
<div class="card high"><div class="num">{sc.get("HIGH",0)}</div><div class="lbl">High</div></div>
<div class="card medium"><div class="num">{sc.get("MEDIUM",0)}</div><div class="lbl">Medium</div></div>
<div class="card low"><div class="num">{sc.get("LOW",0)}</div><div class="lbl">Low</div></div>
<div class="card info"><div class="num">{sc.get("INFO",0)}</div><div class="lbl">Info</div></div>
</div>
{"<table><thead><tr><th>Severity</th><th>CVE</th><th>Category</th><th>Finding</th><th>URL</th><th>Details</th><th>Confidence</th></tr></thead><tbody>"+rows+"</tbody></table>" if rows else '<div class="empty">No findings - target appears hardened.</div>'}
</div></body></html>"""
        with open(path,"w",encoding="utf-8") as fp: fp.write(html)
        return path
