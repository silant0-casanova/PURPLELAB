from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import subprocess
import json
import shutil
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlparse

CHECKS_VERSION = "0.3"
ALLOWED_PORTS: tuple[int, ...] = (80, 443)
USER_AGENT = f"PURPLELAB-Defensive-Posture-Check/{CHECKS_VERSION}"
TIMEOUT = 6

class SafetyError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

def valid_hostname(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if not host or any(c in host for c in "/\\@?#: \t\r\n"):
        raise SafetyError(400, "Enter a hostname only, without scheme, port, path, credentials, or query string.")
    if len(host) > 253:
        raise SafetyError(400, "Hostname is too long.")
    if not _HOST_RE.match(host):
        raise SafetyError(400, "Hostname contains invalid characters.")
    return host

def private_allowed() -> bool:
    return os.getenv("PURPLELAB_ALLOW_PRIVATE_TARGETS", "") == "1"

def blocked_reason(ip: str) -> str | None:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        return f"{addr} is a special-purpose address."
    if not addr.is_global and not private_allowed():
        return f"{addr} is not a public address."
    return None

def resolve_safe(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise SafetyError(400, "Hostname could not be resolved.")
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise SafetyError(400, "Hostname could not be resolved.")
    for ip in ips:
        reason = blocked_reason(ip)
        if reason:
            raise SafetyError(403, f"Target resolves to a blocked address: {reason}.")
    return ips[0]

def parse_target(url: str) -> tuple[str, str, int, str]:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SafetyError(400, "Only HTTP and HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise SafetyError(400, "URLs containing credentials are not accepted.")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise SafetyError(400, "Invalid port in URL.")
    if not parsed.hostname:
        raise SafetyError(400, "URL must include a hostname.")
    if port not in ALLOWED_PORTS:
        raise SafetyError(400, "Only standard HTTP/HTTPS ports 80 and 443 are allowed.")
    host = valid_hostname(parsed.hostname)
    return parsed.scheme, host, port, parsed.path or "/"

def format_url(scheme: str, host: str, port: int, path: str) -> str:
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}{'' if port == default else f':{port}'}{path}"

class _PinnedHTTPConnection(http.client.HTTPConnection):
    pinned_ip: str = ""
    def connect(self) -> None:
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    pinned_ip: str = ""
    def connect(self) -> None:
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _unverified_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def _pinned_opener(ip: str, ctx: ssl.SSLContext | None) -> urllib.request.OpenerDirector:
    def http_factory(host: str, **kw: Any) -> http.client.HTTPConnection:
        conn = _PinnedHTTPConnection(host, **kw)
        conn.pinned_ip = ip
        return conn
    def https_factory(host: str, **kw: Any) -> http.client.HTTPSConnection:
        conn = _PinnedHTTPSConnection(host, context=ctx or ssl.create_default_context(), **kw)
        conn.pinned_ip = ip
        return conn
    class _HTTP(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(http_factory, req)
    class _HTTPS(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(https_factory, req)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _HTTP(), _HTTPS(context=ctx), _NoRedirect())

def _finding(check_id: str, title: str, severity: str, evidence: str, recommendation: str,
             rationale: str, confidence: str = "high") -> dict[str, str]:
    return {
        "check_id": check_id,
        "check_version": CHECKS_VERSION,
        "title": title,
        "severity": severity,
        "evidence": evidence,
        "recommendation": recommendation,
        "rationale": rationale,
        "confidence": confidence,
        "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

_MISSING_HEADERS = [
    ("hdr.hsts", "strict-transport-security", "Missing HSTS header", "medium", True,
     "Without HSTS browsers can be downgraded to HTTP.",
     "Configure Strict-Transport-Security."),
    ("hdr.csp", "content-security-policy", "Missing Content-Security-Policy", "medium", False,
     "CSP is the main browser-side mitigation for XSS impact.",
     "Define a restrictive Content-Security-Policy."),
    ("hdr.xcto", "x-content-type-options", "Missing X-Content-Type-Options", "low", False,
     "Allows MIME sniffing.", "Set X-Content-Type-Options: nosniff."),
    ("hdr.referrer", "referrer-policy", "Missing Referrer-Policy", "low", False,
     "URLs may leak via Referer.", "Set a privacy-preserving Referrer-Policy."),
    ("hdr.permissions", "permissions-policy", "Missing Permissions-Policy", "low", False,
     "Browser features not restricted.", "Disable unnecessary features."),
]

def header_findings(scheme: str, status: str, headers: dict[str, str], cookies: list[str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for check_id, key, title, sev, https_only, rationale, fix in _MISSING_HEADERS:
        if https_only and scheme != "https":
            continue
        if key not in headers:
            out.append(_finding(check_id, title, sev, f"HTTP {status}; missing {key}", fix, rationale))
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not m or int(m.group(1)) < 15552000:
            out.append(_finding("hdr.hsts-weak", "HSTS max-age is short", "low", f"HSTS: {hsts[:120]}", "Use max-age >= 15552000.", "Short HSTS lifetime."))
    csp = headers.get("content-security-policy", "")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        out.append(_finding("hdr.csp-weak", "CSP allows unsafe-inline", "low", "CSP contains unsafe-*", "Remove unsafe keywords.", "Weakens CSP.", "medium"))
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        out.append(_finding("hdr.clickjacking", "No clickjacking protection", "medium", "Missing XFO/frame-ancestors", "Set frame-ancestors 'self'.", "Page may be embeddable.", "medium"))
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(key, "")
        if value and re.search(r"\d+\.\d+", value):
            out.append(_finding("hdr.version-disclosure", f"Version disclosure in {key}", "low", f"{key}: {value[:80]}", "Remove version info.", "Version banners help attackers."))
    if headers.get("access-control-allow-origin", "").strip() == "*":
        out.append(_finding("hdr.cors-wildcard", "Wildcard CORS", "low", "ACAO: *", "Restrict origins.", "Any origin can read responses.", "medium"))
    for raw in cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0][:60]
        attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing = []
        if scheme == "https" and "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if missing:
            sev = "medium" if "Secure" in missing else "low"
            out.append(_finding("cookie.flags", f"Cookie '{name}' missing {', '.join(missing)}", sev, f"Set-Cookie lacks: {', '.join(missing)}", "Set Secure, HttpOnly, SameSite.", "Cookie attributes limit theft.", "medium"))
    if scheme != "https":
        out.append(_finding("transport.http", "Target assessed over HTTP", "high", "URL uses http://", "Enable HTTPS.", "Traffic is unencrypted."))
    return out

def tls_findings(probe: dict[str, Any]) -> list[dict[str, str]]:
    if not probe["verified"]:
        return [_finding("tls.validation", "TLS certificate failed validation", "high", f"Error: {probe['error'][:160]}", "Install trusted cert.", "Clients will reject.")]
    cert = probe["cert"] or {}
    out: list[dict[str, str]] = []
    not_after = cert.get("notAfter")
    days = None
    if not_after:
        days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
        if days < 0:
            out.append(_finding("tls.expired", "TLS certificate expired", "high", f"notAfter: {not_after}", "Renew cert.", "Expired cert."))
        elif days < 30:
            sev = "high" if days < 7 else "medium"
            out.append(_finding("tls.expiring", f"TLS expires in {days} days", sev, f"notAfter: {not_after}", "Renew cert.", "Risk of outage."))
    evidence = f"{probe.get('version', 'TLS')} negotiated; cert valid" + (f" until {not_after} ({days} days)" if not_after else "")
    out.append(_finding("tls.summary", "TLS handshake verified", "info", evidence, "Keep TLS 1.2+.", "Informational."))
    return out

def _tls_probe(host: str, ip: str, port: int) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return {"verified": True, "cert": tls.getpeercert(), "version": tls.version()}
    except ssl.SSLCertVerificationError as exc:
        return {"verified": False, "error": exc.verify_message or str(exc)}
    except (ssl.SSLError, OSError) as exc:
        raise SafetyError(502, f"TLS handshake failed: {type(exc).__name__}")

def _fetch(url: str, ip: str, ctx: ssl.SSLContext | None) -> tuple[str, dict[str, str], list[str]]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    opener = _pinned_opener(ip, ctx)
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return str(response.status), {k.lower(): v for k, v in response.headers.items()}, response.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            loc = urlparse(exc.headers.get("Location", ""))
            dest = f"{loc.scheme}://{loc.netloc}" if loc.netloc else "another location"
            raise SafetyError(400, f"Redirect ({exc.code}) to {dest} detected; redirects are not followed.")
        return str(exc.code), {k.lower(): v for k, v in exc.headers.items()}, exc.headers.get_all("Set-Cookie") or []
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
        raise SafetyError(502, f"Could not complete safe HTTP check: {type(exc).__name__}")

def assess_target(scheme: str, host: str, port: int, path: str = "/") -> list[dict[str, str]]:
    ip = resolve_safe(host, port)
    findings: list[dict[str, str]] = []
    ctx: ssl.SSLContext | None = None
    if scheme == "https":
        probe = _tls_probe(host, ip, port)
        findings += tls_findings(probe)
        ctx = ssl.create_default_context() if probe["verified"] else _unverified_context()
    status, headers, cookies = _fetch(format_url(scheme, host, port, path), ip, ctx)
    findings += header_findings(scheme, status, headers, cookies)
    if not any(f["severity"] != "info" for f in findings):
        findings.append(_finding("baseline.pass", "Baseline checks passed", "info", f"HTTP {status}; no issues.", "Continue with authenticated review.", "No issue observed by limited checks.", "medium"))
    return findings

def _find_nmap_executable() -> str | None:
    """Locate Nmap on Windows and Unix without relying on python-nmap."""
    found = shutil.which("nmap") or shutil.which("nmap.exe")
    if found:
        return found
    if os.name == "nt":
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Nmap", "nmap.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Nmap", "nmap.exe"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
    return None


def run_nmap_scan(target_ip: str) -> dict[str, Any]:
    """Run a bounded TCP connect scan against one pre-authorized target."""
    try:
        target = target_ip.strip()
        if not target or any(ch in target for ch in "/\\@?# \t\r\n"):
            raise SafetyError(400, "Enter one IP address or hostname only.")
        try:
            ipaddress.ip_address(target)
            scan_target = target
        except ValueError:
            scan_target = valid_hostname(target)
        # Resolve and reject special/private targets unless private lab scanning is enabled.
        resolve_safe(scan_target, 80)
    except SafetyError as exc:
        return {"status": "error", "message": exc.detail}

    executable = _find_nmap_executable()
    if not executable:
        return {
            "status": "error",
            "message": "Nmap executable was not found. Install Nmap or add its folder to PATH.",
        }

    # XML output is parsed instead of relying on python-nmap, which is not a project dependency.
    command = [executable, "-sT", "-sV", "-F", "-T3", "--host-timeout", "120s", "-oX", "-", scan_target]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=135,
            check=False,
        )
        if completed.returncode != 0 and not completed.stdout.strip():
            message = completed.stderr.strip() or f"Nmap exited with code {completed.returncode}."
            return {"status": "error", "message": message[:1200]}
        root = ET.fromstring(completed.stdout)
        hosts: list[dict[str, Any]] = []
        for host_node in root.findall("host"):
            addresses = [node.get("addr", "") for node in host_node.findall("address")]
            hostnames = [node.get("name", "") for node in host_node.findall("hostnames/hostname")]
            ports: list[dict[str, Any]] = []
            for port_node in host_node.findall("ports/port"):
                state_node = port_node.find("state")
                if state_node is None or state_node.get("state") != "open":
                    continue
                service_node = port_node.find("service")
                service_node = service_node if service_node is not None else ET.Element("service")
                ports.append({
                    "port": int(port_node.get("portid", "0")),
                    "protocol": port_node.get("protocol", "tcp"),
                    "service": service_node.get("name", "unknown"),
                    "product": service_node.get("product", ""),
                    "version": service_node.get("version", ""),
                })
            hosts.append({"addresses": addresses, "hostnames": hostnames, "ports": ports})
        return {"status": "success", "target": scan_target, "hosts": hosts,
                "data": [port for host in hosts for port in host["ports"]]}
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": "Nmap scan timed out after 135 seconds."}
    except ET.ParseError:
        detail = (completed.stderr or completed.stdout or "No valid XML output from Nmap.").strip()
        return {"status": "error", "message": detail[:1200]}
    except Exception as exc:
        return {"status": "error", "message": str(exc)[:1200]}

def run_nuclei_scan(target_ip):
    try:
        cmd = ["nuclei", "-u", target_ip, "-json", "-silent", "-severity", "critical,high,medium"]
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = process.communicate()
        if process.returncode != 0 and not stdout:
            return {"status": "error", "message": f"Nuclei error: {stderr}"}
        vulnerabilities = []
        for line in stdout.strip().split('\n'):
            if line:
                try:
                    vuln = json.loads(line)
                    vulnerabilities.append({
                        "template_id": vuln.get("template-id"),
                        "name": vuln.get("info", {}).get("name"),
                        "severity": vuln.get("info", {}).get("severity"),
                        "matched_at": vuln.get("matched-at"),
                        "description": vuln.get("info", {}).get("description", "")
                    })
                except json.JSONDecodeError:
                    continue
        return {"status": "success", "vulnerabilities": vulnerabilities}
    except FileNotFoundError:
        return {"status": "error", "message": "Nuclei is not installed."}
    except Exception as e:
        return {"status": "error", "message": str(e)}