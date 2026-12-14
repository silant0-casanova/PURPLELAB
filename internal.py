from __future__ import annotations

import concurrent.futures
import ipaddress
import shutil
import socket
import threading
from typing import Any, Callable

from .netsafety import SafetyError

INTERNAL_PORTS = (22, 53, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8000, 8080, 8443, 9200)
RISKY_PORTS = (445, 3389, 9200, 5432, 3306)
MAX_WORKERS = 48
CONNECT_TIMEOUT = 0.45


def validate_internal_network(cidr: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise SafetyError(400, "Enter a valid IPv4 CIDR, for example 192.168.1.0/24.")
    if (network.version != 4 or not network.is_private or network.is_loopback or network.is_link_local
            or network.is_multicast or network.is_unspecified):
        raise SafetyError(403, "Internal discovery is restricted to private IPv4 lab networks.")
    if network.num_addresses > 256:
        raise SafetyError(400, "Maximum network size is /24 (256 addresses).")
    return network


def _probe_host(ip: str) -> dict[str, Any] | None:
    open_ports: list[int] = []
    for port in INTERNAL_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
                open_ports.append(port)
        except OSError:
            continue
    if not open_ports:
        return None
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        hostname = ""
    return {
        "ip": ip,
        "hostname": hostname,
        "open_ports": open_ports,
        "risk_note": "Open services discovered; verify necessity and restrict access by firewall.",
    }


_DEFAULT_PROBE = _probe_host


def run_internal_discovery(
    cidr: str,
    cancel: threading.Event | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> list[dict[str, Any]]:
    network = validate_internal_network(cidr)
    hosts = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
    total = len(hosts)

    # Use nmap fast scan when installed and _probe_host hasn't been monkeypatched
    if _probe_host is _DEFAULT_PROBE and shutil.which("nmap"):
        try:
            import nmap

            nm = nmap.PortScanner()
            ports_str = ",".join(map(str, INTERNAL_PORTS))
            nm.scan(hosts=str(network), arguments=f"-p {ports_str} -T4 -Pn --open")
            found: list[dict[str, Any]] = []
            for host in nm.all_hosts():
                if cancel is not None and cancel.is_set():
                    break
                open_ports = [p for p in nm[host].get("tcp", {}) if nm[host]["tcp"][p]["state"] == "open"]
                if open_ports:
                    try:
                        hostname = socket.gethostbyaddr(host)[0]
                    except (socket.herror, socket.gaierror, OSError):
                        hostname = ""
                    found.append({
                        "ip": host,
                        "hostname": hostname,
                        "open_ports": sorted(open_ports),
                        "risk_note": "Open services discovered; verify necessity and restrict access by firewall.",
                    })
            if progress:
                progress(total, total)
            found.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
            return found
        except Exception:
            pass  # Fall back to safe TCP connect discovery

    found = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {pool.submit(_probe_host, ip): ip for ip in hosts}
        for fut in concurrent.futures.as_completed(futures):
            if cancel is not None and cancel.is_set():
                for pending in futures:
                    pending.cancel()
                break
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                found.append(res)
            done += 1
            if progress and (done % 8 == 0 or done == total):
                progress(done, total)

    found.sort(key=lambda r: ipaddress.ip_address(r["ip"]))
    return found
