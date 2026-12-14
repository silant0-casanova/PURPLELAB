from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from .core import audit, create_notification, db, now

# Local CVE/CVSS 3.1 mapping catalog for port & web posture findings
PORT_CVE_CATALOG: dict[int, list[dict[str, Any]]] = {
    445: [
        {
            "cve_id": "CVE-2017-0144",
            "cvss_score": 9.8,
            "severity": "critical",
            "title": "SMBv1 Remote Code Execution Exposure Check (EternalBlue)",
            "description": "TCP/445 SMB is open. Confirm SMBv1 is disabled and MS17-010 patches are enforced.",
            "remediation": "Disable SMBv1, block TCP 445 across untrusted VLANs, and verify Windows patch baseline.",
        }
    ],
    3389: [
        {
            "cve_id": "CVE-2019-0708",
            "cvss_score": 9.8,
            "severity": "critical",
            "title": "RDP Pre-Authentication Exposure Check (BlueKeep)",
            "description": "TCP/3389 RDP is reachable. Verify NLA enforcement, MFA, and CredSSP/BlueKeep patching.",
            "remediation": "Require Network Level Authentication (NLA), place RDP behind VPN/jump host, and patch.",
        }
    ],
    22: [
        {
            "cve_id": "CVE-2024-6387",
            "cvss_score": 8.1,
            "severity": "high",
            "title": "OpenSSH Server Exposure Check (regreSSHion)",
            "description": "TCP/22 SSH is reachable. Confirm OpenSSH >= 9.8p1 and disable password authentication.",
            "remediation": "Upgrade OpenSSH, enforce SSH keys + MFA, and restrict access via firewall.",
        }
    ],
    3306: [
        {
            "cve_id": "CWE-284",
            "cvss_score": 7.5,
            "severity": "high",
            "title": "Exposed MySQL Database Port (3306)",
            "description": "Database port 3306 responded to network discovery; database ports should not be broadly reachable.",
            "remediation": "Bind MySQL to localhost/app VLAN and enforce TLS + least-privilege accounts.",
        }
    ],
    5432: [
        {
            "cve_id": "CWE-284",
            "cvss_score": 7.5,
            "severity": "high",
            "title": "Exposed PostgreSQL Port (5432)",
            "description": "PostgreSQL port 5432 is reachable on the network segment.",
            "remediation": "Restrict pg_hba.conf and firewall rules to application tier hosts only.",
        }
    ],
    9200: [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 9.0,
            "severity": "critical",
            "title": "Elasticsearch HTTP API Exposure / Log4j Verification",
            "description": "Port 9200 is open; verify Elasticsearch authentication, TLS, and JVM Log4j remediation.",
            "remediation": "Enable X-Pack security/TLS, bind internally, and upgrade to patched versions.",
        }
    ],
}

# Approximate SVG map coordinates (viewBox 0 0 800 380) for local offline Attack Map
_GEO_ANCHORS = [
    ("US / Lab-Test", 170, 145),
    ("DE / Lab-Test", 425, 118),
    ("NL / Lab-Test", 412, 114),
    ("RU / Lab-Test", 545, 95),
    ("CN / Lab-Test", 615, 155),
    ("BR / Lab-Test", 265, 255),
    ("GB / Lab-Test", 392, 112),
]

_TARGET_ANCHOR = {"name": "PURPLELAB SOC", "x": 455, "y": 152}


def _coord_for_ip(ip: str, ti_country: str = "") -> dict[str, Any]:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            # Place internal lab sources around the SOC hub
            h = sum(ord(c) for c in ip)
            return {"region": "Internal Lab LAN", "x": 420 + (h % 70), "y": 135 + ((h * 3) % 50), "internal": True}
    except ValueError:
        pass
    for label, x, y in _GEO_ANCHORS:
        if ti_country and ti_country.split("/")[0].strip().lower() in label.lower():
            return {"region": label, "x": x, "y": y, "internal": False}
    h = sum(ord(c) * (idx + 1) for idx, c in enumerate(ip or "0"))
    label, x, y = _GEO_ANCHORS[h % len(_GEO_ANCHORS)]
    return {"region": ti_country or label, "x": x + ((h % 19) - 9), "y": y + ((h % 15) - 7), "internal": False}


def build_attack_map() -> dict[str, Any]:
    with db() as con:
        events = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40").fetchall()]
        ti_rows = {r["indicator"]: dict(r) for r in con.execute("SELECT * FROM threat_intel").fetchall()}
        blocked = {r["indicator"] for r in con.execute("SELECT indicator FROM blocked_indicators WHERE status='active'").fetchall()}

    arcs: list[dict[str, Any]] = []
    sources: dict[str, dict[str, Any]] = {}
    for ev in events:
        sip = (ev.get("source_ip") or "").strip()
        if not sip:
            continue
        ti = ti_rows.get(sip)
        coord = _coord_for_ip(sip, ti["country"] if ti else "")
        arcs.append({
            "event_id": ev["id"],
            "source_ip": sip,
            "target_asset": ev.get("target_asset") or "SOC-Host",
            "severity": ev["severity"],
            "threat_type": ev.get("threat_type") or ev["title"],
            "mitre_id": ev.get("mitre_id") or "",
            "region": coord["region"],
            "x1": coord["x"],
            "y1": coord["y"],
            "x2": _TARGET_ANCHOR["x"],
            "y2": _TARGET_ANCHOR["y"],
            "is_blocked": sip in blocked,
            "ti_reputation": ti["reputation"] if ti else "unknown",
            "is_simulated": bool(ev.get("is_simulated")),
            "created_at": ev["created_at"],
        })
        src = sources.setdefault(
            sip,
            {
                "ip": sip,
                "region": coord["region"],
                "count": 0,
                "reputation": ti["reputation"] if ti else "unknown",
                "is_blocked": sip in blocked,
                "max_severity": ev["severity"],
            },
        )
        src["count"] += 1

    return {
        "hub": _TARGET_ANCHOR,
        "arcs": arcs[:20],
        "top_sources": sorted(sources.values(), key=lambda s: -s["count"])[:10],
    }


def lookup_indicator(indicator: str) -> dict[str, Any]:
    ind = indicator.strip().lower()
    with db() as con:
        ti = con.execute("SELECT * FROM threat_intel WHERE lower(indicator)=?", (ind,)).fetchone()
        blocked = con.execute("SELECT * FROM blocked_indicators WHERE lower(indicator)=? AND status='active'", (ind,)).fetchone()
        events = [
            dict(r) for r in con.execute(
                "SELECT id,severity,title,target_asset,created_at FROM events WHERE lower(source_ip)=? OR lower(details) LIKE ? ORDER BY id DESC LIMIT 10",
                (ind, f"%{ind}%"),
            ).fetchall()
        ]
    return {
        "indicator": ind,
        "known_ioc": dict(ti) if ti else None,
        "is_blocked": bool(blocked),
        "block_record": dict(blocked) if blocked else None,
        "related_events_count": len(events),
        "related_events": events,
    }


def run_cve_assessment() -> dict[str, Any]:
    created = 0
    with db() as con:
        ihosts = [dict(r) for r in con.execute("SELECT * FROM internal_hosts WHERE status='active'").fetchall()]
        scans = [dict(r) for r in con.execute("SELECT * FROM scans WHERE id IN (SELECT MAX(id) FROM scans GROUP BY target)").fetchall()]

        def insert_if_new(cve_id: str, cvss: float, sev: str, asset: str, port: int | None, title: str, desc: str, rem: str) -> None:
            nonlocal created
            dup = con.execute(
                "SELECT 1 FROM vulnerabilities WHERE cve_id=? AND asset=? AND status='open'",
                (cve_id, asset),
            ).fetchone()
            if not dup:
                con.execute(
                    "INSERT INTO vulnerabilities(cve_id,cvss_score,severity,asset,port,title,description,remediation,status,detected_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (cve_id, cvss, sev, asset, port, title, desc, rem, "open", now()),
                )
                created += 1

        for h in ihosts:
            ports = json.loads(h.get("open_ports_json") or "[]")
            for p in ports:
                for tpl in PORT_CVE_CATALOG.get(int(p), []):
                    insert_if_new(tpl["cve_id"], tpl["cvss_score"], tpl["severity"], h["ip"], int(p), tpl["title"], tpl["description"], tpl["remediation"])

        for s in scans:
            findings = json.loads(s.get("findings_json") or "[]")
            for f in findings:
                if f.get("severity") in ("critical", "high", "medium"):
                    cvss = 7.5 if f["severity"] == "high" else 5.3
                    cwe = "CWE-295" if "tls" in f.get("check_id", "") else "CWE-693"
                    insert_if_new(cwe, cvss, f["severity"], s["target"], None, f["title"], f["evidence"], f["recommendation"])

        all_vulns = [dict(r) for r in con.execute("SELECT * FROM vulnerabilities ORDER BY cvss_score DESC, id DESC").fetchall()]

    audit("vuln.assess", f"CVE/CVSS assessment ran; new={created}, total={len(all_vulns)}")
    return {"new_findings": created, "total_vulnerabilities": len(all_vulns), "items": all_vulns}


def collect_forensic_artifact(case_title: str, host: str, artifact_type: str, raw_evidence: str, actor: str = "operator") -> dict[str, Any]:
    digest = hashlib.sha256((raw_evidence or f"{case_title}:{host}:{now()}").encode("utf-8")).hexdigest()
    with db() as con:
        ti_list = [r["indicator"] for r in con.execute("SELECT indicator FROM threat_intel").fetchall()]
        matches = [ind for ind in ti_list if ind.lower() in (raw_evidence or "").lower()]
        # Also include matching IPs from recent events on that host
        ev_ips = con.execute(
            "SELECT DISTINCT source_ip FROM events WHERE (target_asset=? OR source_ip=?) AND source_ip!=''",
            (host, host),
        ).fetchall()
        for r in ev_ips:
            if r["source_ip"] in ti_list and r["source_ip"] not in matches:
                matches.append(r["source_ip"])

        cur = con.execute(
            """INSERT INTO forensic_artifacts(case_title,host,artifact_type,sha256,summary,ioc_matches_json,collected_by,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (case_title.strip(), host.strip(), artifact_type, digest, raw_evidence.strip()[:2000], json.dumps(matches), actor, now()),
        )
        aid = int(cur.lastrowid)
    audit("forensics.collect", f"artifact #{aid} ({artifact_type}) on {host} sha256={digest[:12]}...", actor=actor)
    return {"id": aid, "sha256": digest, "ioc_matches": matches}


def evaluate_user_activity(username: str, source_ip: str, target_host: str, action: str, hour_utc: int, status: str, is_simulated: bool = True) -> dict[str, Any]:
    score = 0
    reasons: list[str] = []
    if hour_utc < 6 or hour_utc >= 22:
        score += 30
        reasons.append(f"Off-hours activity ({hour_utc:02d}:00 UTC)")
    if status.lower() == "failed":
        score += 20
        reasons.append("Failed authentication attempt")
    if any(k in action.lower() for k in ("sudo", "admin", "priv", "escalation", "powershell")):
        score += 25
        reasons.append(f"Privileged/sensitive action: {action}")
    if username.lower().startswith(("svc", "service", "root", "admin")) and "login" in action.lower():
        score += 15
        reasons.append("Interactive login using privileged/service account")

    with db() as con:
        ti = con.execute("SELECT reputation,threat_family FROM threat_intel WHERE indicator=?", (source_ip.strip(),)).fetchone()
        if ti:
            score += 35
            reasons.append(f"Source IP matches Threat Intel IOC ({ti['reputation']}: {ti['threat_family']})")
        # Check whether user usually logs in from a different IP
        prior = con.execute("SELECT DISTINCT source_ip FROM user_activities WHERE username=?", (username.strip(),)).fetchall()
        if prior and source_ip not in {r["source_ip"] for r in prior}:
            score += 15
            reasons.append(f"New source IP {source_ip} not in user baseline")

        score = min(score, 100)
        if not reasons:
            reasons.append("Within normal behavioral baseline")

        cur = con.execute(
            """INSERT INTO user_activities(username,source_ip,target_host,action,hour_utc,status,anomaly_score,anomaly_reasons,is_simulated,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (username.strip(), source_ip.strip(), target_host.strip(), action.strip(), hour_utc, status.lower(), score, json.dumps(reasons), int(is_simulated), now()),
        )
        uid = int(cur.lastrowid)
        if score >= 70:
            create_notification(
                con,
                "high",
                f"UBA Anomaly: {username} (Score {score}/100)",
                "; ".join(reasons[:2]),
                "uba",
                uid,
            )
    audit("uba.record", f"{username} {action} from {source_ip} score={score}")
    return {"id": uid, "anomaly_score": score, "reasons": reasons}


def apply_response_action(action_type: str, indicator: str, reason: str, incident_id: int | None = None, actor: str = "admin") -> dict[str, Any]:
    ind = indicator.strip()
    if not ind:
        raise ValueError("Target indicator/host is required.")
    with db() as con:
        con.execute(
            """INSERT INTO blocked_indicators(indicator,indicator_type,reason,blocked_by,incident_id,status,created_at)
               VALUES(?,?,?,?,?,'active',?) ON CONFLICT(indicator) DO UPDATE SET
               reason=excluded.reason, blocked_by=excluded.blocked_by, incident_id=COALESCE(excluded.incident_id, blocked_indicators.incident_id),
               status='active'""",
            (ind, action_type, reason[:500], actor, incident_id, now()),
        )
        create_notification(con, "info", f"Response Enforced: {action_type}", f"Target `{ind}` marked active ({reason[:120]}).", "incident", incident_id)
    audit("response.enforce", f"{action_type} on {ind} (incident={incident_id or '-'})", actor=actor)
    return {"message": f"Automated defensive rule '{action_type}' enforced on '{ind}'."}


def get_endpoint_monitoring() -> list[dict[str, Any]]:
    with db() as con:
        agents = [dict(r) for r in con.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()]
        blocked = {r["indicator"] for r in con.execute("SELECT indicator FROM blocked_indicators WHERE status='active'").fetchall()}

    now_dt = datetime.now(timezone.utc)
    out: list[dict[str, Any]] = []
    for ag in agents:
        try:
            online = (now_dt - datetime.fromisoformat(ag["last_seen"])).total_seconds() < 300
        except ValueError:
            online = False
        meta = json.loads(ag.get("metadata_json") or "{}")
        out.append({
            "agent_id": ag["agent_id"],
            "hostname": ag["hostname"],
            "os_name": f"{ag['os_name']} {ag.get('os_version', '')}".strip(),
            "ip_addresses": ag["ip_addresses"],
            "last_seen": ag["last_seen"],
            "online": online,
            "isolated": ag["hostname"] in blocked or any(ip.strip() in blocked for ip in (ag["ip_addresses"] or "").split(",")),
            "processes": meta.get("processes") or [],
            "services": meta.get("services") or [],
            "listening_ports": meta.get("listening_ports") or [],
            "cpu_percent": meta.get("cpu_percent"),
            "memory_percent": meta.get("memory_percent"),
            "is_simulated_telemetry": False,
        })
    return out


def collect_local_host_telemetry(actor: str = "operator") -> dict[str, Any]:
    """Collect real OS, processes, listening TCP ports, CPU and RAM from the local machine."""
    from agents.endpoint_agent import collect
    from .detection import process_security_event
    from .internal import RISKY_PORTS

    data = collect()
    meta = data["metadata"]
    ports = meta.get("listening_ports") or []
    procs = meta.get("processes") or []
    ips = [x.strip() for x in (data.get("ip_addresses") or "").split(",") if x.strip()]
    primary_ip = ips[0] if ips else "127.0.0.1"
    ts = now()

    with db() as con:
        con.execute(
            """INSERT INTO endpoint_agents(agent_id,hostname,os_name,os_version,ip_addresses,last_seen,metadata_json)
               VALUES(?,?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET
               hostname=excluded.hostname, os_name=excluded.os_name, os_version=excluded.os_version,
               ip_addresses=excluded.ip_addresses, last_seen=excluded.last_seen, metadata_json=excluded.metadata_json""",
            (data["agent_id"], data["hostname"], data["os_name"], data["os_version"], data["ip_addresses"], ts, json.dumps(meta)),
        )
        con.execute(
            """INSERT OR IGNORE INTO assets(name,host,asset_type,environment,owner,status,created_at)
               VALUES(?,?,?,?,?,'active',?)""",
            (data["hostname"], primary_ip, "workstation" if "windows" in data["os_name"].lower() else "server", "local", actor, ts),
        )
        con.execute(
            """INSERT INTO internal_hosts(ip,hostname,open_ports_json,last_seen,first_seen,status,source)
               VALUES(?,?,?,?,?,'active','local-telemetry') ON CONFLICT(ip) DO UPDATE SET
               hostname=excluded.hostname, open_ports_json=excluded.open_ports_json, last_seen=excluded.last_seen, status='active'""",
            (primary_ip, data["hostname"], json.dumps(ports), ts, ts),
        )

    risky = sorted(p for p in ports if p in RISKY_PORTS)
    if risky:
        process_security_event(
            source="Local Endpoint Telemetry",
            severity="medium",
            title=f"Risky local listening ports on {data['hostname']}",
            details=f"Real host {data['hostname']} ({primary_ip}) has listening ports {risky} (all observed: {ports}).",
            source_ip=primary_ip,
            target_asset=primary_ip,
            threat_type="Exposed Service",
            is_simulated=False,
            actor=actor,
        )
    for pr in procs:
        if pr.get("suspicious"):
            process_security_event(
                source="Local Process Monitor",
                severity="high",
                title=f"Suspicious process observed: {pr['name']}",
                details=f"Real process PID {pr['pid']} ({pr['name']}) detected on {data['hostname']} ({primary_ip}).",
                source_ip=primary_ip,
                target_asset=primary_ip,
                threat_type="Suspicious Execution",
                is_simulated=False,
                actor=actor,
            )

    audit("endpoint.collect_local", f"{data['hostname']} ({primary_ip}) procs={len(procs)} ports={len(ports)}", actor=actor)
    return {
        "hostname": data["hostname"],
        "ip": primary_ip,
        "processes_count": len(procs),
        "listening_ports": ports,
        "cpu_percent": meta.get("cpu_percent"),
        "memory_percent": meta.get("memory_percent"),
    }


def reset_all_operational_data(actor: str = "admin") -> dict[str, str]:
    """Wipe all saved operational tables so the platform starts completely fresh."""
    tables = (
        "events", "incidents", "remediation_tasks", "scans", "internal_scans",
        "internal_hosts", "endpoint_agents", "assets", "scopes", "notifications",
        "threat_intel", "vulnerabilities", "forensic_artifacts", "user_activities",
        "blocked_indicators",
    )
    with db() as con:
        for t in tables:
            con.execute(f"DELETE FROM {t}")
    audit("system.reset", "All operational tables cleared for clean start", actor=actor)
    return {"message": "All saved operational data cleared. Platform is now completely fresh."}
