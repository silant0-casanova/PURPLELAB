from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from .analysis import explain_risk
from .core import audit, create_notification, db, now
from .internal import RISKY_PORTS

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")

SEVERITY_IMPACT = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 4,
    "info": 0,
}

AGENT_ONLINE_WINDOW = timedelta(minutes=5)

IDS_SCENARIOS: dict[str, dict[str, Any]] = {
    "ssh_bruteforce": {
        "id": "ssh_bruteforce",
        "name": "SSH Brute-Force Credential Attack",
        "description": "Simulates 40+ rapid failed SSH login attempts against a Linux server from an external IP.",
        "source": "IDS Simulator / auth.log",
        "severity": "high",
        "title": "Repeated failed SSH authentication",
        "details": "Simulated IDS alert: 42 failed SSH password attempts for user 'root' and 'admin' from 203.0.113.74 targeting 192.168.1.20 within 60s.",
        "source_ip": "203.0.113.74",
        "target_asset": "192.168.1.20",
        "threat_type": "Brute Force",
        "action_type": "block_ip",
    },
    "powershell_c2": {
        "id": "powershell_c2",
        "name": "Encoded PowerShell Dropper & C2",
        "description": "Simulates an obfuscated PowerShell -EncodedCommand execution followed by outbound C2 beacon.",
        "source": "IDS Simulator / Sysmon",
        "severity": "critical",
        "title": "Suspicious PowerShell encoded command execution",
        "details": "Simulated IDS alert: powershell.exe launched with -EncodedCommand payload by winword.exe on 192.168.1.10; attempted beacon to 198.51.100.77.",
        "source_ip": "198.51.100.77",
        "target_asset": "192.168.1.10",
        "threat_type": "Suspicious Execution",
        "action_type": "isolate_host",
    },
    "lateral_smb_rdp": {
        "id": "lateral_smb_rdp",
        "name": "SMB & RDP Lateral Movement Probe",
        "description": "Simulates internal east-west scanning and authentication probes over TCP/445 and TCP/3389.",
        "source": "IDS Simulator / Zeek",
        "severity": "high",
        "title": "SMB/RDP lateral movement activity detected",
        "details": "Simulated IDS alert: Internal host 192.168.1.77 probed SMB (445) and RDP (3389) administrative shares on 192.168.1.10.",
        "source_ip": "192.168.1.77",
        "target_asset": "192.168.1.10",
        "threat_type": "Lateral Movement",
        "action_type": "disable_port",
    },
    "port_sweep": {
        "id": "port_sweep",
        "name": "Internal TCP Port Sweep",
        "description": "Simulates rapid sequential port scanning across sensitive internal service ports.",
        "source": "IDS Simulator / Network Sensor",
        "severity": "medium",
        "title": "Internal TCP port scan sweep observed",
        "details": "Simulated IDS alert: Sequential SYN port scan from 192.168.1.91 targeting ports 22, 80, 445, 3306, 3389 on 192.168.1.35.",
        "source_ip": "192.168.1.91",
        "target_asset": "192.168.1.35",
        "threat_type": "Reconnaissance / Port Scan",
        "action_type": "block_ip",
    },
    "web_sqli": {
        "id": "web_sqli",
        "name": "Web SQL Injection Probe",
        "description": "Simulates UNION SELECT / boolean-based SQLi payloads against a staging web server.",
        "source": "IDS Simulator / WAF",
        "severity": "high",
        "title": "SQL injection attack attempt on web endpoint",
        "details": "Simulated IDS alert: Multiple SQL injection payloads (' OR 1=1-- / UNION SELECT) from 198.51.100.42 targeting 192.168.1.35/login.",
        "source_ip": "198.51.100.42",
        "target_asset": "192.168.1.35",
        "threat_type": "Web Application Attack",
        "action_type": "block_ip",
    },
    "data_exfil": {
        "id": "data_exfil",
        "name": "Anomalous Outbound Data Exfiltration",
        "description": "Simulates sustained large encrypted egress transfers to an untrusted external sink.",
        "source": "IDS Simulator / NetFlow",
        "severity": "critical",
        "title": "Anomalous outbound C2 data exfiltration",
        "details": "Simulated IDS alert: 480 MB outbound TLS transfer and DNS tunneling anomalies from 192.168.1.10 to untrusted host 203.0.113.99.",
        "source_ip": "203.0.113.99",
        "target_asset": "192.168.1.10",
        "threat_type": "Exfiltration / C2",
        "action_type": "isolate_host",
    },
}


def _extract_ips(text: str) -> list[str]:
    return _IPV4_RE.findall(text or "")


def _suggest_action_type(rule_ids: list[str], fallback: str = "manual") -> str:
    if "R-PS-ENC" in rule_ids or "R-EXFIL" in rule_ids or "R-PRIV-ESC" in rule_ids:
        return "isolate_host"
    if "R-BRUTE" in rule_ids or "R-PORT-SCAN" in rule_ids or "R-SQLI-WEB" in rule_ids:
        return "block_ip"
    if "R-RDP" in rule_ids or "R-SMB" in rule_ids or "R-DB" in rule_ids:
        return "disable_port"
    if "R-HEADERS" in rule_ids or "R-TLS" in rule_ids or "R-HTTP" in rule_ids:
        return "harden_config"
    return fallback


def process_security_event(
    source: str,
    severity: str,
    title: str,
    details: str = "",
    source_ip: str = "",
    target_asset: str = "",
    threat_type: str = "",
    is_simulated: bool = False,
    action_type: str = "",
    actor: str = "operator",
) -> dict[str, Any]:
    """Ingest an event and run the connected Detection -> Alert -> Incident -> Remediation pipeline."""
    sev = severity.lower().strip()
    if sev not in ("critical", "high", "medium", "low", "info"):
        raise ValueError("Invalid severity.")

    extracted = _extract_ips(f"{title} {details}")
    if not source_ip and extracted:
        source_ip = extracted[0]
    if not target_asset and len(extracted) >= 2:
        target_asset = extracted[1]
    elif not target_asset and extracted:
        target_asset = extracted[0]

    analysis = explain_risk(sev, title, details)
    mitre_list = analysis.get("mitre_attack") or []
    mitre_id = mitre_list[0]["id"] if mitre_list else ""
    mitre_name = mitre_list[0]["name"] if mitre_list else ""
    matched_rules = analysis.get("matched_rules") or []
    rule_str = ",".join(matched_rules)
    resolved_threat_type = threat_type or analysis.get("threat_type") or "Security Alert"
    impact = SEVERITY_IMPACT.get(sev, 0)
    confidence = "high" if matched_rules else "medium"
    sim_flag = 1 if (is_simulated or "synthetic" in details.lower() or "simulated" in details.lower()) else 0
    resolved_action_type = action_type or _suggest_action_type(matched_rules)

    ts = now()
    created_incident_id: int | None = None
    correlated_incident_id: int | None = None
    created_remediation_id: int | None = None
    event_status = "new"

    with db() as con:
        cur = con.execute(
            """INSERT INTO events(
                source, severity, title, details, status, created_at,
                source_ip, target_asset, threat_type, mitre_id, mitre_name,
                is_simulated, confidence, risk_score_impact, detection_rule
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                source, sev, title, details, event_status, ts,
                source_ip, target_asset, resolved_threat_type, mitre_id, mitre_name,
                sim_flag, confidence, impact, rule_str,
            ),
        )
        event_id = int(cur.lastrowid)

        # Determine whether Smart Incident Response should auto-escalate
        should_escalate = sev in ("critical", "high")
        if not should_escalate and sev == "medium" and (source_ip or target_asset):
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
            cnt = con.execute(
                """SELECT COUNT(*) FROM events
                   WHERE severity='medium' AND status!='resolved' AND created_at >= ?
                   AND ((source_ip != '' AND source_ip = ?) OR (target_asset != '' AND target_asset = ?))""",
                (cutoff, source_ip, target_asset),
            ).fetchone()[0]
            if cnt >= 3:
                should_escalate = True

        if should_escalate:
            # Correlate with an existing open incident on same target/MITRE or source IP
            existing = None
            if target_asset and mitre_id:
                existing = con.execute(
                    """SELECT id FROM incidents
                       WHERE status IN ('open','investigating') AND target_asset=? AND mitre_id=?
                       ORDER BY id DESC LIMIT 1""",
                    (target_asset, mitre_id),
                ).fetchone()
            if not existing and source_ip:
                existing = con.execute(
                    """SELECT id FROM incidents
                       WHERE status IN ('open','investigating') AND source_ip=?
                       ORDER BY id DESC LIMIT 1""",
                    (source_ip,),
                ).fetchone()

            playbook = analysis["next_steps"]
            if existing:
                correlated_incident_id = int(existing["id"])
                con.execute(
                    "UPDATE events SET incident_id=?, status='triaged' WHERE id=?",
                    (correlated_incident_id, event_id),
                )
                con.execute(
                    "UPDATE incidents SET updated_at=? WHERE id=?",
                    (ts, correlated_incident_id),
                )
                event_status = "triaged"
            else:
                sim_note = " [SIMULATED IDS SCENARIO]" if sim_flag else ""
                desc = (
                    f"Auto-generated by Detection Engine from event #{event_id}{sim_note}.\n"
                    f"Source: {source} | Source IP: {source_ip or 'N/A'} | Target: {target_asset or 'N/A'}\n"
                    f"MITRE ATT&CK: {mitre_id + ' (' + mitre_name + ')' if mitre_id else 'Unmapped'}\n\n"
                    f"Evidence: {details}\n\n"
                    f"Detection Rationale: {analysis['explanation']}"
                )
                inc_cur = con.execute(
                    """INSERT INTO incidents(
                        title, severity, description, status, created_at,
                        source_ip, target_asset, mitre_id, recommended_playbook, auto_created, updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,1,?)""",
                    (
                        title, sev, desc[:4000], "open", ts,
                        source_ip, target_asset, mitre_id, json.dumps(playbook), ts,
                    ),
                )
                created_incident_id = int(inc_cur.lastrowid)
                con.execute(
                    "UPDATE events SET incident_id=?, status='triaged' WHERE id=?",
                    (created_incident_id, event_id),
                )
                event_status = "triaged"

                # Suggest a linked remediation task if none is open for the same title+asset
                rem_asset = target_asset or source_ip or source
                rem_title = f"Respond to {resolved_threat_type}: {title[:100]}"
                dup_rem = con.execute(
                    "SELECT id FROM remediation_tasks WHERE asset=? AND title=? AND status IN ('pending','approved')",
                    (rem_asset, rem_title),
                ).fetchone()
                if not dup_rem:
                    rem_rec = " | ".join(playbook[:3])
                    rem_cur = con.execute(
                        """INSERT INTO remediation_tasks(
                            title, asset, recommendation, status, created_at, updated_at,
                            incident_id, priority, action_type
                        ) VALUES(?,?,?,?,?,?,?,?,?)""",
                        (rem_title, rem_asset, rem_rec, "pending", ts, ts, created_incident_id, sev, resolved_action_type),
                    )
                    created_remediation_id = int(rem_cur.lastrowid)

                create_notification(
                    con,
                    sev,
                    f"Auto-Incident #{created_incident_id}: {title}",
                    f"{resolved_threat_type} from {source_ip or 'unknown'} targeting {target_asset or 'unknown'}"
                    + (" (Simulated)" if sim_flag else ""),
                    "incident",
                    created_incident_id,
                )
        elif sev in ("critical", "high", "medium"):
            create_notification(
                con,
                sev,
                f"{sev.upper()} Alert: {title}",
                f"{resolved_threat_type} on {target_asset or source}" + (" (Simulated)" if sim_flag else ""),
                "event",
                event_id,
            )

    # Hash-chained audit logging (low/info keeps single audit entry for API compatibility)
    audit("event.ingest", f"#{event_id} {sev} {title} (src={source_ip or '-'} dst={target_asset or '-'})", actor=actor)
    if created_incident_id:
        audit("incident.auto_create", f"#{created_incident_id} {sev} from event #{event_id} ({mitre_id or 'no-mitre'})", actor="detection-engine")
    if created_remediation_id:
        audit("remediation.auto_suggest", f"#{created_remediation_id} for incident #{created_incident_id} ({resolved_action_type})", actor="detection-engine")

    return {
        "id": event_id,
        "status": event_status,
        "severity": sev,
        "source_ip": source_ip,
        "target_asset": target_asset,
        "threat_type": resolved_threat_type,
        "mitre_id": mitre_id,
        "mitre_name": mitre_name,
        "is_simulated": bool(sim_flag),
        "incident_id": created_incident_id or correlated_incident_id,
        "auto_created_incident": created_incident_id is not None,
        "correlated_incident": correlated_incident_id is not None,
        "remediation_id": created_remediation_id,
        "analysis": analysis,
    }


def _agent_online(last_seen: str) -> bool:
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(last_seen) < AGENT_ONLINE_WINDOW
    except ValueError:
        return False


def compute_device_risks(con: sqlite3.Connection | None = None) -> list[dict[str, Any]]:
    """Aggregate assets, internal hosts, and agents into unified device risk profiles (0-100)."""
    if con is None:
        with db() as own_con:
            return compute_device_risks(own_con)

    assets = [dict(r) for r in con.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()]
    ihosts = [dict(r) for r in con.execute("SELECT * FROM internal_hosts ORDER BY last_seen DESC").fetchall()]
    agents = [dict(r) for r in con.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()]
    events = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC").fetchall()]
    incidents = [dict(r) for r in con.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()]
    remediations = [dict(r) for r in con.execute("SELECT * FROM remediation_tasks ORDER BY id DESC").fetchall()]
    scans = [dict(r) for r in con.execute("SELECT * FROM scans WHERE id IN (SELECT MAX(id) FROM scans GROUP BY target)").fetchall()]

    devices: dict[str, dict[str, Any]] = {}

    def ensure_device(key: str, name: str = "") -> dict[str, Any]:
        k = (key or "").strip().lower()
        if k not in devices:
            devices[k] = {
                "id": k,
                "name": name or key,
                "host": key,
                "asset_type": "host",
                "environment": "lab",
                "owner": "",
                "status": "active",
                "open_ports": [],
                "risky_ports": [],
                "agent_online": None,
                "os_name": "",
                "events_count": 0,
                "unresolved_events": 0,
                "open_incidents": 0,
                "open_remediations": 0,
                "risk_score": 0,
                "risk_tier": "low",
                "factors": [],
                "sources": [],
                "last_seen": "",
            }
        elif name and devices[k]["name"] == devices[k]["host"]:
            devices[k]["name"] = name
        return devices[k]

    for a in assets:
        d = ensure_device(a["host"], a["name"])
        d["asset_type"] = a["asset_type"]
        d["environment"] = a["environment"]
        d["owner"] = a["owner"] or ""
        d["status"] = a["status"]
        d["sources"].append("asset_inventory")

    for h in ihosts:
        d = ensure_device(h["ip"], h["hostname"] or h["ip"])
        ports = json.loads(h.get("open_ports_json") or "[]")
        d["open_ports"] = sorted(set(d["open_ports"]) | set(ports))
        d["risky_ports"] = sorted(p for p in d["open_ports"] if p in RISKY_PORTS)
        d["last_seen"] = max(d["last_seen"], h.get("last_seen") or "")
        if h.get("status") != "active":
            d["status"] = h.get("status") or "not_seen"
        d["sources"].append("internal_discovery")

    for ag in agents:
        ips = [x.strip() for x in (ag.get("ip_addresses") or "").split(",") if x.strip()]
        matched_key = next((ip.lower() for ip in ips if ip.lower() in devices), None)
        key = matched_key or (ips[0] if ips else ag["hostname"])
        d = ensure_device(key, ag["hostname"])
        d["os_name"] = f"{ag['os_name']} {ag.get('os_version', '')}".strip()
        d["agent_online"] = _agent_online(ag["last_seen"])
        d["last_seen"] = max(d["last_seen"], ag["last_seen"])
        d["sources"].append("endpoint_agent")

    for ev in events:
        target = (ev.get("target_asset") or "").strip()
        if not target:
            continue
        d = ensure_device(target)
        d["events_count"] += 1
        if ev.get("status") != "resolved":
            d["unresolved_events"] += 1

    # Calculate deterministic, explainable 0-100 risk score per device
    for key, d in devices.items():
        score = 0
        factors: list[dict[str, Any]] = []

        # 1. Unresolved events targeting this device
        dev_events = [
            e for e in events
            if (e.get("target_asset") or "").strip().lower() == key
            or (d["name"] and (e.get("target_asset") or "").strip().lower() == d["name"].lower())
        ]
        crit_cnt = sum(1 for e in dev_events if e["severity"] == "critical" and e["status"] != "resolved")
        high_cnt = sum(1 for e in dev_events if e["severity"] == "high" and e["status"] != "resolved")
        med_cnt = sum(1 for e in dev_events if e["severity"] == "medium" and e["status"] != "resolved")
        low_cnt = sum(1 for e in dev_events if e["severity"] == "low" and e["status"] != "resolved")

        if crit_cnt:
            pts = min(crit_cnt * 30, 50)
            score += pts
            factors.append({"label": f"{crit_cnt} unresolved Critical security event(s)", "points": pts, "category": "events"})
        if high_cnt:
            pts = min(high_cnt * 20, 40)
            score += pts
            factors.append({"label": f"{high_cnt} unresolved High security event(s)", "points": pts, "category": "events"})
        if med_cnt:
            pts = min(med_cnt * 10, 25)
            score += pts
            factors.append({"label": f"{med_cnt} unresolved Medium security event(s)", "points": pts, "category": "events"})
        if low_cnt:
            pts = min(low_cnt * 4, 12)
            score += pts
            factors.append({"label": f"{low_cnt} unresolved Low security event(s)", "points": pts, "category": "events"})

        # 2. Open incidents targeting this device
        open_inc = [
            i for i in incidents
            if i["status"] != "closed" and (
                (i.get("target_asset") or "").strip().lower() == key
                or key in (i.get("description") or "").lower()
            )
        ]
        d["open_incidents"] = len(open_inc)
        if open_inc:
            pts = min(len(open_inc) * 20, 40)
            score += pts
            factors.append({"label": f"{len(open_inc)} open/active incident(s)", "points": pts, "category": "incidents"})

        # 3. Risky exposed ports
        if d["risky_ports"]:
            pts = min(len(d["risky_ports"]) * 10, 30)
            score += pts
            factors.append({"label": f"Risky open ports exposed: {d['risky_ports']}", "points": pts, "category": "network"})
        elif d["open_ports"]:
            pts = min(len(d["open_ports"]) * 2, 10)
            score += pts
            factors.append({"label": f"{len(d['open_ports'])} open TCP port(s) discovered", "points": pts, "category": "network"})

        # 4. External web scan findings matching host
        for sc in scans:
            if key in sc["target"].lower():
                findings = json.loads(sc.get("findings_json") or "[]")
                hi = sum(1 for f in findings if f.get("severity") in ("critical", "high"))
                me = sum(1 for f in findings if f.get("severity") == "medium")
                if hi or me:
                    pts = min(hi * 12 + me * 5, 25)
                    score += pts
                    factors.append({"label": f"External scan findings ({hi} high, {me} medium)", "points": pts, "category": "posture"})

        # 5. Agent offline / stale discovery host
        if d["agent_online"] is False:
            score += 8
            factors.append({"label": "Endpoint agent offline (>5 min without heartbeat)", "points": 8, "category": "health"})
        if d["status"] == "not_seen":
            score += 6
            factors.append({"label": "Host did not respond in latest internal discovery", "points": 6, "category": "health"})

        # 6. Pending remediation tasks
        open_rem = [
            r for r in remediations
            if r["status"] in ("pending", "approved") and r["asset"].strip().lower() == key
        ]
        d["open_remediations"] = len(open_rem)

        score = min(max(score, 0), 100)
        d["risk_score"] = score
        if score >= 80:
            d["risk_tier"] = "critical"
        elif score >= 55:
            d["risk_tier"] = "high"
        elif score >= 25:
            d["risk_tier"] = "medium"
        else:
            d["risk_tier"] = "low"
        if not factors:
            factors.append({"label": "No active threats or risky exposures detected", "points": 0, "category": "clean"})
        d["factors"] = factors
        d["sources"] = sorted(set(d["sources"]))

    result = list(devices.values())
    result.sort(key=lambda x: (-x["risk_score"], -x["open_incidents"], -x["unresolved_events"], x["host"]))
    return result
