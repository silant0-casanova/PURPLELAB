from __future__ import annotations

from html import escape as html_escape
import csv
import io
import ipaddress
import json
import logging
import os
import secrets
import shutil
import sqlite3
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analysis import ExploitEngine, explain_risk
from .auth import authenticate_user, create_user, enable_user_mfa, ensure_default_admin, resolve_session_token, setup_user_mfa
from .copilot import answer_copilot_query, execute_copilot_action
from .core import STATIC_DIR, VERSION, audit, create_notification, db, db_path, init_db, now, rows, verify_audit_chain
from .detection import AGENT_ONLINE_WINDOW, IDS_SCENARIOS, compute_device_risks, process_security_event
from .internal import INTERNAL_PORTS, RISKY_PORTS, run_internal_discovery, validate_internal_network
from .netsafety import SafetyError, assess_target, format_url, parse_target, run_nmap_scan, run_nuclei_scan, valid_hostname
from .soc_modules import apply_response_action, build_attack_map, collect_forensic_artifact, collect_local_host_telemetry, evaluate_user_activity, get_endpoint_monitoring, lookup_indicator, reset_all_operational_data, run_cve_assessment

log = logging.getLogger("purplelab")
exploiter = ExploitEngine(password=os.getenv("MSF_PASSWORD", "msf_password"))


@asynccontextmanager
async def lifespan(application):
    init_db()
    yield


app = FastAPI(
    title="PURPLELAB API",
    description="Integrated Cyber Operations & IDS Simulation Platform",
    version=VERSION,
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.exception_handler(SafetyError)
async def safety_error_handler(request: Request, exc: SafetyError):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


def allowed_hosts() -> set[str]:
    extra = {x.strip().lower() for x in os.getenv("PURPLELAB_ALLOWED_HOSTS", "").split(",") if x.strip()}
    return {"127.0.0.1", "localhost", "::1"} | extra


def _hostname_of(value: str) -> str:
    try:
        return (urlparse("//" + value).hostname or "").lower()
    except ValueError:
        return ""


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
NO_ADMIN_TOKEN = {"/api/health", "/api/agent/heartbeat", "/api/auth/login"}
NO_CSRF_HEADER = {"/api/agent/heartbeat"}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if _hostname_of(request.headers.get("host", "")) not in allowed_hosts():
        return JSONResponse({"detail": "Host header not allowed."}, status_code=400)
    request.state.role = "admin"
    if path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin and (urlparse(origin).hostname or "").lower() not in allowed_hosts():
            return JSONResponse({"detail": "Cross-origin request blocked."}, status_code=403)
        if (
            request.method not in SAFE_METHODS
            and path not in NO_CSRF_HEADER
            and request.headers.get("x-purplelab-csrf") != "1"
        ):
            return JSONResponse({"detail": "Missing X-PURPLELAB-CSRF header."}, status_code=403)
        admin = os.getenv("PURPLELAB_ADMIN_TOKEN", "")
        analyst = os.getenv("PURPLELAB_ANALYST_TOKEN", "")
        supplied = request.headers.get("authorization", "")
        tok = supplied[7:] if supplied.startswith("Bearer ") else ""
        sess_user = resolve_session_token(tok) if tok else None
        request.state.user = sess_user
        if admin and path not in NO_ADMIN_TOKEN:
            if tok and secrets.compare_digest(tok.encode(), admin.encode()):
                request.state.role = "admin"
            elif analyst and tok and secrets.compare_digest(tok.encode(), analyst.encode()):
                request.state.role = "analyst"
            elif sess_user:
                request.state.role = sess_user["role"]
            else:
                return JSONResponse(
                    {"detail": "Admin token required."},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
        elif not admin:
            if sess_user:
                request.state.role = sess_user["role"]
            else:
                hdr_role = (request.headers.get("x-purplelab-role") or "admin").strip().lower()
                request.state.role = "analyst" if hdr_role == "analyst" else "admin"

    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers[k] = v
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if path not in ("/docs", "/redoc", "/openapi.json"):
        response.headers["Content-Security-Policy"] = CSP
    return response


def _require_admin(request: Request) -> None:
    if getattr(request.state, "role", "admin") != "admin":
        raise HTTPException(403, "Admin role required for this privileged action.")


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=253)
    asset_type: str = Field(default="server", max_length=40)
    environment: str = Field(default="lab", max_length=40)
    owner: str = Field(default="", max_length=100)


class ScopeIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=253)
    protocol: str = "https"
    approved_by: str = Field(min_length=1, max_length=100)
    authorization_note: str = Field(min_length=8, max_length=500)
    authorized: bool = False


class ScanIn(BaseModel):
    url: str = Field(min_length=8, max_length=500)
    confirm_authorized: bool = False


class EventIn(BaseModel):
    source: str = Field(min_length=1, max_length=120)
    severity: str = "low"
    title: str = Field(min_length=1, max_length=200)
    details: str = Field(default="", max_length=4000)
    source_ip: str = Field(default="", max_length=64)
    target_asset: str = Field(default="", max_length=150)
    threat_type: str = Field(default="", max_length=100)
    is_simulated: bool = False


class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    severity: str = "medium"
    description: str = Field(min_length=1, max_length=4000)
    source_ip: str = Field(default="", max_length=64)
    target_asset: str = Field(default="", max_length=150)


class IncidentRespondIn(BaseModel):
    status: str = Field(min_length=1, max_length=30)
    note: str = Field(default="", max_length=1000)
    create_remediation: bool = False


class StatusIn(BaseModel):
    status: str = Field(min_length=1, max_length=30)


class RemediationStatusIn(BaseModel):
    status: str = Field(min_length=1, max_length=30)
    verification_note: str = Field(default="", max_length=1000)


class RemediationIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    asset: str = Field(min_length=1, max_length=253)
    recommendation: str = Field(min_length=1, max_length=4000)
    priority: str = Field(default="medium", max_length=20)


class InternalScanIn(BaseModel):
    cidr: str = Field(min_length=7, max_length=18)
    confirm_authorized: bool = False


class AgentHeartbeatIn(BaseModel):
    agent_id: str = Field(min_length=3, max_length=100)
    hostname: str = Field(min_length=1, max_length=150)
    os_name: str = Field(min_length=1, max_length=100)
    os_version: str = Field(default="", max_length=200)
    ip_addresses: str = Field(default="", max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RealScanIn(BaseModel):
    target: str = Field(min_length=1, max_length=253)


class ExploitIn(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    os_type: str = "windows"


class SimulateIn(BaseModel):
    scenario_id: str = Field(min_length=1, max_length=64)


class CopilotChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    context_type: str = Field(default="", max_length=40)
    context_id: int | None = None


class CopilotExecuteIn(BaseModel):
    action: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    confirmed: bool = False


class RestoreIn(BaseModel):
    assets: list[dict[str, Any]] = Field(default_factory=list)
    scopes: list[dict[str, Any]] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)
    incidents: list[dict[str, Any]] = Field(default_factory=list)
    remediation_tasks: list[dict[str, Any]] = Field(default_factory=list)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)
    otp_code: str = Field(default="", max_length=12)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(default="analyst", max_length=20)


class MfaVerifyIn(BaseModel):
    user_id: int | None = None
    code: str = Field(min_length=6, max_length=12)


class ThreatIntelIn(BaseModel):
    indicator: str = Field(min_length=2, max_length=253)
    indicator_type: str = Field(default="ip", max_length=20)
    reputation: str = Field(default="malicious", max_length=30)
    confidence: int = Field(default=85, ge=1, le=100)
    threat_family: str = Field(default="", max_length=120)
    country: str = Field(default="External", max_length=60)
    notes: str = Field(default="", max_length=500)


class ForensicCollectIn(BaseModel):
    case_title: str = Field(min_length=2, max_length=160)
    host: str = Field(min_length=1, max_length=150)
    artifact_type: str = Field(default="process_memory_meta", max_length=50)
    raw_evidence: str = Field(min_length=4, max_length=4000)


class UbaRecordIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    source_ip: str = Field(min_length=3, max_length=64)
    target_host: str = Field(min_length=1, max_length=150)
    action: str = Field(min_length=1, max_length=120)
    hour_utc: int = Field(default=12, ge=0, le=23)
    status: str = Field(default="success", max_length=20)


class ResponseEnforceIn(BaseModel):
    action_type: str = Field(min_length=2, max_length=40)
    indicator: str = Field(min_length=1, max_length=253)
    reason: str = Field(min_length=3, max_length=500)
    incident_id: int | None = None
    confirmed: bool = False


Limit = Query(200, ge=1, le=1000)


def scope_protocol(host: str) -> str | None:
    with db() as con:
        found = con.execute("SELECT protocol FROM scopes WHERE hostname=?", (host,)).fetchone()
    if found:
        return found["protocol"]
    env_hosts = {x.strip().lower() for x in os.getenv("ALLOWED_TARGETS", "").split(",") if x.strip()}
    return "both" if host in env_hosts else None


def allowed_host(host: str) -> bool:
    return scope_protocol(host) is not None


@app.get("/")
def home():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "app": "PURPLELAB",
        "version": VERSION,
        "time": now(),
        "auth_required": bool(os.getenv("PURPLELAB_ADMIN_TOKEN")),
    }


@app.get("/api/auth/role")
def auth_role(request: Request):
    return {
        "role": getattr(request.state, "role", "admin"),
        "auth_required": bool(os.getenv("PURPLELAB_ADMIN_TOKEN")),
    }


def _agent_online(last_seen: str) -> bool:
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(last_seen) < AGENT_ONLINE_WINDOW
    except ValueError:
        return False


@app.get("/api/dashboard")
def dashboard():
    with db() as con:
        agents = [r["last_seen"] for r in con.execute("SELECT last_seen FROM endpoint_agents")]
        return {
            "assets": con.execute("SELECT COUNT(*) FROM assets").fetchone()[0],
            "scans": con.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
            "events": con.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "open_incidents": con.execute("SELECT COUNT(*) FROM incidents WHERE status!='closed'").fetchone()[0],
            "high_events": con.execute("SELECT COUNT(*) FROM events WHERE severity IN ('high','critical') AND status='new'").fetchone()[0],
            "internal_hosts": con.execute("SELECT COUNT(*) FROM internal_hosts WHERE status='active'").fetchone()[0],
            "not_seen_hosts": con.execute("SELECT COUNT(*) FROM internal_hosts WHERE status!='active'").fetchone()[0],
            "agents": len(agents),
            "agents_online": sum(1 for a in agents if _agent_online(a)),
            "open_remediation": con.execute("SELECT COUNT(*) FROM remediation_tasks WHERE status IN ('pending','approved')").fetchone()[0],
            "recent_events": [dict(x) for x in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 5").fetchall()],
        }


def _parse_dt(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@app.get("/api/analytics/overview")
def analytics_overview(window: str = Query("7d", pattern="^(1h|24h|7d|30d)$")):
    utc_now = datetime.now(timezone.utc)
    day_ago = utc_now - timedelta(hours=24)
    two_days_ago = utc_now - timedelta(hours=48)
    week_ago = utc_now - timedelta(days=7)
    two_weeks_ago = utc_now - timedelta(days=14)
    win_delta = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}[window]
    win_start = utc_now - win_delta

    with db() as con:
        events = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC").fetchall()]
        incidents = [dict(r) for r in con.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()]
        agents = [dict(r) for r in con.execute("SELECT * FROM endpoint_agents").fetchall()]
        scans_cnt = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        assets_cnt = con.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        open_rem = con.execute("SELECT COUNT(*) FROM remediation_tasks WHERE status IN ('pending','approved')").fetchone()[0]
        done_rem = con.execute("SELECT COUNT(*) FROM remediation_tasks WHERE status='completed'").fetchone()[0]
        unread_notifs = con.execute("SELECT COUNT(*) FROM notifications WHERE is_read=0").fetchone()[0]
        blocked_cnt = con.execute("SELECT COUNT(*) FROM blocked_indicators WHERE status='active'").fetchone()[0]
        open_vulns = con.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status='open'").fetchone()[0]
        devices = compute_device_risks(con)

    chain = verify_audit_chain()

    ev_24h = 0
    ev_prev_24h = 0
    ev_7d = 0
    ev_prev_7d = 0
    ev_win = 0
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    type_counts: dict[str, int] = {}
    mitre_map: dict[str, dict[str, Any]] = {}

    days_order = [(utc_now - timedelta(days=offset)).date() for offset in range(6, -1, -1)]
    day_buckets = {
        d.isoformat(): {"date": d.isoformat(), "label": d.strftime("%a %d"), "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
        for d in days_order
    }

    # 8 evenly spaced buckets for Threat Activity Overview spline chart across selected window
    bucket_count = 8
    step_sec = win_delta.total_seconds() / bucket_count
    activity_series = []
    for idx in range(bucket_count):
        b_end = win_start + timedelta(seconds=step_sec * (idx + 1))
        lbl = b_end.strftime("%H:%M") if window in ("1h", "24h") else b_end.strftime("%b %d")
        activity_series.append({"label": lbl, "threats": 0, "blocked": 0})

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    for ev in events:
        sev = (ev.get("severity") or "low").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        ttype = ev.get("threat_type") or "General Alert"
        type_counts[ttype] = type_counts.get(ttype, 0) + 1

        mid = ev.get("mitre_id") or ""
        if mid:
            entry = mitre_map.setdefault(
                mid,
                {"id": mid, "name": ev.get("mitre_name") or ttype, "count": 0, "max_severity": "low"},
            )
            entry["count"] += 1
            if sev_rank.get(sev, 0) > sev_rank.get(entry["max_severity"], 0):
                entry["max_severity"] = sev

        dt = _parse_dt(ev.get("created_at") or "")
        if dt:
            if dt >= win_start:
                ev_win += 1
                pos = min(bucket_count - 1, max(0, int((dt - win_start).total_seconds() // step_sec)))
                activity_series[pos]["threats"] += 1
                if ev.get("status") in ("triaged", "resolved"):
                    activity_series[pos]["blocked"] += 1
            if dt >= day_ago:
                ev_24h += 1
            elif dt >= two_days_ago:
                ev_prev_24h += 1
            if dt >= week_ago:
                ev_7d += 1
            elif dt >= two_weeks_ago:
                ev_prev_7d += 1
            dkey = dt.date().isoformat()
            if dkey in day_buckets:
                b = day_buckets[dkey]
                b[sev if sev in ("critical", "high", "medium", "low") else "low"] += 1
                b["total"] += 1

    inc_open = sum(1 for i in incidents if i["status"] != "closed")
    inc_contained_closed = sum(1 for i in incidents if i["status"] in ("contained", "closed"))
    inc_24h = sum(1 for i in incidents if (_parse_dt(i["created_at"]) or datetime.min.replace(tzinfo=timezone.utc)) >= day_ago)
    inc_prev_24h = sum(
        1 for i in incidents
        if two_days_ago <= (_parse_dt(i["created_at"]) or datetime.min.replace(tzinfo=timezone.utc)) < day_ago
    )
    crit_high_active = sum(1 for e in events if e["severity"] in ("critical", "high") and e["status"] != "resolved")
    resolved_ev = sum(1 for e in events if e["status"] == "resolved")
    blocked_total = blocked_cnt + inc_contained_closed + resolved_ev

    avg_risk = round(sum(d["risk_score"] for d in devices) / len(devices)) if devices else 0
    agents_online = sum(1 for a in agents if _agent_online(a["last_seen"]))
    at_risk_devs = sum(1 for d in devices if d["risk_score"] >= 55)
    offline_devs = sum(1 for d in devices if d["agent_online"] is False or d["status"] == "not_seen")
    online_devs = max(0, len(devices) - offline_devs)

    # Honest Security Posture breakdown computed from real system state
    risky_ports_cnt = sum(len(d["risky_ports"]) for d in devices)
    net_sec = max(25, min(100, 96 - risky_ports_cnt * 7 - blocked_cnt * 0))
    ep_sec = max(30, min(100, round(92 - (offline_devs * 8) - (crit_high_active * 4))))
    app_sec = max(30, min(100, round(95 - open_vulns * 6)))
    data_prot = max(40, min(100, (95 if chain["ok"] else 45) - (open_rem * 2) + min(done_rem * 2, 5)))
    overall_posture = round((net_sec + ep_sec + app_sec + data_prot) / 4)

    try:
        du = shutil.disk_usage(str(db_path().parent))
        disk_pct = round((du.used / du.total) * 100) if du.total else 0
    except Exception:
        disk_pct = 0
    try:
        db_kb = round(db_path().stat().st_size / 1024, 1)
    except Exception:
        db_kb = 0.0

    cpu_vals = []
    mem_vals = []
    for ag in agents:
        try:
            meta = json.loads(ag.get("metadata_json") or "{}")
            if isinstance(meta.get("cpu_percent"), (int, float)):
                cpu_vals.append(meta["cpu_percent"])
            if isinstance(meta.get("memory_percent"), (int, float)):
                mem_vals.append(meta["memory_percent"])
        except Exception:
            pass

    return {
        "window": window,
        "kpis": {
            "total_events": len(events),
            "events_in_window": ev_win,
            "events_24h": ev_24h,
            "events_delta_24h": ev_24h - ev_prev_24h,
            "events_7d": ev_7d,
            "events_delta_7d": ev_7d - ev_prev_7d,
            "open_incidents": inc_open,
            "incidents_delta_24h": inc_24h - inc_prev_24h,
            "critical_high_active": crit_high_active,
            "blocked_attacks": blocked_total,
            "avg_risk_score": avg_risk,
            "assets_total": max(assets_cnt, len(devices)),
            "scans_completed": scans_cnt,
            "open_remediation": open_rem,
            "unread_notifications": unread_notifs,
        },
        "activity_series": activity_series,
        "attacks_7d": [day_buckets[d.isoformat()] for d in days_order],
        "security_posture": {
            "overall": overall_posture,
            "network_security": net_sec,
            "endpoint_security": ep_sec,
            "application_security": app_sec,
            "data_protection": data_prot,
        },
        "network_assets_summary": {
            "total": len(devices),
            "online": online_devs,
            "offline": offline_devs,
            "at_risk": at_risk_devs,
        },
        "threat_distribution": {
            "by_severity": sev_counts,
            "by_type": sorted(
                [{"type": k, "count": v} for k, v in type_counts.items()],
                key=lambda x: -x["count"],
            )[:5],
        },
        "mitre_summary": sorted(mitre_map.values(), key=lambda x: (-x["count"], -sev_rank.get(x["max_severity"], 0))),
        "top_risky_devices": devices[:6],
        "latest_threats": events[:10],
        "system_health": {
            "api": "online",
            "database": "healthy",
            "db_size_kb": db_kb,
            "disk_used_pct": disk_pct,
            "detection_engine": "active",
            "audit_chain": "intact" if chain["ok"] else "broken",
            "audit_entries": chain["entries"],
            "agents_online": agents_online,
            "agents_total": len(agents),
            "cpu_percent": round(sum(cpu_vals) / len(cpu_vals)) if cpu_vals else None,
            "memory_percent": round(sum(mem_vals) / len(mem_vals)) if mem_vals else None,
            "nmap_installed": bool(shutil.which("nmap")),
            "nuclei_installed": bool(shutil.which("nuclei")),
            "msfrpc_online": exploiter.client is not None,
        },
    }


@app.get("/api/assets")
def get_assets():
    return rows("SELECT * FROM assets ORDER BY id DESC")


@app.post("/api/assets")
def add_asset(item: AssetIn):
    host = item.host.strip()
    with db() as con:
        try:
            cur = con.execute(
                "INSERT INTO assets(name,host,asset_type,environment,owner,created_at) VALUES(?,?,?,?,?,?)",
                (item.name.strip(), host, item.asset_type, item.environment, item.owner, now()),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "An asset with this host already exists.")
        new_id = cur.lastrowid
    audit("asset.add", f"{item.name.strip()} ({host})")
    return {"id": new_id, "message": "Asset added."}


@app.get("/api/devices")
def get_devices():
    return compute_device_risks()


@app.get("/api/devices/{identifier}")
def get_device_detail(identifier: str):
    key = identifier.strip().lower()
    with db() as con:
        devices = compute_device_risks(con)
        device = next((d for d in devices if d["id"] == key or d["host"].lower() == key or d["name"].lower() == key), None)
        if not device:
            raise HTTPException(404, "Device not found.")
        host_l = device["host"].lower()
        name_l = device["name"].lower()
        all_events = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()]
        dev_events = [
            e for e in all_events
            if (e.get("target_asset") or "").strip().lower() in (host_l, name_l)
            or (e.get("source_ip") or "").strip().lower() == host_l
        ]
        all_inc = [dict(r) for r in con.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 100").fetchall()]
        dev_incidents = [
            i for i in all_inc
            if (i.get("target_asset") or "").strip().lower() in (host_l, name_l)
            or host_l in (i.get("description") or "").lower()
        ]
        all_rem = [dict(r) for r in con.execute("SELECT * FROM remediation_tasks ORDER BY id DESC LIMIT 100").fetchall()]
        dev_rems = [r for r in all_rem if r["asset"].strip().lower() in (host_l, name_l)]
    return {
        "device": device,
        "events": dev_events,
        "incidents": dev_incidents,
        "remediations": dev_rems,
    }


@app.get("/api/scopes")
def get_scopes():
    return rows("SELECT * FROM scopes ORDER BY id DESC")


@app.post("/api/scopes")
def add_scope(item: ScopeIn, request: Request):
    _require_admin(request)
    if not item.authorized:
        raise HTTPException(400, "You must explicitly confirm written authorization.")
    host = valid_hostname(item.hostname)
    if item.protocol not in ("http", "https", "both"):
        raise HTTPException(400, "Protocol must be http, https, or both.")
    with db() as con:
        try:
            cur = con.execute(
                "INSERT INTO scopes(hostname,protocol,approved_by,authorization_note,created_at) VALUES(?,?,?,?,?)",
                (host, item.protocol, item.approved_by, item.authorization_note, now()),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "This hostname is already registered.")
        new_id = cur.lastrowid
    audit("scope.add", f"{host} protocol={item.protocol} approved_by={item.approved_by}")
    return {"id": new_id, "message": "Authorized scope registered."}


@app.post("/api/scans")
def run_scan(item: ScanIn, request: Request):
    _require_admin(request)
    if not item.confirm_authorized:
        raise HTTPException(400, "Explicit authorization confirmation is required.")
    scheme, host, port, path = parse_target(item.url)
    protocol = scope_protocol(host)
    if protocol is None:
        raise HTTPException(403, "Add this exact hostname to Authorized Scope before scanning.")
    if protocol != "both" and protocol != scheme:
        raise HTTPException(403, f"Authorized scope for {host} only covers {protocol.upper()}.")
    target = format_url(scheme, host, port, path)
    findings = assess_target(scheme, host, port, path)
    with db() as con:
        cur = con.execute(
            "INSERT INTO scans(target,status,findings_json,started_at) VALUES(?,?,?,?)",
            (target, "completed", json.dumps(findings), now()),
        )
        scan_id = cur.lastrowid
        for finding in findings:
            if finding["severity"] in ("critical", "high", "medium"):
                duplicate = con.execute(
                    "SELECT 1 FROM remediation_tasks WHERE title=? AND asset=? AND status IN ('pending','approved')",
                    (finding["title"], host),
                ).fetchone()
                if not duplicate:
                    con.execute(
                        "INSERT INTO remediation_tasks(title,asset,recommendation,created_at,updated_at,priority,action_type) VALUES(?,?,?,?,?,?,?)",
                        (finding["title"], host, finding["recommendation"], now(), now(), finding["severity"], "harden_config"),
                    )
    audit("scan.external", f"{target} findings={len(findings)}")
    return {"id": scan_id, "status": "completed", "target": target, "findings": findings}


@app.get("/api/scans")
def get_scans(limit: int = Limit):
    data = rows("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
    for item in data:
        item["findings"] = json.loads(item.pop("findings_json"))
    return data


@app.post("/api/nmap-scan")
def api_nmap_scan(item: RealScanIn, request: Request):
    _require_admin(request)
    target = item.target.strip().lower().rstrip(".")
    try:
        target = valid_hostname(target)
    except SafetyError as exc:
        raise HTTPException(exc.status_code, exc.detail)
    if scope_protocol(target) is None:
        raise HTTPException(403, "Add this exact IP address or hostname to Authorized Scope before running Nmap.")
    result = run_nmap_scan(target)
    audit("scan.nmap", f"{target} status={result.get('status', 'unknown')} open_ports={len(result.get('data', []))}")
    return result


@app.post("/api/nuclei-scan")
def api_nuclei_scan(item: RealScanIn, request: Request):
    _require_admin(request)
    return run_nuclei_scan(item.target)


@app.post("/api/exploit")
def api_exploit(item: ExploitIn, request: Request):
    _require_admin(request)
    return exploiter.auto_exploit(item.target, item.os_type)


@app.get("/api/events")
def get_events(limit: int = Limit, severity: str = "", status: str = ""):
    sql = "SELECT * FROM events WHERE 1=1"
    params: list[Any] = []
    if severity:
        sql += " AND severity=?"
        params.append(severity.lower())
    if status:
        sql += " AND status=?"
        params.append(status.lower())
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return rows(sql, tuple(params))


@app.post("/api/events")
def ingest_event(item: EventIn, request: Request):
    if item.severity.lower() not in ("critical", "high", "medium", "low", "info"):
        raise HTTPException(400, "Invalid severity.")
    actor = getattr(request.state, "role", "operator")
    res = process_security_event(
        source=item.source,
        severity=item.severity,
        title=item.title,
        details=item.details,
        source_ip=item.source_ip,
        target_asset=item.target_asset,
        threat_type=item.threat_type,
        is_simulated=item.is_simulated,
        actor=actor,
    )
    return {"id": res["id"], "message": "Event ingested.", **res}


@app.get("/api/events/{event_id}")
def get_event_detail(event_id: int):
    with db() as con:
        event = con.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        if not event:
            raise HTTPException(404, "Event not found.")
        result = dict(event)
        incident = None
        if result.get("incident_id"):
            inc = con.execute("SELECT * FROM incidents WHERE id=?", (result["incident_id"],)).fetchone()
            if inc:
                incident = dict(inc)
        related = []
        if result.get("source_ip") or result.get("target_asset"):
            related = [
                dict(r) for r in con.execute(
                    """SELECT id,severity,title,source_ip,target_asset,status,created_at FROM events
                       WHERE id!=? AND ((source_ip!='' AND source_ip=?) OR (target_asset!='' AND target_asset=?))
                       ORDER BY id DESC LIMIT 6""",
                    (event_id, result.get("source_ip") or "", result.get("target_asset") or ""),
                ).fetchall()
            ]
    result["analysis"] = explain_risk(result["severity"], result["title"], result["details"])
    result["linked_incident"] = incident
    result["related_events"] = related
    return result


@app.post("/api/events/{event_id}/status")
def update_event(event_id: int, item: StatusIn):
    if item.status not in ("new", "triaged", "resolved"):
        raise HTTPException(400, "Status must be new, triaged, or resolved.")
    with db() as con:
        cur = con.execute("UPDATE events SET status=? WHERE id=?", (item.status, event_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Event not found.")
    audit("event.status", f"#{event_id} -> {item.status}")
    return {"message": "Event status updated."}


@app.get("/api/events/{event_id}/analysis")
def analyze_event(event_id: int):
    with db() as con:
        event = con.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
    if not event:
        raise HTTPException(404, "Event not found.")
    result = dict(event)
    result["analysis"] = explain_risk(result["severity"], result["title"], result["details"])
    return result


@app.post("/api/events/{event_id}/escalate")
def escalate_event(event_id: int):
    with db() as con:
        event = con.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        if not event:
            raise HTTPException(404, "Event not found.")
        if event["incident_id"]:
            raise HTTPException(409, f"Event already escalated to incident #{event['incident_id']}.")
        severity = event["severity"] if event["severity"] in ("critical", "high", "medium", "low") else "low"
        analysis = explain_risk(event["severity"], event["title"], event["details"])
        description = (
            f"Escalated from event #{event_id} ({event['source']}).\n\n{event['details']}\n\n"
            f"Suggested first steps: " + "; ".join(analysis["next_steps"][:3])
        )
        cur = con.execute(
            """INSERT INTO incidents(title,severity,description,created_at,source_ip,target_asset,mitre_id,recommended_playbook,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                event["title"],
                severity,
                description[:4000],
                now(),
                event["source_ip"] or "",
                event["target_asset"] or "",
                event["mitre_id"] or "",
                json.dumps(analysis["next_steps"]),
                now(),
            ),
        )
        incident_id = cur.lastrowid
        con.execute("UPDATE events SET incident_id=?, status='triaged' WHERE id=?", (incident_id, event_id))
    audit("event.escalate", f"event #{event_id} -> incident #{incident_id}")
    return {"incident_id": incident_id, "message": f"Incident #{incident_id} created."}


@app.get("/api/incidents")
def get_incidents(limit: int = Limit):
    data = rows("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
    for item in data:
        try:
            item["playbook"] = json.loads(item.get("recommended_playbook") or "[]")
        except Exception:
            item["playbook"] = []
    return data


@app.get("/api/incidents/{incident_id}")
def get_incident_detail(incident_id: int):
    with db() as con:
        inc = con.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(404, "Incident not found.")
        item = dict(inc)
        linked_events = [dict(r) for r in con.execute("SELECT * FROM events WHERE incident_id=? ORDER BY id DESC", (incident_id,)).fetchall()]
        linked_rems = [dict(r) for r in con.execute("SELECT * FROM remediation_tasks WHERE incident_id=? ORDER BY id DESC", (incident_id,)).fetchall()]
    try:
        item["playbook"] = json.loads(item.get("recommended_playbook") or "[]")
    except Exception:
        item["playbook"] = []
    if not item["playbook"]:
        item["playbook"] = explain_risk(item["severity"], item["title"], item["description"])["next_steps"]
    return {"incident": item, "events": linked_events, "remediations": linked_rems}


@app.post("/api/incidents")
def create_incident(item: IncidentIn):
    if item.severity.lower() not in ("critical", "high", "medium", "low"):
        raise HTTPException(400, "Invalid severity.")
    analysis = explain_risk(item.severity, item.title, item.description)
    mitre_id = analysis["mitre_attack"][0]["id"] if analysis["mitre_attack"] else ""
    with db() as con:
        cur = con.execute(
            """INSERT INTO incidents(title,severity,description,created_at,source_ip,target_asset,mitre_id,recommended_playbook,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                item.title,
                item.severity.lower(),
                item.description,
                now(),
                item.source_ip,
                item.target_asset,
                mitre_id,
                json.dumps(analysis["next_steps"]),
                now(),
            ),
        )
        new_id = cur.lastrowid
    audit("incident.create", f"#{new_id} {item.severity.lower()} {item.title}")
    return {"id": new_id, "message": "Incident created."}


@app.post("/api/incidents/{incident_id}/status")
def update_incident(incident_id: int, item: StatusIn):
    if item.status not in ("open", "investigating", "contained", "closed"):
        raise HTTPException(400, "Invalid incident status.")
    ts = now()
    with db() as con:
        resolved_at = ts if item.status == "closed" else None
        cur = con.execute(
            "UPDATE incidents SET status=?, updated_at=?, resolved_at=COALESCE(?, resolved_at) WHERE id=?",
            (item.status, ts, resolved_at, incident_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(404, "Incident not found.")
    audit("incident.status", f"#{incident_id} -> {item.status}")
    return {"message": "Incident updated."}


@app.post("/api/incidents/{incident_id}/respond")
def respond_incident(incident_id: int, item: IncidentRespondIn, request: Request):
    if item.status not in ("open", "investigating", "contained", "closed"):
        raise HTTPException(400, "Invalid incident status.")
    if item.status in ("contained", "closed"):
        _require_admin(request)
    ts = now()
    rem_id: int | None = None
    with db() as con:
        inc = con.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(404, "Incident not found.")
        resolved_at = ts if item.status == "closed" else None
        desc = inc["description"]
        if item.note.strip():
            desc = f"{desc}\n\n[Operator Response @ {ts}]: {item.note.strip()}"
        con.execute(
            "UPDATE incidents SET status=?, description=?, updated_at=?, resolved_at=COALESCE(?, resolved_at) WHERE id=?",
            (item.status, desc[:4000], ts, resolved_at, incident_id),
        )
        if item.status == "closed":
            con.execute("UPDATE events SET status='resolved' WHERE incident_id=?", (incident_id,))
        if item.create_remediation:
            playbook = json.loads(inc["recommended_playbook"] or "[]")
            rec = " | ".join(playbook[:3]) if playbook else (item.note.strip() or "Apply containment and verify controls.")
            asset = inc["target_asset"] or inc["source_ip"] or "lab-host"
            cur = con.execute(
                """INSERT INTO remediation_tasks(title,asset,recommendation,status,created_at,updated_at,incident_id,priority,action_type)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (f"Incident #{incident_id} Fix: {inc['title'][:80]}", asset, rec, "approved", ts, ts, incident_id, inc["severity"], "manual"),
            )
            rem_id = int(cur.lastrowid)
        create_notification(
            con,
            "info",
            f"Incident #{incident_id} -> {item.status}",
            item.note.strip() or f"Incident status updated to {item.status}.",
            "incident",
            incident_id,
        )
    audit("incident.respond", f"#{incident_id} -> {item.status}" + (f" | note: {item.note[:120]}" if item.note else ""), actor=getattr(request.state, "role", "operator"))
    return {"message": f"Incident #{incident_id} updated to {item.status}.", "remediation_id": rem_id}


@app.get("/api/remediation")
def get_remediation(limit: int = Limit):
    return rows("SELECT * FROM remediation_tasks ORDER BY id DESC LIMIT ?", (limit,))


@app.post("/api/remediation")
def create_remediation(item: RemediationIn):
    with db() as con:
        cur = con.execute(
            "INSERT INTO remediation_tasks(title,asset,recommendation,created_at,updated_at,priority) VALUES(?,?,?,?,?,?)",
            (item.title, item.asset, item.recommendation, now(), now(), item.priority),
        )
        new_id = cur.lastrowid
    audit("remediation.create", f"#{new_id} {item.title} on {item.asset}")
    return {"id": new_id, "message": "Remediation task created."}


@app.post("/api/remediation/{task_id}/status")
def update_remediation(task_id: int, item: RemediationStatusIn, request: Request):
    if item.status not in ("pending", "approved", "completed", "rejected"):
        raise HTTPException(400, "Invalid remediation status.")
    if item.status in ("approved", "completed", "rejected"):
        _require_admin(request)
    note = item.verification_note.strip()
    if item.status == "completed" and len(note) < 8:
        raise HTTPException(400, "Completing a task requires a verification note (min 8 characters).")
    with db() as con:
        if item.status == "completed":
            cur = con.execute(
                "UPDATE remediation_tasks SET status=?, verification_note=?, verified_at=?, updated_at=? WHERE id=?",
                (item.status, note, now(), now(), task_id),
            )
        else:
            cur = con.execute(
                "UPDATE remediation_tasks SET status=?, verification_note='', verified_at=NULL, updated_at=? WHERE id=?",
                (item.status, now(), task_id),
            )
        if cur.rowcount == 0:
            raise HTTPException(404, "Task not found.")
    audit("remediation.status", f"#{task_id} -> {item.status}" + (f" | verification: {note[:200]}" if note else ""))
    return {"message": "Task status updated."}


_CANCEL: dict[int, threading.Event] = {}
_JOB_LOCK = threading.Lock()


def _finish_internal_scan(scan_id: int, network: str, found: list[dict[str, Any]], status: str) -> None:
    net = ipaddress.ip_network(network)
    seen = {h["ip"] for h in found}
    with db() as con:
        con.execute(
            "UPDATE internal_scans SET status=?, hosts_found=?, results_json=?, finished_at=?, "
            "progress=CASE WHEN ?='completed' THEN total ELSE progress END WHERE id=?",
            (status, len(found), json.dumps(found), now(), status, scan_id),
        )
        for host in found:
            con.execute(
                """INSERT INTO internal_hosts(ip,hostname,open_ports_json,last_seen,first_seen,status,source)
                   VALUES(?,?,?,?,?,'active','network-discovery') ON CONFLICT(ip) DO UPDATE SET
                   hostname=excluded.hostname, open_ports_json=excluded.open_ports_json,
                   last_seen=excluded.last_seen, status='active'""",
                (host["ip"], host["hostname"], json.dumps(host["open_ports"]), now(), now()),
            )
            risky = sorted(p for p in host["open_ports"] if p in RISKY_PORTS)
            if risky:
                key = f"internal:{host['ip']}:{risky}"
                if not con.execute("SELECT 1 FROM events WHERE dedupe_key=? AND status!='resolved'", (key,)).fetchone():
                    con.execute(
                        """INSERT INTO events(source,severity,title,details,created_at,dedupe_key,source_ip,target_asset,threat_type,mitre_id,mitre_name)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            "Internal Discovery",
                            "medium",
                            "Review exposed internal service",
                            f"{host['ip']} has risky open ports: {risky} (all open: {host['open_ports']}). Confirm business need and firewall restrictions.",
                            now(),
                            key,
                            host["ip"],
                            host["ip"],
                            "Exposed Service",
                            "T1021",
                            "Remote Services",
                        ),
                    )
        if status == "completed":
            for r in con.execute("SELECT ip FROM internal_hosts WHERE status='active'").fetchall():
                if ipaddress.ip_address(r["ip"]) in net and r["ip"] not in seen:
                    con.execute("UPDATE internal_hosts SET status='not_seen' WHERE ip=?", (r["ip"],))


def _internal_job(scan_id: int, network: str, cancel: threading.Event) -> None:
    status, found = "completed", []

    def progress(done: int, total: int) -> None:
        with db() as con:
            con.execute("UPDATE internal_scans SET progress=?, total=? WHERE id=?", (done, total, scan_id))

    try:
        found = run_internal_discovery(network, cancel=cancel, progress=progress)
        if cancel.is_set():
            status = "cancelled"
    except Exception:
        log.exception("internal scan %s failed", scan_id)
        status = "failed"
    finally:
        try:
            _finish_internal_scan(scan_id, network, found, status)
        finally:
            _CANCEL.pop(scan_id, None)
            audit("scan.internal.finish", f"#{scan_id} {network} status={status} hosts={len(found)}")


@app.post("/api/internal-scans", status_code=202)
def internal_scan(item: InternalScanIn):
    if not item.confirm_authorized:
        raise HTTPException(400, "Confirm that you own or have written permission to assess this internal network.")
    network = validate_internal_network(item.cidr.strip())
    with _JOB_LOCK:
        with db() as con:
            if con.execute("SELECT 1 FROM internal_scans WHERE status='running'").fetchone():
                raise HTTPException(409, "An internal scan is already running.")
            cur = con.execute(
                "INSERT INTO internal_scans(network,status,hosts_found,results_json,started_at,progress,total) VALUES(?,?,?,?,?,?,?)",
                (str(network), "running", 0, "[]", now(), 0, max(network.num_addresses - 2, 1)),
            )
            scan_id = cur.lastrowid
        cancel = threading.Event()
        _CANCEL[scan_id] = cancel
    threading.Thread(
        target=_internal_job, args=(scan_id, str(network), cancel), daemon=True, name=f"internal-scan-{scan_id}"
    ).start()
    audit("scan.internal.start", f"#{scan_id} {network}")
    return {
        "id": scan_id,
        "network": str(network),
        "status": "running",
        "coverage": f"TCP connect checks on {len(INTERNAL_PORTS)} selected ports.",
    }


def _scan_row(item: dict[str, Any]) -> dict[str, Any]:
    item["hosts"] = json.loads(item.pop("results_json"))
    return item


@app.get("/api/internal-scans")
def get_internal_scans(limit: int = Limit):
    return [_scan_row(i) for i in rows("SELECT * FROM internal_scans ORDER BY id DESC LIMIT ?", (limit,))]


@app.get("/api/internal-scans/{scan_id}")
def get_internal_scan(scan_id: int):
    found = rows("SELECT * FROM internal_scans WHERE id=?", (scan_id,))
    if not found:
        raise HTTPException(404, "Scan not found.")
    return _scan_row(found[0])


@app.post("/api/internal-scans/{scan_id}/cancel")
def cancel_internal_scan(scan_id: int):
    event = _CANCEL.get(scan_id)
    if not event:
        raise HTTPException(409, "This scan is not running.")
    event.set()
    audit("scan.internal.cancel", f"#{scan_id}")
    return {"message": "Cancellation requested."}


@app.get("/api/internal-hosts")
def get_internal_hosts():
    data = rows("SELECT * FROM internal_hosts ORDER BY last_seen DESC")
    for item in data:
        item["open_ports"] = json.loads(item.pop("open_ports_json"))
    return data


@app.post("/api/agent/heartbeat")
def agent_heartbeat(item: AgentHeartbeatIn, x_agent_token: str | None = Header(default=None)):
    expected = os.getenv("PURPLELAB_AGENT_TOKEN", "")
    if len(expected) < 16:
        raise HTTPException(503, "Endpoint agents are disabled: set PURPLELAB_AGENT_TOKEN to a random value of 16+ characters.")
    if not x_agent_token or not secrets.compare_digest(x_agent_token.encode(), expected.encode()):
        raise HTTPException(401, "Invalid agent token.")
    metadata = json.dumps(item.metadata)
    if len(metadata) > 4096:
        raise HTTPException(413, "Agent metadata is too large (4 KB maximum).")
    with db() as con:
        known = con.execute("SELECT 1 FROM endpoint_agents WHERE agent_id=?", (item.agent_id,)).fetchone()
        con.execute(
            """INSERT INTO endpoint_agents(agent_id,hostname,os_name,os_version,ip_addresses,last_seen,metadata_json)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET hostname=excluded.hostname,
            os_name=excluded.os_name,os_version=excluded.os_version,ip_addresses=excluded.ip_addresses,
            last_seen=excluded.last_seen,metadata_json=excluded.metadata_json""",
            (item.agent_id, item.hostname, item.os_name, item.os_version, item.ip_addresses, now(), metadata),
        )
    if not known:
        audit("agent.enroll", f"{item.agent_id} ({item.hostname})", actor="agent")
    return {"status": "received", "agent_id": item.agent_id, "message": "Endpoint inventory heartbeat stored."}


@app.get("/api/agents")
def get_agents():
    data = rows("SELECT agent_id,hostname,os_name,os_version,ip_addresses,last_seen FROM endpoint_agents ORDER BY last_seen DESC")
    for a in data:
        a["online"] = _agent_online(a["last_seen"])
    return data


# ------------------------------------------------------------------ IDS Simulator
@app.get("/api/ids/scenarios")
def get_ids_scenarios():
    return list(IDS_SCENARIOS.values())


@app.post("/api/ids/simulate")
def simulate_ids_attack(item: SimulateIn, request: Request):
    sid = item.scenario_id.strip()
    if sid not in IDS_SCENARIOS:
        raise HTTPException(404, f"Unknown IDS scenario '{sid}'.")
    sc = IDS_SCENARIOS[sid]
    res = process_security_event(
        source=sc["source"],
        severity=sc["severity"],
        title=sc["title"],
        details=sc["details"],
        source_ip=sc["source_ip"],
        target_asset=sc["target_asset"],
        threat_type=sc["threat_type"],
        is_simulated=True,
        action_type=sc["action_type"],
        actor=f"ids-sim:{getattr(request.state, 'role', 'operator')}",
    )
    return {"scenario": sc["name"], **res}


# ------------------------------------------------------------------ AI Copilot
@app.post("/api/copilot/chat")
def copilot_chat(item: CopilotChatIn):
    return answer_copilot_query(item.message, item.context_type, item.context_id)


@app.post("/api/copilot/execute")
def copilot_execute(item: CopilotExecuteIn, request: Request):
    _require_admin(request)
    if not item.confirmed:
        raise HTTPException(400, "Explicit operator confirmation (confirmed=true) is required before executing actions.")
    try:
        return execute_copilot_action(item.action, item.params, actor=f"admin-copilot")
    except ValueError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ Timeline, Notifications, Global Search
@app.get("/api/timeline")
def get_timeline(limit: int = Query(60, ge=1, le=300)):
    items: list[dict[str, Any]] = []
    with db() as con:
        for e in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
            items.append({
                "ts": e["created_at"],
                "kind": "event",
                "severity": e["severity"],
                "title": f"Event #{e['id']}: {e['title']}",
                "detail": f"{e['threat_type'] or 'Alert'} | {e['source_ip'] or '-'} → {e['target_asset'] or '-'} ({e['mitre_id'] or 'no-MITRE'})",
                "ref_id": e["id"],
                "is_simulated": bool(e["is_simulated"]),
            })
        for i in con.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
            items.append({
                "ts": i["created_at"],
                "kind": "incident",
                "severity": i["severity"],
                "title": f"Incident #{i['id']}: {i['title']}",
                "detail": f"Status: {i['status']} | Target: {i['target_asset'] or '-'} | {'Auto-created' if i['auto_created'] else 'Manual'}",
                "ref_id": i["id"],
                "is_simulated": False,
            })
        for r in con.execute("SELECT * FROM remediation_tasks ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
            items.append({
                "ts": r["verified_at"] or r["updated_at"] or r["created_at"],
                "kind": "remediation",
                "severity": r["priority"] or "medium",
                "title": f"Remediation #{r['id']} ({r['status']}): {r['title']}",
                "detail": f"Asset: {r['asset']}" + (f" | Verified: {r['verification_note']}" if r["verification_note"] else ""),
                "ref_id": r["id"],
                "is_simulated": False,
            })
    items.sort(key=lambda x: x["ts"] or "", reverse=True)
    return items[:limit]


@app.get("/api/notifications")
def get_notifications(limit: int = Query(30, ge=1, le=200)):
    items = rows("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,))
    unread = sum(1 for n in items if not n["is_read"])
    return {"unread": unread, "items": items}


@app.post("/api/notifications/read")
def mark_notifications_read():
    with db() as con:
        con.execute("UPDATE notifications SET is_read=1 WHERE is_read=0")
    return {"message": "Notifications marked as read."}


@app.get("/api/search")
def global_search(q: str = Query(..., min_length=1, max_length=120)):
    term = f"%{q.strip()}%"
    with db() as con:
        events = [dict(r) for r in con.execute(
            "SELECT id,severity,title,source_ip,target_asset,status,created_at FROM events WHERE title LIKE ? OR details LIKE ? OR source_ip LIKE ? OR target_asset LIKE ? OR mitre_id LIKE ? ORDER BY id DESC LIMIT 10",
            (term, term, term, term, term),
        ).fetchall()]
        incidents = [dict(r) for r in con.execute(
            "SELECT id,severity,title,status,target_asset,created_at FROM incidents WHERE title LIKE ? OR description LIKE ? OR target_asset LIKE ? OR source_ip LIKE ? ORDER BY id DESC LIMIT 10",
            (term, term, term, term),
        ).fetchall()]
        rems = [dict(r) for r in con.execute(
            "SELECT id,title,asset,status FROM remediation_tasks WHERE title LIKE ? OR asset LIKE ? OR recommendation LIKE ? ORDER BY id DESC LIMIT 10",
            (term, term, term),
        ).fetchall()]
        devices = [
            d for d in compute_device_risks(con)
            if q.strip().lower() in d["host"].lower() or q.strip().lower() in d["name"].lower()
        ][:10]
    return {"query": q, "devices": devices, "events": events, "incidents": incidents, "remediations": rems}


# ------------------------------------------------------------------ Audit, Reports, CSV, Backup/Restore
@app.get("/api/audit")
def get_audit(limit: int = Limit):
    return rows("SELECT id,ts,actor,action,detail,hash FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))


@app.get("/api/audit/verify")
def audit_verify():
    return verify_audit_chain()


@app.get("/api/reports/summary")
def report_summary():
    with db() as con:
        return {
            "generated_at": now(),
            "version": VERSION,
            "assets": [dict(x) for x in con.execute("SELECT * FROM assets").fetchall()],
            "scans": [dict(x) for x in con.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()],
            "events": [dict(x) for x in con.execute("SELECT * FROM events ORDER BY id DESC").fetchall()],
            "incidents": [dict(x) for x in con.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()],
            "remediation": [dict(x) for x in con.execute("SELECT * FROM remediation_tasks ORDER BY id DESC").fetchall()],
            "internal_scans": [dict(x) for x in con.execute("SELECT * FROM internal_scans ORDER BY id DESC").fetchall()],
            "internal_hosts": [dict(x) for x in con.execute("SELECT * FROM internal_hosts ORDER BY last_seen DESC").fetchall()],
            "endpoint_agents": [dict(x) for x in con.execute("SELECT * FROM endpoint_agents ORDER BY last_seen DESC").fetchall()],
            "device_risks": compute_device_risks(con),
            "audit_chain": verify_audit_chain(),
        }


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def build_markdown_report() -> str:
    d = dashboard()
    devices = compute_device_risks()
    lines = [
        "# PURPLELAB Security Report",
        f"_Generated {now()} by PURPLELAB v{VERSION}_",
        "",
        "## Summary",
        "",
        f"- Assets: {d['assets']} | Scans: {d['scans']} | Events: {d['events']}",
        f"- Open incidents: {d['open_incidents']} | Open remediation tasks: {d['open_remediation']}",
        f"- Internal hosts (active): {d['internal_hosts']} | not seen in last scan: {d['not_seen_hosts']}",
        f"- Endpoint agents: {d['agents']} ({d['agents_online']} online)",
        "",
    ]
    with db() as con:
        incidents = con.execute("SELECT * FROM incidents WHERE status!='closed' ORDER BY id DESC").fetchall()
        tasks = con.execute("SELECT * FROM remediation_tasks WHERE status IN ('pending','approved') ORDER BY id DESC").fetchall()
        latest = con.execute("SELECT * FROM scans WHERE id IN (SELECT MAX(id) FROM scans GROUP BY target) ORDER BY id DESC").fetchall()
        hosts = con.execute("SELECT * FROM internal_hosts ORDER BY ip").fetchall()
        agents = con.execute("SELECT * FROM endpoint_agents ORDER BY hostname").fetchall()
    lines += ["## Highest-Risk Devices", "", "| Host | Name | Risk Score | Tier | Unresolved Events |", "|---|---|---|---|---|"]
    lines += [f"| {dev['host']} | {_md(dev['name'])} | {dev['risk_score']}/100 | {dev['risk_tier']} | {dev['unresolved_events']} |" for dev in devices[:10]]
    lines += ["", "## Open incidents", ""]
    lines += [f"- **#{i['id']}** [{i['severity']}] {_md(i['title'])} ({i['status']})" for i in incidents] or ["_None_"]
    lines += ["", "## Open remediation tasks", ""]
    lines += [f"- [{t['status']}] **{_md(t['title'])}** on `{_md(t['asset'])}` — {_md(t['recommendation'])}" for t in tasks] or ["_None_"]
    lines += ["", "## Latest external assessment per target", ""]
    for s in latest:
        findings = json.loads(s["findings_json"])
        lines.append(f"### {_md(s['target'])} ({s['started_at']})")
        lines.append("")
        lines += [f"- [{f['severity']}] {_md(f['title'])} — {_md(f['evidence'])}" for f in findings]
        lines.append("")
    if not latest:
        lines.append("_No external scans yet_\n")
    lines += ["## Internal hosts", "", "| IP | Hostname | Open ports | Status | Last seen |", "|---|---|---|---|---|"]
    lines += [f"| {h['ip']} | {_md(h['hostname'] or '-')} | {', '.join(map(str, json.loads(h['open_ports_json'])))} | {h['status']} | {h['last_seen']} |" for h in hosts]
    lines += ["", "## Endpoint agents", "", "| Hostname | OS | Last seen |", "|---|---|---|"]
    lines += [f"| {_md(a['hostname'])} | {_md(a['os_name'])} | {a['last_seen']} |" for a in agents]
    chain = verify_audit_chain()
    lines += [
        "",
        "## Coverage and limitations",
        "",
        "- External checks cover TLS validity/expiry, selected response headers and cookie attributes only.",
        f"- Internal checks cover host response on {len(INTERNAL_PORTS)} selected TCP ports; open ports are review items, not confirmed vulnerabilities.",
        "- A report with no findings does not mean the environment is secure.",
        f"- Audit log: {chain['entries']} entries, hash chain {'intact' if chain['ok'] else 'BROKEN at entry ' + str(chain['broken_at'])}.",
        "",
    ]
    return "\n".join(lines)


@app.get("/api/reports/markdown", response_class=PlainTextResponse)
def report_markdown():
    return PlainTextResponse(build_markdown_report(), media_type="text/markdown; charset=utf-8")


@app.get("/api/reports/export.csv")
def export_csv(kind: str = Query("events", pattern="^(events|incidents|devices)$")):
    buf = io.StringIO()
    writer = csv.writer(buf)
    if kind == "events":
        data = rows("SELECT id,created_at,severity,status,threat_type,source_ip,target_asset,mitre_id,is_simulated,title,source FROM events ORDER BY id DESC LIMIT 1000")
        writer.writerow(["id", "created_at", "severity", "status", "threat_type", "source_ip", "target_asset", "mitre_id", "is_simulated", "title", "source"])
        for r in data:
            writer.writerow([r[k] for k in ("id", "created_at", "severity", "status", "threat_type", "source_ip", "target_asset", "mitre_id", "is_simulated", "title", "source")])
    elif kind == "incidents":
        data = rows("SELECT id,created_at,severity,status,source_ip,target_asset,mitre_id,auto_created,title FROM incidents ORDER BY id DESC LIMIT 1000")
        writer.writerow(["id", "created_at", "severity", "status", "source_ip", "target_asset", "mitre_id", "auto_created", "title"])
        for r in data:
            writer.writerow([r[k] for k in ("id", "created_at", "severity", "status", "source_ip", "target_asset", "mitre_id", "auto_created", "title")])
    else:
        data = compute_device_risks()
        writer.writerow(["host", "name", "risk_score", "risk_tier", "open_ports", "unresolved_events", "open_incidents", "os_name"])
        for d in data:
            writer.writerow([d["host"], d["name"], d["risk_score"], d["risk_tier"], ",".join(map(str, d["open_ports"])), d["unresolved_events"], d["open_incidents"], d["os_name"]])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="purplelab-{kind}.csv"'},
    )


@app.get("/api/backup")
def backup_database(request: Request):
    _require_admin(request)
    with db() as con:
        payload = {
            "backup_version": VERSION,
            "exported_at": now(),
            "assets": [dict(r) for r in con.execute("SELECT * FROM assets").fetchall()],
            "scopes": [dict(r) for r in con.execute("SELECT * FROM scopes").fetchall()],
            "events": [dict(r) for r in con.execute("SELECT * FROM events").fetchall()],
            "incidents": [dict(r) for r in con.execute("SELECT * FROM incidents").fetchall()],
            "remediation_tasks": [dict(r) for r in con.execute("SELECT * FROM remediation_tasks").fetchall()],
        }
    audit("system.backup", f"exported {len(payload['events'])} events, {len(payload['incidents'])} incidents")
    return payload


@app.post("/api/restore")
def restore_database(item: RestoreIn, request: Request):
    _require_admin(request)
    restored = {"assets": 0, "scopes": 0, "events": 0, "incidents": 0, "remediation_tasks": 0}
    with db() as con:
        for a in item.assets:
            if not a.get("host") or not a.get("name"):
                continue
            cur = con.execute(
                "INSERT OR IGNORE INTO assets(name,host,asset_type,environment,owner,status,created_at) VALUES(?,?,?,?,?,?,?)",
                (a["name"], a["host"], a.get("asset_type", "server"), a.get("environment", "lab"), a.get("owner", ""), a.get("status", "active"), a.get("created_at") or now()),
            )
            restored["assets"] += cur.rowcount
        for s in item.scopes:
            if not s.get("hostname") or not s.get("approved_by"):
                continue
            cur = con.execute(
                "INSERT OR IGNORE INTO scopes(hostname,protocol,approved_by,authorization_note,created_at) VALUES(?,?,?,?,?)",
                (s["hostname"], s.get("protocol", "https"), s["approved_by"], s.get("authorization_note", "Restored from backup"), s.get("created_at") or now()),
            )
            restored["scopes"] += cur.rowcount
        for e in item.events:
            if not e.get("title") or not e.get("source"):
                continue
            con.execute(
                """INSERT INTO events(source,severity,title,details,status,created_at,source_ip,target_asset,threat_type,mitre_id,mitre_name,is_simulated)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    e["source"], e.get("severity", "low"), e["title"], e.get("details", ""),
                    e.get("status", "new"), e.get("created_at") or now(), e.get("source_ip", ""),
                    e.get("target_asset", ""), e.get("threat_type", ""), e.get("mitre_id", ""),
                    e.get("mitre_name", ""), int(bool(e.get("is_simulated", 0))),
                ),
            )
            restored["events"] += 1
        for i in item.incidents:
            if not i.get("title"):
                continue
            con.execute(
                """INSERT INTO incidents(title,severity,description,status,created_at,source_ip,target_asset,mitre_id,recommended_playbook,auto_created)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    i["title"], i.get("severity", "medium"), i.get("description", ""),
                    i.get("status", "open"), i.get("created_at") or now(), i.get("source_ip", ""),
                    i.get("target_asset", ""), i.get("mitre_id", ""), i.get("recommended_playbook", "[]"),
                    int(bool(i.get("auto_created", 0))),
                ),
            )
            restored["incidents"] += 1
        for r in item.remediation_tasks:
            if not r.get("title") or not r.get("asset"):
                continue
            con.execute(
                "INSERT INTO remediation_tasks(title,asset,recommendation,status,created_at,updated_at,priority) VALUES(?,?,?,?,?,?,?)",
                (r["title"], r["asset"], r.get("recommendation", ""), r.get("status", "pending"), r.get("created_at") or now(), now(), r.get("priority", "medium")),
            )
            restored["remediation_tasks"] += 1
    audit("system.restore", f"restored={json.dumps(restored)}")
    return {"message": "Backup restored (merged safely).", "restored": restored}


# ------------------------------------------------------------------ Multi-User Auth & TOTP MFA
@app.post("/api/auth/login")
def auth_login(item: LoginIn):
    try:
        return authenticate_user(item.username, item.password, item.otp_code)
    except PermissionError as e:
        raise HTTPException(401, str(e))
    except ValueError as e:
        if str(e) == "MFA_REQUIRED":
            raise HTTPException(401, "MFA_REQUIRED")
        raise HTTPException(401, str(e))


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    supplied = request.headers.get("authorization", "")
    tok = supplied[7:] if supplied.startswith("Bearer ") else ""
    if tok.startswith("plu_"):
        import hashlib
        th = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        with db() as con:
            con.execute("DELETE FROM user_sessions WHERE token_hash=?", (th,))
    return {"message": "Logged out."}


@app.get("/api/auth/me")
def auth_me(request: Request):
    ensure_default_admin()
    u = getattr(request.state, "user", None)
    return {
        "authenticated_user": u["username"] if u else None,
        "role": getattr(request.state, "role", "admin"),
        "mfa_enabled": bool(u["mfa_enabled"]) if u else False,
        "user_id": u["id"] if u else None,
    }


@app.get("/api/users")
def list_users(request: Request):
    _require_admin(request)
    ensure_default_admin()
    return rows("SELECT id,username,role,mfa_enabled,is_active,created_at FROM users ORDER BY id ASC")


@app.post("/api/users")
def add_user(item: UserCreateIn, request: Request):
    _require_admin(request)
    try:
        return create_user(item.username, item.password, item.role, actor=getattr(request.state, "role", "admin"))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/mfa/setup")
def mfa_setup(request: Request, user_id: int | None = None):
    ensure_default_admin()
    u = getattr(request.state, "user", None)
    uid = user_id or (u["id"] if u else 1)
    if user_id and (not u or u["id"] != user_id):
        _require_admin(request)
    try:
        return setup_user_mfa(uid)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/auth/mfa/verify")
def mfa_verify(item: MfaVerifyIn, request: Request):
    ensure_default_admin()
    u = getattr(request.state, "user", None)
    uid = item.user_id or (u["id"] if u else 1)
    try:
        enable_user_mfa(uid, item.code)
        return {"message": "TOTP MFA enabled successfully.", "user_id": uid}
    except ValueError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ Attack Map, Threat Intel, CVE/CVSS, Endpoints, Forensics, UBA, Response
@app.get("/api/attack-map")
def get_attack_map():
    return build_attack_map()


@app.get("/api/threat-intel")
def get_threat_intel(limit: int = Limit):
    return rows("SELECT * FROM threat_intel ORDER BY id DESC LIMIT ?", (limit,))


@app.post("/api/threat-intel")
def add_threat_intel(item: ThreatIntelIn):
    ind = item.indicator.strip().lower()
    with db() as con:
        try:
            cur = con.execute(
                """INSERT INTO threat_intel(indicator,indicator_type,reputation,confidence,threat_family,country,source,notes,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (ind, item.indicator_type, item.reputation, item.confidence, item.threat_family, item.country, "Operator", item.notes, now()),
            )
            tid = int(cur.lastrowid)
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Indicator already exists in Threat Intelligence.")
    audit("ti.add", f"{ind} ({item.reputation})")
    return {"id": tid, "message": "IOC added to Threat Intelligence."}


@app.get("/api/threat-intel/lookup")
def ti_lookup(indicator: str = Query(..., min_length=2, max_length=253)):
    return lookup_indicator(indicator)


@app.get("/api/vulnerabilities")
def get_vulnerabilities(limit: int = Limit):
    return rows("SELECT * FROM vulnerabilities ORDER BY cvss_score DESC, id DESC LIMIT ?", (limit,))


@app.post("/api/vulnerabilities/assess")
def assess_vulnerabilities():
    return run_cve_assessment()


@app.post("/api/vulnerabilities/{vuln_id}/status")
def update_vulnerability_status(vuln_id: int, item: StatusIn, request: Request):
    _require_admin(request)
    if item.status not in ("open", "mitigated", "accepted"):
        raise HTTPException(400, "Status must be open, mitigated, or accepted.")
    with db() as con:
        cur = con.execute("UPDATE vulnerabilities SET status=? WHERE id=?", (item.status, vuln_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Vulnerability not found.")
    audit("vuln.status", f"#{vuln_id} -> {item.status}")
    return {"message": "Vulnerability status updated."}


@app.get("/api/endpoints/monitoring")
def endpoints_monitoring():
    return get_endpoint_monitoring()


@app.post("/api/endpoints/collect-local")
def endpoints_collect_local(request: Request):
    return collect_local_host_telemetry(actor=getattr(request.state, "role", "operator"))


@app.post("/api/system/reset")
def system_reset(item: StatusIn, request: Request):
    _require_admin(request)
    if item.status != "CONFIRM_RESET":
        raise HTTPException(400, "Confirmation token 'CONFIRM_RESET' required.")
    return reset_all_operational_data(actor=getattr(request.state, "role", "admin"))


@app.get("/api/reports/executive.html")
def report_executive_html():
    an = analytics_overview("7d")
    k = an["kpis"]
    p = an["security_posture"]
    chain = verify_audit_chain()
    with db() as con:
        incs = [dict(r) for r in con.execute("SELECT * FROM incidents WHERE status!='closed' ORDER BY id DESC LIMIT 15").fetchall()]
        vulns = [dict(r) for r in con.execute("SELECT * FROM vulnerabilities WHERE status='open' ORDER BY cvss_score DESC LIMIT 15").fetchall()]
    inc_rows = "".join(
        f"<tr><td>#{i['id']}</td><td>{html_escape(i['severity'].upper())}</td><td>{html_escape(i['title'])}</td><td>{html_escape(i['status'])}</td><td>{html_escape(i.get('target_asset') or '-')}</td></tr>"
        for i in incs
    ) or "<tr><td colspan='5'>No open incidents.</td></tr>"
    vuln_rows = "".join(
        f"<tr><td>{html_escape(v['cve_id'])}</td><td>{v['cvss_score']}</td><td>{html_escape(v['severity'].upper())}</td><td>{html_escape(v['asset'])}</td><td>{html_escape(v['title'])}</td></tr>"
        for v in vulns
    ) or "<tr><td colspan='5'>No open vulnerabilities.</td></tr>"
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PURPLELAB Executive Security Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:36px;color:#0f172a;background:#fff}}h1{{color:#4c1d95;margin-bottom:4px}}.meta{{color:#64748b;font-size:13px;margin-bottom:24px}}.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:24px}}.box{{border:1px solid #cbd5e1;border-radius:10px;padding:14px;background:#f8fafc}}.val{{font-size:26px;font-weight:800;color:#4c1d95}}table{{width:100%;border-collapse:collapse;margin:12px 0 24px}}th,td{{border:1px solid #cbd5e1;padding:8px 10px;text-align:left;font-size:13px}}th{{background:#f1f5f9}}</style></head>
<body><h1>PURPLELAB Executive Security Report</h1><div class="meta">Generated {html_escape(now())} • Audit Hash Chain: {'INTACT' if chain['ok'] else 'BROKEN'} ({chain['entries']} entries)</div>
<div class="grid"><div class="box"><div>Security Posture</div><div class="val">{p['overall']}%</div></div><div class="box"><div>Total Assets</div><div class="val">{k['assets_total']}</div></div><div class="box"><div>Open Incidents</div><div class="val">{k['open_incidents']}</div></div><div class="box"><div>Blocked / Contained</div><div class="val">{k['blocked_attacks']}</div></div></div>
<h2>Open Incidents</h2><table><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Target</th></tr></thead><tbody>{inc_rows}</tbody></table>
<h2>Open Vulnerabilities (CVE / CVSS)</h2><table><thead><tr><th>CVE</th><th>CVSS</th><th>Severity</th><th>Asset</th><th>Title</th></tr></thead><tbody>{vuln_rows}</tbody></table>
<p style="font-size:12px;color:#64748b">PURPLELAB Cyber Security Platform v{VERSION} — Real telemetry & verified audit evidence.</p></body></html>"""
    return Response(content=html, media_type="text/html; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="purplelab-executive-report.html"'})


@app.get("/api/forensics")
def get_forensics(limit: int = Limit):
    data = rows("SELECT * FROM forensic_artifacts ORDER BY id DESC LIMIT ?", (limit,))
    for d in data:
        d["ioc_matches"] = json.loads(d.pop("ioc_matches_json") or "[]")
    return data


@app.post("/api/forensics/collect")
def forensics_collect(item: ForensicCollectIn, request: Request):
    actor = getattr(request.state, "role", "operator")
    res = collect_forensic_artifact(item.case_title, item.host, item.artifact_type, item.raw_evidence, actor=actor)
    return {"message": "Forensic artifact hashed & preserved.", **res}


@app.get("/api/uba")
def get_uba(limit: int = Limit):
    data = rows("SELECT * FROM user_activities ORDER BY anomaly_score DESC, id DESC LIMIT ?", (limit,))
    for d in data:
        d["reasons"] = json.loads(d.pop("anomaly_reasons") or "[]")
    return data


@app.post("/api/uba/record")
def record_uba(item: UbaRecordIn):
    return evaluate_user_activity(item.username, item.source_ip, item.target_host, item.action, item.hour_utc, item.status)


@app.get("/api/response/blocks")
def get_blocked_indicators():
    return rows("SELECT * FROM blocked_indicators ORDER BY id DESC LIMIT 200")


@app.post("/api/response/enforce")
def enforce_response(item: ResponseEnforceIn, request: Request):
    _require_admin(request)
    if not item.confirmed:
        raise HTTPException(400, "Operator confirmation (confirmed=true) is required before enforcing automated response.")
    try:
        return apply_response_action(item.action_type, item.indicator, item.reason, incident_id=item.incident_id, actor=getattr(request.state, "role", "admin"))
    except ValueError as e:
        raise HTTPException(400, str(e))
