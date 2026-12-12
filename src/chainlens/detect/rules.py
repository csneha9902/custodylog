"""Deterministic and stateful forensic detection rules (CL-001 through CL-005)."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from typing import Any

from chainlens.models import Finding

_BUILTIN_SERVICE_ACCOUNTS = frozenset(
    {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}
)
_SUSPICIOUS_SERVICE_PATTERNS = re.compile(
    r"(powershell|-enc\b|-encodedcommand|cmd\.exe\s*/c|cmd\s+/c|\\temp\\|\\users\\public\\|"
    r"rundll32|mshta|wscript|\\\\\.\\pipe\\)",
    re.IGNORECASE,
)


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _bare_account(user: str | None) -> str:
    if not user:
        return ""
    if "\\" in user:
        return user.split("\\", 1)[1].upper()
    return user.upper()


def _is_builtin_or_machine_account(user: str | None) -> bool:
    bare = _bare_account(user)
    if not bare:
        return True
    if bare in _BUILTIN_SERVICE_ACCOUNTS:
        return True
    if bare.endswith("$"):
        return True
    return bare.startswith(("DWM-", "UMFD-"))


def _dedupe_key_ip(meta: dict[str, Any]) -> str:
    ip = str(meta.get("src_ip") or meta.get("IpAddress") or "").strip()
    return "" if ip in ("", "-") else ip


def run_detection_rules(
    events: list[tuple[int, dict[str, Any]]],
    *,
    brute_force_threshold: int = 5,
    brute_force_window_sec: int = 300,
) -> list[Finding]:
    """Run CL-001..CL-005 over (leaf_index, event_dict) pairs."""
    findings: list[Finding] = []
    ordered = sorted(events, key=lambda pair: _parse_utc(str(pair[1]["timestamp_utc"])))

    # CL-001: Brute force failures (>= N) followed by success within window
    failure_buckets: dict[tuple[str, str, str], list[tuple[int, datetime]]] = defaultdict(list)
    for leaf_idx, ev in ordered:
        etype = str(ev["event_type"])
        host = str(ev["host"])
        user = ev.get("user")
        meta = ev.get("metadata") or {}
        src_ip = _dedupe_key_ip(meta)
        ts = _parse_utc(str(ev["timestamp_utc"]))
        key = (host, str(user or ""), src_ip)

        if etype == "auth_failure":
            bucket = failure_buckets[key]
            bucket.append((leaf_idx, ts))
            # Prune failures outside rolling window
            failure_buckets[key] = [
                (i, t) for i, t in bucket if (ts - t).total_seconds() <= brute_force_window_sec
            ]
        elif etype == "auth_success":
            recent = [
                (i, t)
                for i, t in failure_buckets.get(key, [])
                if 0 <= (ts - t).total_seconds() <= brute_force_window_sec
            ]
            if len(recent) >= brute_force_threshold:
                indices = [i for i, _ in recent] + [leaf_idx]
                findings.append(
                    Finding(
                        rule_id="CL-001",
                        mitre_id="T1110",
                        title="Repeated Authentication Failures Followed by Success",
                        severity="high",
                        experimental=False,
                        leaf_indices=indices,
                        timestamp_utc=str(ev["timestamp_utc"]),
                        host=host,
                        user=user,
                        summary=(
                            f"{len(recent)} auth failures within {brute_force_window_sec}s "
                            f"followed by success (src_ip={src_ip or 'N/A'})"
                        ),
                        details={
                            "failure_count": len(recent),
                            "src_ip": src_ip or "N/A",
                        },
                    )
                )
                failure_buckets[key] = []

    # Index 4624 logons by (host, TargetLogonId) for CL-005 join
    logons_4624: dict[tuple[str, str], list[tuple[int, datetime, str]]] = defaultdict(list)
    for leaf_idx, ev in ordered:
        if ev.get("source") == "evtx" and ev.get("event_id") == "4624":
            meta = ev.get("metadata") or {}
            logon_id = str(meta.get("TargetLogonId") or "").strip().lower()
            logon_type = str(meta.get("LogonType") or "").strip()
            if logon_id and logon_id != "-":
                logons_4624[(str(ev["host"]), logon_id)].append(
                    (leaf_idx, _parse_utc(str(ev["timestamp_utc"])), logon_type)
                )

    for leaf_idx, ev in ordered:
        source = str(ev["source"])
        event_id = ev.get("event_id")
        etype = str(ev["event_type"])
        host = str(ev["host"])
        user = ev.get("user")
        meta = ev.get("metadata") or {}

        # CL-002: Audit log cleared (Security 1102 or System 104)
        channel = str(meta.get("channel") or "")
        if source == "evtx" and (
            (event_id == "1102" and channel == "Security")
            or (event_id == "104" and channel == "System")
        ):
            findings.append(
                Finding(
                    rule_id="CL-002",
                    mitre_id="T1070.001",
                    title="Windows Event Log Cleared",
                    severity="critical",
                    experimental=False,
                    leaf_indices=[leaf_idx],
                    timestamp_utc=str(ev["timestamp_utc"]),
                    host=host,
                    user=user,
                    summary=f"Event log cleared (EventID {event_id})",
                    details={"event_id": str(event_id)},
                )
            )

        # CL-003: Account created (EVTX 4720 or Linux useradd/adduser)
        if (source == "evtx" and event_id == "4720") or etype == "account_created":
            findings.append(
                Finding(
                    rule_id="CL-003",
                    mitre_id="T1136.001",
                    title="Local/Domain Account Created",
                    severity="medium",
                    experimental=False,
                    leaf_indices=[leaf_idx],
                    timestamp_utc=str(ev["timestamp_utc"]),
                    host=host,
                    user=user,
                    summary=f"Account created: {user or 'unknown'}",
                    details={"source": source},
                )
            )

        # CL-004: New Windows Service Installed (7045)
        if source == "evtx" and event_id == "7045":
            svc_name = str(meta.get("ServiceName") or "unknown")
            img_path = str(meta.get("ImagePath") or "")
            suspicious = bool(_SUSPICIOUS_SERVICE_PATTERNS.search(img_path))
            findings.append(
                Finding(
                    rule_id="CL-004",
                    mitre_id="T1543.003",
                    title="New Windows Service Installed",
                    severity="high" if suspicious else "medium",
                    experimental=False,
                    leaf_indices=[leaf_idx],
                    timestamp_utc=str(ev["timestamp_utc"]),
                    host=host,
                    user=user,
                    summary=f"Service installed: {svc_name} (suspicious_path={suspicious})",
                    details={
                        "service_name": svc_name,
                        "image_path": img_path,
                        "suspicious_path": suspicious,
                    },
                )
            )

        # CL-005: Special privileges assigned (4672) joined to 4624 on LogonId
        if source == "evtx" and event_id == "4672":
            if _is_builtin_or_machine_account(user):
                continue
            subj_logon_id = str(meta.get("SubjectLogonId") or "").strip().lower()
            ts_4672 = _parse_utc(str(ev["timestamp_utc"]))
            matched_idx: int | None = None
            matched_logon_type = "uncorrelated_logon_type"

            if subj_logon_id:
                candidates = logons_4624.get((host, subj_logon_id), [])
                best_delta = 6.0
                for c_idx, c_ts, c_ltype in candidates:
                    delta = abs((ts_4672 - c_ts).total_seconds())
                    if delta <= 5.0 and delta < best_delta:
                        best_delta = delta
                        matched_idx = c_idx
                        matched_logon_type = c_ltype or "unknown"

            # Exclude Service logons (LogonType 5) via joined 4624
            if matched_logon_type == "5":
                continue

            indices = [matched_idx, leaf_idx] if matched_idx is not None else [leaf_idx]
            findings.append(
                Finding(
                    rule_id="CL-005",
                    mitre_id="T1078",
                    title="Special Privileges Assigned to Non-Service Account",
                    severity="medium",
                    experimental=False,
                    leaf_indices=indices,
                    timestamp_utc=str(ev["timestamp_utc"]),
                    host=host,
                    user=user,
                    summary=(
                        f"4672 privileges assigned to {user or 'unknown'} "
                        f"(logon_type={matched_logon_type})"
                    ),
                    details={
                        "logon_id": subj_logon_id or "unknown",
                        "logon_type": matched_logon_type,
                    },
                )
            )

    return findings
