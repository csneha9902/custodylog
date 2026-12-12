"""Experimental CL-006 detector: per-user unusual logon hours (synthetic-only baseline)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from chainlens.models import Finding


def run_experimental_unusual_hours(
    events: list[tuple[int, dict[str, Any]]],
    *,
    min_baseline_events: int = 20,
) -> list[Finding]:
    """Flag auth_success events occurring in an unseen UTC hour after >= min_baseline_events."""
    findings: list[Finding] = []
    ordered = sorted(
        events,
        key=lambda p: datetime.fromisoformat(str(p[1]["timestamp_utc"]).replace("Z", "+00:00")),
    )
    user_hour_counts: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
    user_totals: Counter[tuple[str, str]] = Counter()

    for leaf_idx, ev in ordered:
        if ev.get("event_type") != "auth_success":
            continue
        user = ev.get("user")
        if not user:
            continue
        host = str(ev["host"])
        key = (host, str(user))
        dt = datetime.fromisoformat(str(ev["timestamp_utc"]).replace("Z", "+00:00"))
        hour = dt.hour

        prior_total = user_totals[key]
        if prior_total >= min_baseline_events and user_hour_counts[key][hour] == 0:
            findings.append(
                Finding(
                    rule_id="CL-006",
                    mitre_id="T1078",
                    title="[Experimental] Logon at Unusual Hour for User",
                    severity="low",
                    experimental=True,
                    leaf_indices=[leaf_idx],
                    timestamp_utc=str(ev["timestamp_utc"]),
                    host=host,
                    user=str(user),
                    summary=(
                        f"User {user} logged on at UTC hour {hour:02d}:00 with 0 prior logons "
                        f"across {prior_total} baseline events"
                    ),
                    details={
                        "utc_hour": hour,
                        "baseline_count": prior_total,
                    },
                )
            )

        user_hour_counts[key][hour] += 1
        user_totals[key] += 1

    return findings
