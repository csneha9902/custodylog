"""Self-contained HTML forensic report exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import BaseLoader, Environment

from chainlens.models import Finding
from chainlens.storage.db import connect_db
from chainlens.storage.verify import VerificationReport, prove_leaf_inclusion

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ChainLens Forensic Timeline Report</title>
<style>
  body {
    font-family: system-ui, -apple-system, sans-serif;
    margin: 2rem; color: #111827; line-height: 1.5;
  }
  .badge { display: inline-block; padding: 0.35rem 0.75rem; border-radius: 6px; font-weight: 700; }
  .ok { background: #dcfce7; color: #166534; }
  .fail { background: #fee2e2; color: #991b1b; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; font-size: 0.9rem; }
  th, td { border: 1px solid #d1d5db; padding: 0.5rem; text-align: left; vertical-align: top; }
  th { background: #f3f4f6; }
  code { background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 3px; word-break: break-all; }
  .note {
    background: #fffbeb; border-left: 4px solid #d97706;
    padding: 0.75rem 1rem; margin: 1rem 0;
  }
</style>
</head>
<body>
  <h1>ChainLens Forensic Timeline Report</h1>
  <p>
    Ledger Verification Status:
    {% if verification.ok %}
      <span class="badge ok">VERIFIED</span>
    {% else %}
      <span class="badge fail">TAMPERED / INVALID</span>
    {% endif %}
  </p>
  <ul>
    <li><strong>Tree Size (leaves):</strong> {{ verification.tree_size }}</li>
    <li><strong>Merkle Root SHA-256:</strong> <code>{{ verification.root_hash }}</code></li>
    <li><strong>Signed Tree Heads (STHs):</strong> {{ verification.sth_count }}</li>
    <li><strong>Pinned Off-Host STH Checked:</strong> {{ verification.pinned_sth_checked }}</li>
  </ul>

  {% if verification.failures %}
  <h2>Verification Failures</h2>
  <table>
    <tr><th>Kind</th><th>Leaf Index</th><th>Detail</th></tr>
    {% for f in verification.failures %}
    <tr><td>{{ f.kind }}</td><td>{{ f.leaf_index }}</td><td>{{ f.detail }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}

  <h2>Evidence Sources (Bound in Merkle Tree)</h2>
  <table>
    <tr>
      <th>Leaf</th><th>Evidence ID</th><th>Source</th><th>File</th>
      <th>Raw SHA-256</th><th>Skipped</th><th>EVTX Record Gaps</th>
    </tr>
    {% for s in sources %}
    <tr>
      <td>{{ s.leaf_index }}</td>
      <td><code>{{ s.evidence_id }}</code></td>
      <td>{{ s.source }}</td>
      <td>{{ s.file_name }}</td>
      <td><code>{{ s.file_sha256 }}</code></td>
      <td>{{ s.skipped_count }}</td>
      <td>{{ s.record_id_gaps_json }}</td>
    </tr>
    {% endfor %}
  </table>

  <h2>Detection Findings (Derived Outside Merkle Tree)</h2>
  {% if findings %}
  <table>
    <tr>
      <th>Rule</th><th>MITRE</th><th>Severity</th><th>Timestamp (UTC)</th>
      <th>Host</th><th>User</th><th>Summary</th><th>Proof Sample</th>
    </tr>
    {% for f in findings %}
    <tr>
      <td>{{ f.rule_id }}{% if f.experimental %} (exp){% endif %}</td>
      <td>{{ f.mitre_id }}</td>
      <td>{{ f.severity }}</td>
      <td>{{ f.timestamp_utc }}</td>
      <td>{{ f.host }}</td>
      <td>{{ f.user or '-' }}</td>
      <td>{{ f.summary }}</td>
      <td><code>{{ proof_samples.get(f.leaf_indices[0], 'N/A')
        if f.leaf_indices else 'N/A' }}</code></td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p>No detection rules triggered.</p>
  {% endif %}

  <h2>Timeline Sample (First {{ events|length }} Events)</h2>
  <table>
    <tr>
      <th>Leaf</th><th>UTC Time</th><th>Source</th><th>Host</th>
      <th>User</th><th>Event</th><th>Message</th>
    </tr>
    {% for e in events %}
    <tr>
      <td>{{ e.leaf_index }}</td>
      <td>{{ e.timestamp_utc }}</td>
      <td>{{ e.source }}</td>
      <td>{{ e.host }}</td>
      <td>{{ e.user or '-' }}</td>
      <td>{{ e.event_id or e.event_type }}</td>
      <td>{{ e.message }}</td>
    </tr>
    {% endfor %}
  </table>

  <div class="note">
    <strong>Honest Limitations &amp; Coverage Boundary:</strong>
    <ul>
      <li>ChainLens proves integrity from ingestion forward, not pre-ingestion authenticity.</li>
      <li>STH timestamps reflect the local ingestion host clock.</li>
      <li>Covered: <code>ledger_leaves</code>, <code>evidence_sources</code>,
        and <code>events</code>.</li>
      <li>NOT covered: cached <code>findings</code>, recomputable
        <code>merkle_nodes</code>, and SQLite internal tables.</li>
    </ul>
  </div>
</body>
</html>
"""


def export_html(
    db_path: Path,
    out_path: Path,
    verification: VerificationReport,
    findings: list[Finding],
    *,
    max_events: int = 200,
) -> Path:
    """Render a self-contained HTML report with proof badges, sources, findings, and limitations."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect_db(db_path, readonly=True)
    try:
        sources = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM evidence_sources ORDER BY leaf_index ASC"
            ).fetchall()
        ]
        events = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM events ORDER BY timestamp_utc ASC, leaf_index ASC LIMIT ?",
                (max_events,),
            ).fetchall()
        ]
    finally:
        conn.close()

    proof_samples: dict[int, str] = {}
    if verification.ok:
        for f in findings[:20]:
            if f.leaf_indices:
                idx = f.leaf_indices[0]
                if idx not in proof_samples:
                    bundle: dict[str, Any] = prove_leaf_inclusion(db_path, idx)
                    proof_samples[idx] = json.dumps(
                        {
                            "leaf_hash": bundle["leaf_hash"][:16] + "...",
                            "audit_path_len": len(bundle["audit_path"]),
                        }
                    )

    env = Environment(loader=BaseLoader(), autoescape=True)
    tmpl = env.from_string(_HTML_TEMPLATE)
    html = tmpl.render(
        verification=verification,
        sources=sources,
        findings=findings,
        events=events,
        proof_samples=proof_samples,
    )
    out_path.write_text(html, encoding="utf-8")
    return out_path
