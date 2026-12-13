"""
Olympus Incident Responder | Status Update Drafting
(c) 2026 Olympus Cyber. All rights reserved.

Drafts an executive status update from the ledger. The analyst edits the
draft; the published text is hashed and stored as evidence of what the
client was told and when.
"""

from __future__ import annotations

import datetime as _dt

from .case import Case, CaseState
from . import catalog

EVENT_LABELS = {
    "tool.set": "Tool inventory updated",
    "cred.requested": "Credential requested",
    "cred.received": "Credential received",
    "cred.script_issued": "Bootstrap script issued",
    "cred.provisioned": "Read-only API identity provisioned",
    "cred.verified": "Credential verified",
    "cred.revoked": "Credential revoked",
    "question.opened": "Investigation question opened",
    "evidence.added": "Evidence collected",
    "evidence.reviewed": "Evidence reviewed",
    "pivot.added": "Indicator added",
    "finding.added": "Finding recorded",
    "decision.proposed": "Decision put to you",
    "decision.made": "Decision approved",
    "decision.done": "Approved step completed",
}


def _parse(ts: str) -> _dt.datetime:
    return _dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=_dt.timezone.utc)


def draft(case: Case) -> str:
    s: CaseState = case.state()
    m = s.meta
    tools = catalog.tools()
    now = _dt.datetime.now(_dt.timezone.utc)
    n = len(s.statuses) + 1
    last_ts = max((st["ts"] for st in s.statuses.values()), default=m.get("opened_at"))
    cadence = int(m.get("status_cadence_hours") or 24)
    next_update = now + _dt.timedelta(hours=cadence)

    since = [e for e in case.ledger.entries() if e["ts"] > (last_ts or "") and e["type"] in EVENT_LABELS]
    counts: dict[str, int] = {}
    for e in since:
        counts[EVENT_LABELS[e["type"]]] = counts.get(EVENT_LABELS[e["type"]], 0) + 1

    confirmed = [f for f in s.findings.values()]
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    confirmed.sort(key=lambda f: sev_order.get(f.get("severity"), 9))
    pbs = catalog.playbooks()
    open_q = [q for q in s.questions.values() if pbs.get(q["playbook"], {}).get("category") != "CONTAIN"
              and (not q["evidence"] or any(s.evidence[e].get("verdict") == "NEEDS REVIEW" for e in q["evidence"]))]
    blocked = [c for c in s.creds.values() if c.get("state") not in ("VERIFIED", "REVOKED")]

    lines = []
    lines.append(f"STATUS UPDATE {n} | {m.get('client')} | {m.get('engagement_id')}")
    lines.append(f"As of {now.strftime('%Y-%m-%d %H:%M')} UTC | Prepared by {m.get('lead')}")
    lines.append("")
    lines.append("BOTTOM LINE")
    if confirmed:
        top = confirmed[0]
        lines.append(f"{len(confirmed)} finding(s) recorded. Most severe: {top['severity']}, {top['title']}.")
    else:
        lines.append("No findings confirmed yet. Investigation is in progress.")
    lines.append("[Edit: one sentence on business impact and the decision you need]")
    lines.append("")
    lines.append("WHAT WE KNOW")
    if confirmed:
        for f in confirmed:
            lines.append(f"- [{f['severity']}] {f['title']}: {f['statement']}")
    else:
        lines.append("- Nothing confirmed yet")
    lines.append("")
    lines.append("WHAT CHANGED SINCE THE LAST UPDATE")
    if counts:
        for label, c in counts.items():
            lines.append(f"- {label}: {c}")
    else:
        lines.append("- No new activity logged")
    lines.append("")
    lines.append("WHAT WE ARE DOING NOW")
    if open_q:
        for q in open_q:
            lines.append(f"- {q['qid']} {q['title']}")
    else:
        lines.append("- Investigation questions answered; remaining work is the approved remediation")
    lines.append("")
    made = [d for d in s.decisions.values() if d.get("approval") and d["approval"]["ts"] > (last_ts or "")]
    if made:
        lines.append("DECISIONS YOU MADE")
        for d in made:
            a = d["approval"]
            lines.append(f"- {d['title']}: {a['choice_label']} (approved by {a['approved_by']}"
                         f"{'' if a.get('followed_recommendation') else ', alternative to our recommendation'})"
                         f"{' | DONE' if d['state'] == 'DONE' else ' | in progress'}")
        lines.append("")
    order = {"contain": 0, "business": 1, "harden": 2}
    waiting = sorted([d for d in s.decisions.values() if d["state"] in ("PENDING", "DEFERRED")],
                     key=lambda d: (d["state"] == "DEFERRED", order.get(d.get("category"), 9), d["seq"]))
    lines.append("WHAT WE NEED FROM YOU")
    for d in waiting:
        rec = next((o["label"] for o in d["options"] if o["key"] == d["recommended"]), "")
        lines.append(f"- DECISION {d['did']}: {d['title']}. We recommend: {rec}. Owner: {d.get('owner', 'Client')}")
    if blocked:
        for c in blocked:
            label = tools.get(c.get("tool"), {}).get("label", c.get("tool"))
            lines.append(f"- {label} access ({c['state'].title()}). Owner: client IT. Due: next update")
    elif not waiting:
        lines.append("- Nothing outstanding")
    lines.append("")
    watch = [p for p in s.pivots.values() if p.get("disposition") != "cleared"]
    if watch:
        lines.append("INDICATORS TO BLOCK OR WATCH")
        for p in watch:
            lines.append(f"- {p['type'].upper()} {p['value']}" + (f" ({p['note']})" if p.get("note") else ""))
        lines.append("")
    lines.append(f"NEXT UPDATE: {next_update.strftime('%Y-%m-%d %H:%M')} UTC")
    return "\n".join(lines)
