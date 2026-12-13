"""
Olympus Incident Responder | Tool and Playbook Catalog
(c) 2026 Olympus Cyber. All rights reserved.
"""

from __future__ import annotations

import datetime as _dt
import os
from functools import lru_cache
from pathlib import Path

import yaml

HERE = Path(__file__).parent


@lru_cache
def tools() -> dict[str, dict]:
    data = yaml.safe_load((HERE / "tools.yaml").read_text())
    return {t["id"]: t for t in data["tools"]}


def playbook_dirs() -> list[Path]:
    dirs = [HERE / "playbooks"]
    extra = os.environ.get("OIR_PLAYBOOKS")
    if extra:
        dirs += [Path(p) for p in extra.split(os.pathsep) if p]
    return dirs


def playbooks() -> dict[str, dict]:
    """Loaded fresh each call so analysts can drop in new YAML without a restart."""
    out = {}
    for d in playbook_dirs():
        if not d.exists():
            continue
        for f in sorted(d.glob("*.yaml")):
            pb = yaml.safe_load(f.read_text())
            pb["_file"] = f.name
            out[pb["id"]] = pb
    return out


def render(template: str, inputs: dict, odata: bool = False) -> str:
    """Fill {{name}} placeholders. {{since}} is derived from {{days}}.

    Double quotes are stripped (KQL string safety); for OData filters single
    quotes are doubled per the OData escaping rule.
    """
    values = dict(inputs)
    try:
        days = int(values.get("days") or 0)
    except ValueError:
        days = 0
    since = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)
    values.setdefault("since", since.strftime("%Y-%m-%dT%H:%M:%SZ"))
    out = template
    for k, v in values.items():
        val = str(v).replace('"', "").replace("\\", "").replace("\n", " ")
        if odata:
            val = val.replace("'", "''")
        out = out.replace("{{" + k + "}}", val)
    return out


def playbooks_for_pivot(pivot_type: str) -> list[dict]:
    return [pb for pb in playbooks().values()
            if (pb.get("pivot_input") or {}).get("type") == pivot_type]


@lru_cache
def lessons() -> list[dict]:
    return yaml.safe_load((HERE / "lessons.yaml").read_text())["lessons"]


def lessons_for(source: dict, playbook_id: str) -> list[dict]:
    """Lessons whose match terms appear in this source (tool, method, query, playbook)."""
    hay = " ".join([source.get("tool", ""), source.get("method", ""), source.get("id", ""),
                    source.get("query", ""), source.get("path", ""), playbook_id]).lower()
    return [l for l in lessons() if any(m.lower() in hay for m in l.get("match", []))]


# Default retention by collection method (days). A source can set retention_days.
RETENTION_DAYS = {"graph_hunting": 30}

STAGES = ["initial_access", "identity_compromise", "persistence", "hands_on_keyboard",
          "actions_on_objectives"]


def auto_verdict(source: dict, inputs: dict, rows: int, error: str | None) -> tuple[str, str]:
    """Olympus verdict rules for connector results. Returns (verdict, reason)."""
    if error:
        if any(c in error for c in ("HTTP 403", "HTTP 401", "Forbidden", "not found", "HTTP 404")):
            return "SKIPPED", "Access or table not available: coverage gap, not a clean result"
        return "SKIPPED", "Collection failed: coverage gap until rerun"
    if rows:
        return "NEEDS REVIEW", "Rows returned; analyst review required"
    try:
        days = int(inputs.get("days") or 0)
    except ValueError:
        days = 0
    keep = source.get("retention_days") or RETENTION_DAYS.get(source.get("method", ""))
    if keep and days > keep:
        return "RETENTION LAPSED", f"Window {days}d exceeds {keep}d retention; absence is not proven"
    return "NOT FOUND", "No rows within retention"


@lru_cache
def decisions() -> dict:
    """Remediation decision library, keyed by id. Recommended option first."""
    out = {}
    for d in yaml.safe_load((HERE / "decisions.yaml").read_text()):
        d["options"] = sorted(d["options"], key=lambda o: not o.get("recommended"))
        out[d["id"]] = d
    return out


def intake_questions() -> list[dict]:
    return yaml.safe_load((HERE / "intake_questions.yaml").read_text())["questions"]
