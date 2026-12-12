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
