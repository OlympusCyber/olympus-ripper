"""
Olympus Incident Responder | Engagement Case File
(c) 2026 Olympus Cyber. All rights reserved.

The ledger is the single source of truth. Case state (credentials,
questions, evidence, pivots, findings, status updates) is rebuilt by
replaying ledger entries, so nothing exists in the UI that is not
accounted for in the signed chain.

Case folder layout:
    <cases_root>/<engagement_id>/
        ledger.jsonl        hash-chained, signed event log
        instance.key        Ed25519 private key (0400)
        instance.pub        public key (hex) for third-party verification
        evidence/           content-addressed raw evidence, read-only (0444)
        exports/            reports, status updates, closeout bundles
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .ledger import Ledger, SigningKey, sha256_hex, utcnow

CRED_STATES = ["REQUESTED", "RECEIVED", "SCRIPT ISSUED", "PROVISIONED", "VERIFIED", "REVOKED"]
VERDICTS = ["CONFIRMED", "NOT FOUND", "PARTIAL", "NEEDS REVIEW", "RETENTION LAPSED", "SKIPPED"]
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]


def default_root() -> Path:
    return Path(os.environ.get("OIR_CASES", Path.home() / "OlympusIR" / "cases"))


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]+", "-", text.strip()).strip("-").upper()


@dataclass
class CaseState:
    meta: dict = field(default_factory=dict)
    tools: dict = field(default_factory=dict)          # tool_id -> {enabled, details}
    creds: dict = field(default_factory=dict)          # cred_id -> {...}
    questions: dict = field(default_factory=dict)      # qid -> {...}
    evidence: dict = field(default_factory=dict)       # eid -> {...}
    pivots: dict = field(default_factory=dict)         # pid -> {...}
    findings: dict = field(default_factory=dict)       # fid -> {...}
    statuses: dict = field(default_factory=dict)       # sid -> {...}
    decisions: dict = field(default_factory=dict)      # did -> {...} remediation choices put to the client
    facts: dict = field(default_factory=dict)          # day-one intake answers
    closed: Optional[dict] = None


class Case:
    def __init__(self, folder: Path):
        self.folder = folder
        self.evidence_dir = folder / "evidence"
        self.exports_dir = folder / "exports"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.signer = SigningKey(folder / "instance.key")
        pub = folder / "instance.pub"
        if not pub.exists():
            pub.write_text(self.signer.public_hex + "\n")
        self.ledger = Ledger(folder / "ledger.jsonl", self.signer)

    @property
    def id(self) -> str:
        return self.folder.name

    # ---------- creation / discovery ----------
    @classmethod
    def open_new(cls, root: Path, *, client: str, client_code: str, title: str,
                 engagement_type: str, lead: str, authorization_ref: str,
                 timezone: str, cadence_hours: int) -> "Case":
        year = utcnow()[:4]
        code = slug(client_code) or "CLIENT"
        n = 1
        while (root / f"IR-{year}-{code}-{n:03d}").exists():
            n += 1
        eid = f"IR-{year}-{code}-{n:03d}"
        folder = root / eid
        folder.mkdir(parents=True)
        case = cls(folder)
        case.ledger.append("engagement.opened", {
            "engagement_id": eid, "client": client, "client_code": code, "title": title,
            "engagement_type": engagement_type, "lead": lead,
            "authorization_ref": authorization_ref, "timezone": timezone,
            "status_cadence_hours": cadence_hours,
            "instance_public_key": case.signer.public_hex,
        }, actor=lead)
        return case

    @staticmethod
    def list_all(root: Path) -> list["Case"]:
        if not root.exists():
            return []
        return [Case(p) for p in sorted(root.iterdir(), reverse=True)
                if p.is_dir() and (p / "ledger.jsonl").exists()]

    # ---------- state replay ----------
    def state(self) -> CaseState:
        s = CaseState()
        for e in self.ledger.entries():
            t, d, ts, actor = e["type"], e["data"], e["ts"], e["actor"]
            ref = {"seq": e["seq"], "hash": e["hash"], "ts": ts, "actor": actor}
            if t == "engagement.opened":
                s.meta = {**d, "opened_at": ts}
            elif t == "intake.answered":
                s.facts.update({k: {"value": v, **ref} for k, v in d["answers"].items()})
            elif t == "tool.set":
                s.tools[d["tool"]] = {"enabled": d["enabled"], "details": d.get("details", ""), **ref}
            elif t.startswith("cred."):
                c = s.creds.setdefault(d["cred_id"], {"cred_id": d["cred_id"], "history": []})
                c["history"].append({"type": t, "data": d, **ref})
                if t == "cred.requested":
                    c.update(tool=d["tool"], label=d.get("label", ""), state="REQUESTED")
                elif t == "cred.received":
                    c.update(state="RECEIVED", intake=d)
                elif t == "cred.script_issued":
                    c.update(state="SCRIPT ISSUED", script=d)
                elif t == "cred.provisioned":
                    c.update(state="PROVISIONED", identity=d)
                elif t == "cred.verified":
                    if d.get("result") == "PASS":
                        c.update(state="VERIFIED")
                    c["last_verify"] = {**d, **ref}
                elif t == "cred.used":
                    c["use_count"] = c.get("use_count", 0) + 1
                elif t == "cred.revoked":
                    c.update(state="REVOKED", revocation=d)
            elif t == "question.opened":
                s.questions[d["qid"]] = {**d, **ref, "evidence": []}
            elif t == "evidence.added":
                s.evidence[d["eid"]] = {**d, **ref}
                if d.get("qid") in s.questions:
                    s.questions[d["qid"]]["evidence"].append(d["eid"])
                if d.get("cred_id") in s.creds:
                    c = s.creds[d["cred_id"]]
                    c["use_count"] = c.get("use_count", 0) + 1
            elif t == "evidence.reviewed":
                ev = s.evidence.get(d["eid"])
                if ev:
                    ev.setdefault("reviews", []).append({**d, **ref})
                    ev["verdict"] = d["verdict"]
            elif t == "pivot.added":
                s.pivots[d["pid"]] = {"disposition": "suspicious", **d, **ref}
            elif t == "pivot.disposition":
                if d["pid"] in s.pivots:
                    s.pivots[d["pid"]].update(disposition=d["disposition"], disposition_note=d.get("note", ""))
            elif t == "finding.added":
                s.findings[d["fid"]] = {**d, **ref}
            elif t == "decision.proposed":
                s.decisions[d["did"]] = {"state": "PENDING", "history": [], **d, **ref}
            elif t in ("decision.made", "decision.deferred", "decision.done"):
                dec = s.decisions.get(d["did"])
                if dec:
                    dec["history"].append({"type": t, **d, **ref})
                    if t == "decision.made":
                        dec.update(state="APPROVED", choice=d["choice"], approval={**d, **ref})
                    elif t == "decision.deferred":
                        dec.update(state="DEFERRED")
                    else:
                        dec.update(state="DONE", done={**d, **ref})
            elif t == "status.published":
                s.statuses[d["sid"]] = {**d, **ref}
            elif t == "engagement.closed":
                s.closed = {**d, **ref}
        return s

    # ---------- helpers ----------
    @staticmethod
    def next_id(prefix: str, existing: dict, width: int = 2) -> str:
        return f"{prefix}-{len(existing) + 1:0{width}d}"

    def store_blob(self, data: bytes, ext: str = "txt") -> dict:
        """Content-addressed, read-only evidence storage."""
        digest = sha256_hex(data)
        ext = re.sub(r"[^a-z0-9]", "", ext.lower())[:8] or "bin"
        path = self.evidence_dir / f"{digest}.{ext}"
        if not path.exists():
            path.write_bytes(data)
            os.chmod(path, 0o444)
        return {"sha256": digest, "stored_as": path.name, "size": len(data)}

    def blob_path(self, stored_as: str) -> Path:
        p = (self.evidence_dir / stored_as).resolve()
        if p.parent != self.evidence_dir.resolve():
            raise ValueError("invalid evidence path")
        return p

    def verify_blobs(self) -> list[dict]:
        """Re-hash every evidence file against the hash recorded in the ledger."""
        out = []
        for ev in self.state().evidence.values():
            p = self.evidence_dir / ev["stored_as"]
            actual = sha256_hex(p.read_bytes()) if p.exists() else None
            out.append({"eid": ev["eid"], "expected": ev["sha256"], "actual": actual,
                        "ok": actual == ev["sha256"]})
        return out

    def export_bundle(self) -> Path:
        """Zip the full case folder (minus private key) for closeout hand-off."""
        stamp = utcnow()[:19].replace(":", "").replace("-", "")
        base = self.exports_dir / f"{self.id}-closeout-{stamp}"
        staging = self.folder.parent / f".{self.id}-staging"
        if staging.exists():
            shutil.rmtree(staging)
        shutil.copytree(self.folder, staging,
                        ignore=shutil.ignore_patterns("instance.key", "exports"))
        archive = shutil.make_archive(str(base), "zip", staging)
        shutil.rmtree(staging)
        return Path(archive)
