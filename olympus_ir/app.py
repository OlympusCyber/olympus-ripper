"""
Olympus Incident Responder | Web Application
(c) 2026 Olympus Cyber. All rights reserved.

Local web app. Binds to 127.0.0.1 by default; run one instance per
engagement VM. Every state change is a signed ledger entry.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, catalog, connectors, sitrep
from .case import CRED_STATES, SEVERITIES, VERDICTS, Case, default_root
from .ledger import sha256_hex

HERE = Path(__file__).parent
SCRIPTS = HERE / "scripts"
DISPOSITIONS = ["malicious", "suspicious", "cleared"]

app = FastAPI(title="Olympus Incident Responder", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(version=__version__, cred_states=CRED_STATES, dispositions=["malicious", "suspicious", "cleared"],
                             verdicts=VERDICTS, severities=SEVERITIES)


def root() -> Path:
    r = default_root()
    r.mkdir(parents=True, exist_ok=True)
    return r


# ---------------- request guards ----------------
@app.middleware("http")
async def same_origin_posts(request: Request, call_next):
    """Block cross-site form posts to the local app (CSRF from a browser tab)."""
    if request.method == "POST":
        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin:
            if urlparse(origin).netloc != request.headers.get("host"):
                return PlainTextResponse("Cross-origin request refused", status_code=403)
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def analyst(request: Request) -> str:
    return request.cookies.get("oir_analyst") or os.environ.get("OIR_ANALYST") or "analyst"


def get_case(eid: str) -> Case:
    folder = (root() / eid).resolve()
    if folder.parent != root().resolve() or not (folder / "ledger.jsonl").exists():
        raise HTTPException(404, "Engagement not found")
    return Case(folder)


def require_open(case: Case):
    if case.state().closed:
        raise HTTPException(409, "Engagement is closed. The ledger is sealed.")


def page(request: Request, name: str, **ctx):
    ctx.setdefault("analyst", analyst(request))
    return templates.TemplateResponse(request, name, ctx)


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


# ---------------- engagements ----------------
@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    cases = []
    for c in Case.list_all(root()):
        s = c.state()
        cases.append({"id": c.id, "meta": s.meta, "closed": s.closed,
                      "findings": len(s.findings), "questions": len(s.questions)})
    return page(request, "home.html", cases=cases)


@app.post("/analyst")
def set_analyst(name: str = Form(...)):
    r = back("/")
    r.set_cookie("oir_analyst", name.strip()[:80], httponly=True, samesite="strict")
    return r


@app.post("/engagements")
def create_engagement(request: Request, client: str = Form(...), client_code: str = Form(...),
                      title: str = Form(...), engagement_type: str = Form("Incident Response"),
                      authorization_ref: str = Form(""), timezone: str = Form("UTC"),
                      cadence_hours: int = Form(24)):
    case = Case.open_new(root(), client=client.strip(), client_code=client_code, title=title.strip(),
                         engagement_type=engagement_type, lead=analyst(request),
                         authorization_ref=authorization_ref.strip(), timezone=timezone,
                         cadence_hours=cadence_hours)
    return back(f"/e/{case.id}/intake")


@app.get("/e/{eid}", response_class=HTMLResponse)
def dashboard(request: Request, eid: str):
    case = get_case(eid)
    s = case.state()
    tools = catalog.tools()
    last_status = max(s.statuses.values(), key=lambda x: x["seq"], default=None)
    recent = case.ledger.all()[-12:][::-1]
    return page(request, "dashboard.html", case=case, s=s, tools=tools,
                integrity=case.ledger.verify(), last_status=last_status, recent=recent)


# ---------------- tool intake ----------------
@app.get("/e/{eid}/intake", response_class=HTMLResponse)
def intake(request: Request, eid: str):
    case = get_case(eid)
    return page(request, "intake.html", case=case, s=case.state(), tools=catalog.tools(),
                iq=catalog.intake_questions())


@app.post("/e/{eid}/intake")
async def intake_save(request: Request, eid: str):
    case = get_case(eid)
    require_open(case)
    form = await request.form()
    s = case.state()
    who = analyst(request)
    tools = catalog.tools()
    answers = {}
    for q in catalog.intake_questions():
        v = str(form.get(f"fact_{q['id']}", "")).strip()
        if v != (s.facts.get(q["id"], {}).get("value") or ""):
            answers[q["id"]] = v
    if answers:
        case.ledger.append("intake.answered", {"answers": answers}, who)
    for tid, t in tools.items():
        enabled = form.get(f"tool_{tid}") == "on"
        details = str(form.get(f"details_{tid}", "")).strip()
        cur = s.tools.get(tid)
        if cur is None and not enabled:
            continue
        if cur and cur["enabled"] == enabled and cur.get("details", "") == details:
            continue
        case.ledger.append("tool.set", {"tool": tid, "enabled": enabled, "details": details}, who)
        has_cred = any(c.get("tool") == tid for c in s.creds.values())
        if enabled and not t.get("rides_on") and not has_cred:
            cid = Case.next_id("C", case.state().creds)
            case.ledger.append("cred.requested", {"cred_id": cid, "tool": tid, "label": t["label"],
                                                  "auth_model": t["auth_model"]}, who)
    return back(f"/e/{eid}/creds")


# ---------------- credential ceremony ----------------
@app.get("/e/{eid}/creds", response_class=HTMLResponse)
def creds(request: Request, eid: str):
    case = get_case(eid)
    return page(request, "creds.html", case=case, s=case.state(), tools=catalog.tools())


@app.get("/e/{eid}/creds/{cid}", response_class=HTMLResponse)
def cred_detail(request: Request, eid: str, cid: str, error: str = ""):
    case = get_case(eid)
    s = case.state()
    c = s.creds.get(cid) or (_ for _ in ()).throw(HTTPException(404))
    tool = catalog.tools()[c["tool"]]
    return page(request, "cred.html", case=case, s=s, c=c, tool=tool, error=error,
                now=_dt.datetime.now().strftime("%Y-%m-%dT%H:%M"))


@app.post("/e/{eid}/creds/{cid}/received")
def cred_received(request: Request, eid: str, cid: str, provided_by: str = Form(...),
                  provided_by_role: str = Form(""), received_at: str = Form(...),
                  channel: str = Form(...), authorization_ref: str = Form(""),
                  scope_notes: str = Form("")):
    case = get_case(eid)
    require_open(case)
    case.ledger.append("cred.received", {
        "cred_id": cid, "provided_by": provided_by, "provided_by_role": provided_by_role,
        "received_at_local": received_at, "channel": channel,
        "authorization_ref": authorization_ref, "scope_notes": scope_notes}, analyst(request))
    return back(f"/e/{eid}/creds/{cid}")


@app.get("/e/{eid}/creds/{cid}/script")
def cred_script(request: Request, eid: str, cid: str):
    case = get_case(eid)
    require_open(case)
    c = case.state().creds[cid]
    tool = catalog.tools()[c["tool"]]
    name = tool.get("bootstrap_script")
    if not name:
        raise HTTPException(404, "This tool has no bootstrap script")
    data = (SCRIPTS / name).read_bytes()
    case.ledger.append("cred.script_issued", {"cred_id": cid, "script": name,
                                              "sha256": sha256_hex(data)}, analyst(request))
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _check_receipt(case: Case, c: dict, r: dict, expected_type: str) -> list[str]:
    problems = []
    if r.get("ReceiptType") != expected_type:
        problems.append(f"Receipt type is {r.get('ReceiptType')}, expected {expected_type}")
    if r.get("EngagementId") != case.id:
        problems.append(f"Receipt engagement {r.get('EngagementId')} does not match {case.id}")
    issued = (c.get("script") or {}).get("sha256")
    if issued and r.get("ScriptSha256") != issued:
        problems.append("Script hash in receipt does not match the script this app issued")
    if expected_type.endswith("Provision"):
        if r.get("KeyExportable") is not False:
            problems.append("Receipt does not confirm a non-exportable key")
        for k in ("TenantId", "AppId", "CertThumbprint", "KeyVaultKeyId"):
            if not r.get(k):
                problems.append(f"Receipt missing {k}")
    return problems


@app.post("/e/{eid}/creds/{cid}/receipt")
async def cred_receipt(request: Request, eid: str, cid: str, receipt: UploadFile = File(...),
                       mode: str = Form("provision")):
    case = get_case(eid)
    require_open(case)
    c = case.state().creds[cid]
    raw = await receipt.read()
    try:
        r = json.loads(raw.decode("utf-8-sig"))
    except Exception:
        return back(f"/e/{eid}/creds/{cid}?error=Receipt is not valid JSON")
    expected = "OIR.M365.Provision" if mode == "provision" else "OIR.M365.Revoke"
    problems = _check_receipt(case, c, r, expected)
    if problems:
        return back(f"/e/{eid}/creds/{cid}?error=" + "; ".join(problems))
    blob = case.store_blob(raw, "json")
    etype = "cred.provisioned" if mode == "provision" else "cred.revoked"
    case.ledger.append(etype, {"cred_id": cid, "method": "receipt", "receipt": r,
                               "receipt_sha256": blob["sha256"], "stored_as": blob["stored_as"]},
                       analyst(request))
    return back(f"/e/{eid}/creds/{cid}")


@app.post("/e/{eid}/creds/{cid}/manual")
def cred_manual(request: Request, eid: str, cid: str, action: str = Form(...),
                vault_ref: str = Form(""), fingerprint: str = Form(""), identity: str = Form(""),
                expires: str = Form(""), notes: str = Form(""), result: str = Form("PASS")):
    case = get_case(eid)
    require_open(case)
    who = analyst(request)
    if action == "provisioned":
        case.ledger.append("cred.provisioned", {"cred_id": cid, "method": "manual",
                           "vault_ref": vault_ref, "secret_sha256_prefix": fingerprint[:16],
                           "identity": identity, "expires": expires, "notes": notes}, who)
    elif action == "verified":
        case.ledger.append("cred.verified", {"cred_id": cid, "method": "manual",
                                             "result": result, "notes": notes}, who)
    elif action == "revoked":
        case.ledger.append("cred.revoked", {"cred_id": cid, "method": "manual", "notes": notes}, who)
    return back(f"/e/{eid}/creds/{cid}")


@app.post("/e/{eid}/creds/{cid}/verify")
def cred_verify(request: Request, eid: str, cid: str):
    case = get_case(eid)
    require_open(case)
    c = case.state().creds[cid]
    receipt = (c.get("identity") or {}).get("receipt")
    if not receipt:
        return back(f"/e/{eid}/creds/{cid}?error=No provisioning receipt on file")
    try:
        res = connectors.verify_identity(receipt)
    except Exception as e:  # recorded, not hidden
        res = {"result": "FAIL", "error": str(e)[:1000]}
    case.ledger.append("cred.verified", {"cred_id": cid, "method": "graph_organization", **res},
                       analyst(request))
    return back(f"/e/{eid}/creds/{cid}")


# ---------------- questions ----------------
def _source_status(s, src: dict) -> dict:
    tools = catalog.tools()
    tid = src["tool"]
    t = tools.get(tid, {})
    enabled = s.tools.get(tid, {}).get("enabled", False)
    cred_tool = t.get("rides_on") or tid
    cred = next((c for c in s.creds.values() if c.get("tool") == cred_tool and c.get("state") != "REVOKED"), None)
    runnable = src["method"] in ("graph_hunting", "graph_rest") and cred and cred.get("state") == "VERIFIED"
    return {"enabled": enabled, "cred": cred, "runnable": bool(runnable), "tool_label": t.get("label", tid)}


@app.get("/e/{eid}/questions", response_class=HTMLResponse)
def questions(request: Request, eid: str, playbook: str = "", prefill: str = ""):
    case = get_case(eid)
    s = case.state()
    pbs = catalog.playbooks()
    avail = {}
    for pid, pb in pbs.items():
        srcs = pb.get("sources", [])
        avail[pid] = sum(1 for src in srcs if s.tools.get(src["tool"], {}).get("enabled"))
    pre = json.loads(prefill) if prefill else {}
    return page(request, "questions.html", case=case, s=s, playbooks=pbs, avail=avail,
                selected=playbook, prefill=pre)


@app.post("/e/{eid}/questions")
async def question_open(request: Request, eid: str):
    case = get_case(eid)
    require_open(case)
    form = await request.form()
    pb = catalog.playbooks()[form["playbook"]]
    inputs = {i["name"]: str(form.get(f"in_{i['name']}") or i.get("default", "")).strip()
              for i in pb.get("inputs", [])}
    for i in pb.get("inputs", []):
        if i.get("required") and not inputs[i["name"]]:
            raise HTTPException(400, f"{i['label']} is required")
    qid = Case.next_id("Q", case.state().questions)
    title = pb["title"]
    detail = ", ".join(f"{k}={v}" for k, v in inputs.items())
    case.ledger.append("question.opened", {"qid": qid, "playbook": pb["id"], "title": title,
                                           "inputs": inputs, "detail": detail,
                                           "from_pivot": form.get("from_pivot", "")}, analyst(request))
    return back(f"/e/{eid}/q/{qid}")


@app.get("/e/{eid}/q/{qid}", response_class=HTMLResponse)
def question(request: Request, eid: str, qid: str):
    case = get_case(eid)
    s = case.state()
    q = s.questions.get(qid) or (_ for _ in ()).throw(HTTPException(404))
    pb = catalog.playbooks().get(q["playbook"], {})
    sources = []
    for src in pb.get("sources", []):
        rendered = dict(src)
        if src.get("query"):
            rendered["rendered"] = catalog.render(src["query"], q["inputs"])
        if src.get("path"):
            rendered["rendered"] = catalog.render(src["path"], q["inputs"], odata=True)
        rendered.update(_source_status(s, src))
        rendered["evidence"] = [s.evidence[e] for e in q["evidence"] if s.evidence[e].get("source_id") == src["id"]]
        rendered["lessons"] = catalog.lessons_for(src, pb.get("id", ""))
        sources.append(rendered)
    return page(request, "question.html", case=case, s=s, q=q, pb=pb, sources=sources)


@app.post("/e/{eid}/q/{qid}/run/{source_id}")
def question_run(request: Request, eid: str, qid: str, source_id: str):
    case = get_case(eid)
    require_open(case)
    s = case.state()
    q = s.questions[qid]
    pb = catalog.playbooks()[q["playbook"]]
    src = next(x for x in pb["sources"] if x["id"] == source_id)
    st = _source_status(s, src)
    if not st["runnable"]:
        return back(f"/e/{eid}/q/{qid}")
    receipt = st["cred"]["identity"]["receipt"]
    started = _dt.datetime.now(_dt.timezone.utc).isoformat()
    try:
        if src["method"] == "graph_hunting":
            result = connectors.graph_hunt(receipt, catalog.render(src["query"], q["inputs"]))
        else:
            result = connectors.graph_get(receipt, catalog.render(src["path"], q["inputs"], odata=True))
        error = None
    except Exception as e:
        result, error = None, str(e)[:2000]
    payload = {"engagement": eid, "question": qid, "source": source_id, "started_utc": started,
               "completed_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(),
               "credential": st["cred"]["cred_id"], "app_id": receipt["AppId"],
               "tenant_id": receipt["TenantId"], "error": error, **(result or {})}
    raw = json.dumps(payload, indent=2, default=str).encode()
    blob = case.store_blob(raw, "json")
    rows = (result or {}).get("rows", 0)
    verdict, reason = catalog.auto_verdict(src, q["inputs"], rows, error)
    eid_ = Case.next_id("E", s.evidence, 4)
    case.ledger.append("evidence.added", {
        "eid": eid_, "qid": qid, "source_id": source_id, "source_name": src["name"], "tool": src["tool"],
        "method": src["method"], "collection": "connector", "cred_id": st["cred"]["cred_id"],
        "query": (result or {}).get("request", {}).get("query") or (result or {}).get("request", {}).get("path")
                 or catalog.render(src.get("query") or src.get("path", ""), q["inputs"]),
        "rows": rows, "error": error, "verdict": verdict, "verdict_reason": reason, "stage": src.get("stage", ""),
        "notes": f"Collected by connector. {reason}" + (f"; error: {error[:200]}" if error else ""),
        "filename": f"{qid}-{source_id}.json", **blob}, analyst(request))
    return back(f"/e/{eid}/q/{qid}#src-{source_id}")


@app.post("/e/{eid}/q/{qid}/evidence")
async def evidence_manual(request: Request, eid: str, qid: str, source_id: str = Form(...),
                          verdict: str = Form(...), rows: str = Form(""), notes: str = Form(""),
                          pasted: str = Form(""), query: str = Form(""),
                          upload: Optional[UploadFile] = File(None)):
    case = get_case(eid)
    require_open(case)
    s = case.state()
    q = s.questions[qid]
    pb = catalog.playbooks()[q["playbook"]]
    src = next(x for x in pb["sources"] if x["id"] == source_id)
    if upload is not None and upload.filename:
        data = await upload.read()
        fname = Path(upload.filename).name
        ext = fname.rsplit(".", 1)[-1] if "." in fname else "bin"
    elif pasted.strip():
        data, fname, ext = pasted.encode(), f"{qid}-{source_id}.txt", "txt"
    else:
        return back(f"/e/{eid}/q/{qid}#src-{source_id}")
    blob = case.store_blob(data, ext)
    st = _source_status(s, src)
    eid_ = Case.next_id("E", s.evidence, 4)
    case.ledger.append("evidence.added", {
        "eid": eid_, "qid": qid, "source_id": source_id, "source_name": src["name"],
        "tool": src["tool"], "method": src["method"], "collection": "manual",
        "cred_id": st["cred"]["cred_id"] if st["cred"] else "",
        "query": query or catalog.render(src.get("query") or src.get("path", ""), q["inputs"]),
        "rows": rows, "verdict": verdict if verdict in VERDICTS else "NEEDS REVIEW", "stage": src.get("stage", ""),
        "notes": notes, "filename": fname, **blob}, analyst(request))
    return back(f"/e/{eid}/q/{qid}#src-{source_id}")


@app.post("/e/{eid}/evidence/{ev}/verdict")
def evidence_verdict(request: Request, eid: str, ev: str, verdict: str = Form(...), notes: str = Form("")):
    """Analyst review of collected evidence. Recorded as a new entry; the original stays."""
    case = get_case(eid)
    require_open(case)
    s = case.state()
    e = s.evidence[ev]
    case.ledger.append("evidence.reviewed", {"eid": ev, "qid": e.get("qid"), "verdict": verdict,
                                             "notes": notes}, analyst(request))
    return back(f"/e/{eid}/q/{e['qid']}#src-{e['source_id']}")


@app.get("/e/{eid}/evidence/{ev}")
def evidence_download(eid: str, ev: str):
    case = get_case(eid)
    e = case.state().evidence.get(ev) or (_ for _ in ()).throw(HTTPException(404))
    return FileResponse(case.blob_path(e["stored_as"]), filename=f"{ev}-{e['filename']}")


# ---------------- pivots ----------------
@app.get("/e/{eid}/pivots", response_class=HTMLResponse)
def pivots(request: Request, eid: str):
    case = get_case(eid)
    s = case.state()
    runs = {p["pid"]: catalog.playbooks_for_pivot(p["type"]) for p in s.pivots.values()}
    return page(request, "pivots.html", case=case, s=s, runs=runs)


@app.post("/e/{eid}/pivots")
def pivot_add(request: Request, eid: str, ptype: str = Form(...), value: str = Form(...),
              note: str = Form(""), from_eid: str = Form(""), return_to: str = Form(""),
              disposition: str = Form("suspicious")):
    case = get_case(eid)
    require_open(case)
    s = case.state()
    value = value.strip()
    if not any(p["type"] == ptype and p["value"].lower() == value.lower() for p in s.pivots.values()):
        pid = Case.next_id("P", s.pivots)
        case.ledger.append("pivot.added", {"pid": pid, "type": ptype, "value": value, "note": note,
                                           "from_eid": from_eid,
                                           "disposition": disposition if disposition in DISPOSITIONS else "suspicious"},
                           analyst(request))
    return back(return_to if return_to.startswith("/e/") else f"/e/{eid}/pivots")


@app.post("/e/{eid}/pivots/{pid}/disposition")
def pivot_disposition(request: Request, eid: str, pid: str, disposition: str = Form(...), note: str = Form("")):
    case = get_case(eid)
    require_open(case)
    if disposition in DISPOSITIONS:
        case.ledger.append("pivot.disposition", {"pid": pid, "disposition": disposition, "note": note},
                           analyst(request))
    return back(f"/e/{eid}/pivots")


# ---------------- findings ----------------
@app.get("/e/{eid}/findings", response_class=HTMLResponse)
def findings(request: Request, eid: str):
    case = get_case(eid)
    return page(request, "findings.html", case=case, s=case.state(), lib=catalog.decisions())


@app.post("/e/{eid}/findings")
async def finding_add(request: Request, eid: str):
    case = get_case(eid)
    require_open(case)
    form = await request.form()
    s = case.state()
    ev_ids = [e for e in form.getlist("evidence") if e in s.evidence]
    qids = sorted({s.evidence[e]["qid"] for e in ev_ids})
    fid = Case.next_id("F", s.findings)
    case.ledger.append("finding.added", {
        "fid": fid, "title": form["title"].strip(), "severity": form["severity"],
        "scope": str(form.get("scope", "")).strip(),
        "statement": form["statement"].strip(), "recommendation": form.get("recommendation", "").strip(),
        "owner": form.get("owner", "").strip(), "due": form.get("due", ""),
        "evidence": ev_ids, "questions": qids,
        "evidence_hashes": {e: s.evidence[e]["sha256"] for e in ev_ids}}, analyst(request))
    return back(f"/e/{eid}/findings")


# ---------------- decisions (client approvals) ----------------
DECISION_ORDER = {"contain": 0, "business": 1, "harden": 2}


def decision_queue(s, scope: str = "") -> list[dict]:
    """Pending first, by priority (P1 first), then contain, business, harden; deferred last."""
    rank = {"PENDING": 0, "DEFERRED": 1}
    q = [d for d in s.decisions.values() if d["state"] in rank and (not scope or d.get("scope") == scope)]
    return sorted(q, key=lambda d: (rank[d["state"]], d.get("priority") or "P9",
                                    DECISION_ORDER.get(d.get("category"), 9), d["seq"]))


@app.post("/e/{eid}/decisions")
async def decision_propose(request: Request, eid: str):
    case = get_case(eid)
    require_open(case)
    form = await request.form()
    s = case.state()
    lib = catalog.decisions()
    tid = str(form.get("template", "")).strip()
    fid = str(form.get("fid", "")).strip()
    if fid and fid not in s.findings:
        raise HTTPException(400, "Unknown finding")
    if tid and tid != "custom":
        if tid not in lib:
            raise HTTPException(400, "Unknown decision template")
        d = lib[tid]
        title, why, owner, cat, options = d["title"], d["why"], d["owner"], d["category"], d["options"]
    else:
        title = str(form.get("title", "")).strip()
        why = str(form.get("why", "")).strip()
        owner = str(form.get("owner", "")).strip() or "Client"
        cat = str(form.get("category", "harden"))
        options = []
        for i, line in enumerate(l for l in str(form.get("options", "")).splitlines() if l.strip()):
            label, _, tradeoff = line.partition("|")
            options.append({"key": f"o{i + 1}", "label": label.strip(), "tradeoff": tradeoff.strip(),
                            "recommended": i == 0})
        if not title or len(options) < 2:
            raise HTTPException(400, "A decision needs a title and at least two options (recommended first)")
    did = Case.next_id("D", s.decisions)
    extra = {k: str(form.get(k, "")).strip() for k in ("scope", "ref", "priority", "due")}
    case.ledger.append("decision.proposed", {
        **extra, "did": did, "template": tid or "custom", "fid": fid, "title": title, "why": why,
        "owner": owner, "category": cat, "options": options,
        "recommended": next((o["key"] for o in options if o.get("recommended")), options[0]["key"])},
        analyst(request))
    return back(str(form.get("return_to") or f"/e/{eid}/findings"))


@app.get("/e/{eid}/brief", response_class=HTMLResponse)
def brief(request: Request, eid: str, d: str = "", scope: str = ""):
    """Status-update view with the decision queue. With a scope (an agency or business unit),
    only that scope's findings and decisions are shown, so one audience never sees another's rows."""
    case = get_case(eid)
    s = case.state()
    in_scope = lambda x: not scope or x.get("scope") == scope
    decs = [x for x in s.decisions.values() if in_scope(x)]
    queue = decision_queue(s, scope)
    current = s.decisions.get(d) if d and d in {x["did"] for x in decs} else (queue[0] if queue else None)
    sev = {k: i for i, k in enumerate(SEVERITIES)}
    fnd = sorted([f for f in s.findings.values() if in_scope(f)], key=lambda f: (sev.get(f["severity"], 9), f["fid"]))
    decided = sorted([x for x in decs if x["state"] in ("APPROVED", "DONE")], key=lambda x: x["approval"]["seq"])
    last = next((x["approval"] for x in reversed(decided) if x["approval"].get("channel") != "Imported"), {})
    scopes = sorted({x.get("scope") for x in s.decisions.values() if x.get("scope")})
    rollup = []
    for sc in ([] if scope else scopes):
        ds = [x for x in s.decisions.values() if x.get("scope") == sc]
        rollup.append({"scope": sc, "total": len(ds), "done": sum(x["state"] == "DONE" for x in ds),
                       "approved": sum(x["state"] == "APPROVED" for x in ds),
                       "waiting": sum(x["state"] in ("PENDING", "DEFERRED") for x in ds),
                       "p1_waiting": sum(x["state"] in ("PENDING", "DEFERRED") and x.get("priority") == "P1" for x in ds),
                       "critical_open": sum(x.get("category") == "contain" and x["state"] != "DONE" for x in ds)})
    pbs = catalog.playbooks()
    open_q = [] if scope else [q for q in s.questions.values() if pbs.get(q["playbook"], {}).get("category") != "CONTAIN"
              and (not q["evidence"] or any(s.evidence[e].get("verdict") == "NEEDS REVIEW" for e in q["evidence"]))]
    cadence = int(s.meta.get("status_cadence_hours") or 24)
    now = _dt.datetime.now(_dt.timezone.utc)
    return page(request, "brief.html", case=case, s=s, findings=fnd, queue=queue, current=current,
                decs=decs, decided=decided, total=len(decs), last=last, open_q=open_q, scope=scope,
                scopes=scopes, rollup=rollup, position=(queue.index(current) + 1 if current in queue else 0),
                n_update=len(s.statuses) + 1, now=now.strftime("%Y-%m-%d %H:%M"),
                next_update=(now + _dt.timedelta(hours=cadence)).strftime("%Y-%m-%d %H:%M"),
                integrity=case.ledger.verify())


def _brief_url(eid: str, scope: str) -> str:
    from urllib.parse import quote
    return f"/e/{eid}/brief" + (f"?scope={quote(scope)}" if scope else "")


@app.post("/e/{eid}/decisions/{did}/decide")
def decision_decide(request: Request, eid: str, did: str, choice: str = Form(...),
                    approved_by: str = Form(...), approved_role: str = Form(""),
                    channel: str = Form(""), note: str = Form(""), view: str = Form("")):
    case = get_case(eid)
    require_open(case)
    dec = case.state().decisions.get(did) or (_ for _ in ()).throw(HTTPException(404))
    if dec["state"] in ("APPROVED", "DONE"):
        raise HTTPException(409, f"{did} was already decided")
    opt = next((o for o in dec["options"] if o["key"] == choice), None)
    if not opt or not approved_by.strip():
        raise HTTPException(400, "Pick an option and name who approved it")
    case.ledger.append("decision.made", {
        "did": did, "choice": choice, "choice_label": opt["label"],
        "followed_recommendation": choice == dec["recommended"],
        "approved_by": approved_by.strip(), "approved_role": approved_role.strip(),
        "channel": channel.strip(), "note": note.strip()}, analyst(request))
    return back(_brief_url(eid, view))


@app.post("/e/{eid}/decisions/{did}/defer")
def decision_defer(request: Request, eid: str, did: str, note: str = Form(""), view: str = Form("")):
    case = get_case(eid)
    require_open(case)
    if did not in case.state().decisions:
        raise HTTPException(404)
    case.ledger.append("decision.deferred", {"did": did, "note": note.strip()}, analyst(request))
    return back(_brief_url(eid, view))


@app.post("/e/{eid}/decisions/{did}/done")
def decision_done(request: Request, eid: str, did: str, note: str = Form(""), view: str = Form("")):
    case = get_case(eid)
    require_open(case)
    dec = case.state().decisions.get(did) or (_ for _ in ()).throw(HTTPException(404))
    if dec["state"] != "APPROVED":
        raise HTTPException(409, "Only an approved decision can be marked done")
    case.ledger.append("decision.done", {"did": did, "note": note.strip()}, analyst(request))
    return back(_brief_url(eid, view))


# ---------------- status updates ----------------
@app.get("/e/{eid}/status", response_class=HTMLResponse)
def status(request: Request, eid: str):
    case = get_case(eid)
    s = case.state()
    history = sorted(s.statuses.values(), key=lambda x: x["seq"], reverse=True)
    return page(request, "status.html", case=case, s=s, draft=sitrep.draft(case), history=history)


@app.post("/e/{eid}/status")
def status_publish(request: Request, eid: str, text: str = Form(...), audience: str = Form(""),
                   channel: str = Form("")):
    case = get_case(eid)
    require_open(case)
    s = case.state()
    sid = Case.next_id("S", s.statuses)
    blob = case.store_blob(text.encode(), "txt")
    (case.exports_dir / f"{case.id}-{sid}-status.txt").write_text(text)
    case.ledger.append("status.published", {"sid": sid, "audience": audience, "channel": channel,
                                            "text": text, **blob}, analyst(request))
    return back(f"/e/{eid}/status")


# ---------------- ledger, report, closeout ----------------
@app.get("/e/{eid}/ledger", response_class=HTMLResponse)
def ledger_view(request: Request, eid: str):
    case = get_case(eid)
    return page(request, "ledger.html", case=case, s=case.state(), entries=case.ledger.all()[::-1],
                integrity=case.ledger.verify(), blobs=case.verify_blobs())


@app.get("/e/{eid}/ledger.jsonl")
def ledger_download(eid: str):
    case = get_case(eid)
    return FileResponse(case.ledger.path, filename=f"{case.id}-ledger.jsonl")


@app.get("/e/{eid}/report", response_class=HTMLResponse)
def report(request: Request, eid: str):
    case = get_case(eid)
    s = case.state()
    sev = {k: i for i, k in enumerate(SEVERITIES)}
    fnd = sorted(s.findings.values(), key=lambda f: (sev.get(f["severity"], 9), f["fid"]))
    chain, gaps = coverage(s)
    pbs = catalog.playbooks()
    containment = [s.evidence[e] for q in s.questions.values()
                   if pbs.get(q["playbook"], {}).get("category") == "CONTAIN" for e in q["evidence"]]
    unreviewed = [e for e in s.evidence.values() if e.get("verdict") == "NEEDS REVIEW"]
    answers = {qid: answer(q, s, pbs.get(q["playbook"], {})) for qid, q in s.questions.items()
               if pbs.get(q["playbook"], {}).get("category") != "CONTAIN"}
    return page(request, "report.html", case=case, s=s, findings=fnd, tools=catalog.tools(),
                work=effort(s, case.ledger.all()), answers=answers,
                chain=chain, gaps=gaps, containment=containment, unreviewed=unreviewed,
                iq={q["id"]: q for q in catalog.intake_questions()},
                integrity=case.ledger.verify(), blobs=case.verify_blobs(),
                generated=_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))


def coverage(s) -> tuple[list[dict], list[dict]]:
    """Attack-chain rollup and coverage gaps across all opened questions."""
    rank = {"OBSERVED": 3, "WEAK": 2, "NOT OBSERVED": 1, "NOT COVERED": 0}
    by_v = {"CONFIRMED": "OBSERVED", "PARTIAL": "WEAK", "NEEDS REVIEW": "WEAK", "NOT FOUND": "NOT OBSERVED"}
    chain = {st: {"stage": st, "status": "NOT COVERED", "evidence": []} for st in catalog.STAGES}
    gaps = []
    pbs = catalog.playbooks()
    has_ir = False
    for q in s.questions.values():
        pb = pbs.get(q["playbook"], {})
        if pb.get("category") == "CONTAIN":
            continue
        has_ir = has_ir or pb.get("category") == "IR"
        for src in pb.get("sources", []):
            evs = [s.evidence[e] for e in q["evidence"] if s.evidence[e].get("source_id") == src["id"]]
            enabled = s.tools.get(src["tool"], {}).get("enabled", False)
            st = src.get("stage")
            for ev in evs:
                mapped = by_v.get(ev.get("verdict"))
                if st in chain and mapped and rank[mapped] > rank[chain[st]["status"]]:
                    chain[st]["status"] = mapped
                if st in chain and mapped:
                    chain[st]["evidence"].append(ev["eid"])
            reason = None
            if not enabled:
                reason = "Tool not owned or not in scope"
            elif not evs:
                reason = "Not collected"
            elif all(ev.get("verdict") in ("SKIPPED", "RETENTION LAPSED") for ev in evs):
                reason = "; ".join(sorted({ev.get("verdict_reason") or ev.get("verdict") for ev in evs}))
            if reason:
                gaps.append({"qid": q["qid"], "source": src["name"], "tool": src["tool"], "reason": reason})
    grouped, nc = [], {}
    for g in gaps:
        if g["reason"] == "Not collected":
            nc.setdefault(g["qid"], []).append(g["source"])
        else:
            grouped.append(g)
    for qid, names in nc.items():
        grouped.append({"qid": qid, "source": f"{len(names)} source(s): " + ", ".join(names), "tool": "",
                        "reason": "Not searched in this engagement"})
    grouped.sort(key=lambda g: g["qid"])
    return (list(chain.values()) if has_ir else []), grouped


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def effort(s, entries: list[dict]) -> dict:
    """Level of effort, counted from the ledger and case state, not typed in."""
    pbs = catalog.playbooks()
    planned = sum(len(pbs.get(q["playbook"], {}).get("sources", [])) for q in s.questions.values())
    searched = {(e["qid"], e["source_id"]) for e in s.evidence.values()}
    ts = [_dt.datetime.fromisoformat(e["ts"].replace("Z", "+00:00")) for e in entries if e.get("ts")]
    hours = round((max(ts) - min(ts)).total_seconds() / 3600, 1) if len(ts) > 1 else 0
    disp = {d: sum(1 for p in s.pivots.values() if p.get("disposition") == d) for d in DISPOSITIONS}
    return {
        "questions": len(s.questions), "sources_planned": planned, "sources_searched": len(searched),
        "evidence": len(s.evidence), "rows": sum(_int(e.get("rows")) for e in s.evidence.values()),
        "reviews": sum(len(e.get("reviews", [])) for e in s.evidence.values()),
        "connector_runs": sum(1 for e in s.evidence.values() if e.get("collection") == "connector"),
        "pivots": len(s.pivots), "disp": disp, "findings": len(s.findings),
        "tools": sum(1 for t in s.tools.values() if t.get("enabled")),
        "creds_verified": sum(1 for c in s.creds.values() if c.get("state") in ("VERIFIED", "REVOKED")),
        "creds": len(s.creds), "statuses": len(s.statuses), "facts": sum(1 for f in s.facts.values() if f.get("value")),
        "entries": len(entries), "hours": hours, "days": len({t.date() for t in ts}),
        "analysts": sorted({e.get("actor") for e in entries if e.get("actor")}),
        "first": min(ts).strftime("%Y-%m-%d %H:%M") if ts else "", "last": max(ts).strftime("%Y-%m-%d %H:%M") if ts else "",
    }


def answer(q: dict, s, pb: dict) -> dict:
    """Plain answer to a question and why, derived from its evidence verdicts."""
    grc = pb.get("category") == "GRC"
    evs = [s.evidence[e] for e in q["evidence"]]
    srcs = pb.get("sources", [])
    hit = {e["source_id"] for e in evs}
    unsearched = [x["name"] for x in srcs if x["id"] not in hit]
    by = lambda v: [e for e in evs if e.get("verdict") == v]

    def why(items):
        out = []
        for e in items:
            note = (e.get("notes") or e.get("verdict_reason") or "").strip()
            for r in e.get("reviews", []):
                note = (r.get("notes") or note).strip()
            out.append(f"{e['source_name']} ({e['eid']}): {note}" if note else f"{e['source_name']} ({e['eid']})")
        return out

    if not evs:
        label, cls, reasons = "Not yet investigated", "", ["No evidence collected."]
    elif by("NEEDS REVIEW"):
        label, cls, reasons = "Pending analyst review", "warn", why(by("NEEDS REVIEW"))
    elif by("CONFIRMED"):
        label = "Gap confirmed" if grc else "Yes, confirmed"
        cls, reasons = "bad", why(by("CONFIRMED"))
        reasons += ["Also checked, nothing found: " + w for w in why(by("NOT FOUND"))]
    elif by("PARTIAL"):
        label, cls, reasons = "Partially answered", "warn", why(by("PARTIAL"))
    elif by("NOT FOUND"):
        nf = by("NOT FOUND")
        label = "Control holds" if grc else "Not observed"
        cls = "ok"
        reasons = [f"Searched {len(nf)} source(s) within retention; nothing found."] + why(nf)
    else:
        label, cls = "Cannot be answered", "warn"
        reasons = why(evs)
    limits = why(by("RETENTION LAPSED") + by("SKIPPED"))
    if unsearched:
        limits.append(f"{len(unsearched)} of {len(srcs)} planned sources not searched (listed under Coverage gaps)")
    return {"label": label, "cls": cls, "why": reasons, "limits": limits,
            "searched": len(hit & {x["id"] for x in srcs}), "of": len(srcs)}


@app.post("/e/{eid}/close")
def close(request: Request, eid: str, override_reason: str = Form("")):
    case = get_case(eid)
    require_open(case)
    s = case.state()
    open_creds = [c["cred_id"] for c in s.creds.values() if c.get("state") != "REVOKED"]
    if open_creds and not override_reason.strip():
        raise HTTPException(409, f"Revoke credentials first: {', '.join(open_creds)}")
    integrity = case.ledger.verify()
    bundle = case.export_bundle()
    case.ledger.append("engagement.closed", {
        "open_credentials_at_close": open_creds, "override_reason": override_reason,
        "ledger_head_before_close": integrity.get("head"), "entries": integrity.get("count"),
        "bundle": bundle.name, "bundle_sha256": sha256_hex(bundle.read_bytes())}, analyst(request))
    return back(f"/e/{eid}")


def main():
    import argparse
    import uvicorn
    p = argparse.ArgumentParser(prog="oir", description="Olympus Incident Responder")
    p.add_argument("--host", default=os.environ.get("OIR_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("OIR_PORT", "8484")))
    p.add_argument("--cases", help="Case folder root (default ~/OlympusIR/cases)")
    a = p.parse_args()
    if a.cases:
        os.environ["OIR_CASES"] = a.cases
    print(f"\n  OLYMPUS CYBER | Incident Responder {__version__}\n  Cases: {default_root()}\n"
          f"  Open http://{a.host}:{a.port}\n")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
