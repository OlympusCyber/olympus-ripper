"""Olympus Incident Responder | end-to-end smoke tests (no live tenant)."""
import json
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("OIR_CASES", str(tmp_path))
    from olympus_ir.app import app
    c = TestClient(app)
    c.cookies.set("oir_analyst", "darrell")
    return c


def _open(client):
    r = client.post("/engagements", data={"client": "Acme", "client_code": "acme", "title": "BEC finance user",
                                          "authorization_ref": "SOW-1", "cadence_hours": 12}, follow_redirects=False)
    assert r.status_code == 303
    return r.headers["location"].split("/")[2]


def test_full_flow(client, tmp_path):
    eid = _open(client)
    assert eid.startswith("IR-") and "ACME" in eid
    # intake
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on", "tool_defender": "on", "tool_palo_alto": "on"})
    from olympus_ir.case import Case
    case = Case(tmp_path / eid)
    s = case.state()
    assert {c["tool"] for c in s.creds.values()} == {"m365", "palo_alto"}  # defender rides on m365
    m365 = next(c for c in s.creds.values() if c["tool"] == "m365")["cred_id"]
    pan = next(c for c in s.creds.values() if c["tool"] == "palo_alto")["cred_id"]
    # ceremony: intake, script, receipt
    client.post(f"/e/{eid}/creds/{m365}/received", data={"provided_by": "Jane", "received_at": "2026-12-12T09:00", "channel": "In person"})
    script = client.get(f"/e/{eid}/creds/{m365}/script")
    assert script.status_code == 200 and b"KeyNotExportable" in script.content
    issued_hash = case.state().creds[m365]["script"]["sha256"]
    receipt = {"ReceiptType": "OIR.M365.Provision", "EngagementId": eid, "TenantId": "t-1", "TenantName": "Acme",
               "AppId": "a-1", "CertThumbprint": "ab" * 20, "KeyVaultKeyId": "https://kv/keys/x/1", "KeyVaultName": "kv",
               "KeyExportable": False, "KeyType": "RSA-HSM", "GraphRolesGranted": ["AuditLog.Read.All"],
               "CredentialEndUtc": "2027-01-12T00:00:00Z", "ClientAdmin": "admin@acme", "ScriptSha256": issued_hash}
    # tampered receipt rejected
    bad = dict(receipt, KeyExportable=True)
    r = client.post(f"/e/{eid}/creds/{m365}/receipt", files={"receipt": ("r.json", json.dumps(bad))}, data={"mode": "provision"}, follow_redirects=False)
    assert "error=" in r.headers["location"]
    client.post(f"/e/{eid}/creds/{m365}/receipt", files={"receipt": ("r.json", json.dumps(receipt))}, data={"mode": "provision"})
    assert case.state().creds[m365]["state"] == "PROVISIONED"
    # manual api_key path
    client.post(f"/e/{eid}/creds/{pan}/received", data={"provided_by": "Bob", "received_at": "2026-12-12T09:00", "channel": "In person"})
    client.post(f"/e/{eid}/creds/{pan}/manual", data={"action": "provisioned", "vault_ref": "https://kv/secrets/pan", "fingerprint": "abcd" * 8})
    client.post(f"/e/{eid}/creds/{pan}/manual", data={"action": "verified", "result": "PASS", "notes": "show system info ok"})
    assert case.state().creds[pan]["state"] == "VERIFIED"
    # question + manual evidence + pivot + finding
    client.post(f"/e/{eid}/questions", data={"playbook": "ir-phish-click-user", "in_user": "cfo@acme.com", "in_days": "3"})
    qid = "Q-01"
    page = client.get(f"/e/{eid}/q/{qid}")
    assert page.status_code == 200 and "cfo@acme.com" in page.text
    client.post(f"/e/{eid}/q/{qid}/evidence", data={"source_id": "signins", "verdict": "CONFIRMED", "rows": "3",
                                                    "pasted": "IPAddress,Count\n185.220.101.4,3", "notes": "Tor exit"})
    s = case.state()
    ev = s.evidence["E-0001"]
    assert ev["verdict"] == "CONFIRMED" and len(ev["sha256"]) == 64
    client.post(f"/e/{eid}/pivots", data={"ptype": "ip", "value": "185.220.101.4", "from_eid": "E-0001"})
    client.post(f"/e/{eid}/pivots", data={"ptype": "ip", "value": "185.220.101.4"})  # dedup
    assert len(case.state().pivots) == 1
    assert "ir-ip-pivot" in client.get(f"/e/{eid}/pivots").text
    client.post(f"/e/{eid}/findings", data={"title": "Attacker signed in as CFO", "severity": "High",
                                            "statement": "3 sign-ins from Tor", "evidence": ["E-0001"]})
    f = case.state().findings["F-01"]
    assert f["evidence_hashes"]["E-0001"] == ev["sha256"] and f["questions"] == [qid]
    # status
    st = client.get(f"/e/{eid}/status")
    assert "BOTTOM LINE" in st.text and "Attacker signed in as CFO" in st.text
    client.post(f"/e/{eid}/status", data={"text": "STATUS UPDATE 1", "audience": "CFO"})
    # pages render
    for p in ["", "/intake", "/creds", f"/creds/{m365}", f"/creds/{pan}", "/questions", "/findings", "/ledger", "/report"]:
        assert client.get(f"/e/{eid}{p}").status_code == 200, p
    # integrity
    assert case.ledger.verify()["ok"]
    assert all(b["ok"] for b in case.verify_blobs())
    # cannot close with live creds
    assert client.post(f"/e/{eid}/close", data={}).status_code == 409
    client.post(f"/e/{eid}/creds/{m365}/receipt", files={"receipt": ("r.json", json.dumps(
        {"ReceiptType": "OIR.M365.Revoke", "EngagementId": eid, "ScriptSha256": issued_hash}))}, data={"mode": "revoke"})
    client.post(f"/e/{eid}/creds/{pan}/manual", data={"action": "revoked", "notes": "key deleted"})
    assert client.post(f"/e/{eid}/close", data={}).status_code in (200, 303)
    assert case.state().closed and case.state().closed["bundle_sha256"]
    assert client.post(f"/e/{eid}/pivots", data={"ptype": "ip", "value": "1.1.1.1"}).status_code == 409


def test_tamper_detected(client, tmp_path):
    eid = _open(client)
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on"})
    path = tmp_path / eid / "ledger.jsonl"
    lines = path.read_text().splitlines()
    e = json.loads(lines[0]); e["data"]["client"] = "Someone Else"; lines[0] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n")
    from olympus_ir.case import Case
    v = Case(tmp_path / eid).ledger.verify()
    assert not v["ok"] and v["broken_at"] == 1 and v["reason"] == "entry content altered"


def test_cross_origin_post_blocked(client):
    r = client.post("/engagements", data={"client": "x", "client_code": "x", "title": "x"},
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_render_escaping():
    from olympus_ir.catalog import render
    assert render('"{{user}}"', {"user": 'a"b\\c'}) == '"abc"'
    assert render("'{{user}}'", {"user": "o'brien"}, odata=True) == "'o''brien'"


def test_keyvault_signed_assertion(monkeypatch):
    """The Graph client assertion is signed via Key Vault (mocked here with a local RSA key) and verifies."""
    import base64, hashlib, json as _json
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
    from cryptography.hazmat.primitives import hashes
    from olympus_ir import connectors

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    seen = {}

    def fake_sign(key_id, digest):
        seen["key_id"] = key_id
        assert len(digest) == 32  # only the digest leaves the app, never key material
        return key.sign(digest, padding.PKCS1v15(), Prehashed(hashes.SHA256()))

    def fake_http(method, url, *, headers=None, body=None, timeout=300):
        form = dict(p.split("=", 1) for p in body.decode().split("&"))
        seen["assertion"] = form["client_assertion"]
        return {"access_token": "tok"}

    monkeypatch.setattr(connectors, "kv_sign", fake_sign)
    monkeypatch.setattr(connectors, "_http", fake_http)
    ident = {"TenantId": "t1", "AppId": "app1", "CertThumbprint": "ab" * 20, "KeyVaultKeyId": "https://kv/keys/k/1"}
    assert connectors.graph_token(ident) == "tok"
    h, c, sig = seen["assertion"].split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)
    claims = _json.loads(base64.urlsafe_b64decode(pad(c)))
    assert claims["iss"] == claims["sub"] == "app1" and claims["aud"].endswith("/t1/oauth2/v2.0/token")
    key.public_key().verify(base64.urlsafe_b64decode(pad(sig)), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())
    assert seen["key_id"] == "https://kv/keys/k/1"


def test_auto_verdict_rules():
    from olympus_ir.catalog import auto_verdict
    src = {"method": "graph_hunting"}
    assert auto_verdict(src, {"days": "7"}, 0, None)[0] == "NOT FOUND"
    assert auto_verdict(src, {"days": "45"}, 0, None)[0] == "RETENTION LAPSED"
    assert auto_verdict(src, {"days": "45"}, 3, None)[0] == "NEEDS REVIEW"
    assert auto_verdict(src, {"days": "7"}, 0, "HTTP 403 from graph.microsoft.com")[0] == "SKIPPED"
    assert auto_verdict({"method": "graph_rest"}, {"days": "90"}, 0, None)[0] == "NOT FOUND"


def test_lessons_attach_and_are_sanitized():
    import re
    from olympus_ir import catalog
    pbs = catalog.playbooks()
    src = next(s for s in pbs["ir-bec-account-takeover"]["sources"] if s["id"] == "h01-signins")
    ids = {l["id"] for l in catalog.lessons_for(src, "ir-bec-account-takeover")}
    assert "L-KQL-01" in ids and "L-VER-01" in ids
    text = open(catalog.HERE / "lessons.yaml").read()
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), "no IPs in lessons"
    assert "@" not in text, "no email addresses in lessons"


def test_every_playbook_valid():
    from olympus_ir import catalog
    tools = catalog.tools()
    for pid, pb in catalog.playbooks().items():
        for src in pb["sources"]:
            assert src["tool"] in tools, (pid, src["id"])
            assert src["method"] in ("graph_hunting", "graph_rest", "manual"), (pid, src["id"])
            assert src.get("query") or src.get("path"), (pid, src["id"])
            if pb["category"] == "IR":
                assert src.get("stage") in catalog.STAGES, (pid, src["id"])


def test_report_chain_and_gaps(client, tmp_path):
    eid = _open(client)
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on", "tool_defender": "on"})
    client.post(f"/e/{eid}/questions", data={"playbook": "ir-phish-click-user", "in_user": "u@x.com", "in_days": "3"})
    client.post(f"/e/{eid}/q/Q-01/evidence", data={"source_id": "signins", "verdict": "CONFIRMED", "pasted": "x"})
    r = client.get(f"/e/{eid}/report").text
    assert "Attack chain" in r and "OBSERVED" in r and "Coverage gaps" in r
    assert "Tool not owned or not in scope" in r  # umbrella/palo alto sources
    assert "Lessons learned" in client.get(f"/e/{eid}/q/Q-01").text


CLIENT_NAMES = ["hawaii", "derbysoft", "pkfare", "saul ewing", "fluence", "aircraft parts", "westfalia",
                "everline", "witherite", "upsellplus", "el dorado", "bloomin", "1898", "tbdcyber",
                "texas international", "tetco", "eintelligent", "silversky", "okland", "cydelphi",
                "knocknoc", "beazley", "switzer", "nuharbor", "inteleca", "deepseas", "netcyberops", "kdc",
                "wgl", "hpd", "apd-", "qmap"]


def test_catalog_has_no_client_names():
    """Harvested lessons and playbooks must be anonymized: no client names anywhere in the catalog."""
    import glob, pathlib
    from olympus_ir import catalog
    files = [pathlib.Path(p) for p in glob.glob(str(catalog.HERE / "**" / "*.yaml"), recursive=True)]
    assert files
    for f in files:
        text = f.read_text().lower()
        for name in CLIENT_NAMES:
            assert name not in text, f"{name!r} found in {f.name}"


def test_intake_dispositions_containment_and_draft_banner(client, tmp_path):
    eid = _open(client)
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on", "fact_oob_channel": "Signal group",
                                          "fact_licensing": "E3 + P1", "fact_containment_done": "Reset 14:02 UTC"})
    from olympus_ir.case import Case
    case = Case(tmp_path / eid)
    s = case.state()
    assert s.facts["oob_channel"]["value"] == "Signal group"
    # unchanged answers are not re-logged
    n = len(case.ledger.all())
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on", "fact_oob_channel": "Signal group",
                                          "fact_licensing": "E3 + P1", "fact_containment_done": "Reset 14:02 UTC"})
    assert len(case.ledger.all()) == n
    client.post(f"/e/{eid}/pivots", data={"ptype": "ip", "value": "203.0.113.10", "disposition": "cleared", "note": "office egress"})
    client.post(f"/e/{eid}/pivots/P-01/disposition", data={"disposition": "cleared", "note": "office egress per IT"})
    assert case.state().pivots["P-01"]["disposition"] == "cleared"
    client.post(f"/e/{eid}/questions", data={"playbook": "contain-account", "in_user": "u@x.com"})
    client.post(f"/e/{eid}/q/Q-01/evidence", data={"source_id": "c2-revoke", "verdict": "CONFIRMED", "pasted": "revoked 14:30"})
    client.post(f"/e/{eid}/questions", data={"playbook": "ir-phish-click-user", "in_user": "u@x.com"})
    client.post(f"/e/{eid}/q/Q-02/evidence", data={"source_id": "signins", "verdict": "NEEDS REVIEW", "pasted": "x"})
    r = client.get(f"/e/{eid}/report").text
    assert "What the client has already done" in r and "2. Revoke sessions" in r and "Reset 14:02 UTC" in r
    assert "Cleared as benign" in r and "office egress per IT" in r
    assert "DRAFT: 1 evidence record" in r


def test_answers_and_effort():
    """Q&A answer labels and the effort rollup come from evidence, not typed text."""
    from types import SimpleNamespace
    from olympus_ir.app import answer, effort
    pb = {"category": "GRC", "sources": [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}]}
    ev = {"E-1": {"eid": "E-1", "qid": "Q-01", "source_id": "a", "source_name": "A", "verdict": "NOT FOUND", "notes": "none", "rows": "0"}}
    s = SimpleNamespace(evidence=ev, questions={"Q-01": {"qid": "Q-01", "playbook": "x", "evidence": ["E-1"]}},
                        pivots={}, findings={}, tools={}, creds={}, statuses={}, facts={})
    a = answer(s.questions["Q-01"], s, pb)
    assert a["label"] == "Control holds" and a["searched"] == 1 and a["of"] == 2
    assert any("not searched" in x for x in a["limits"])
    ev["E-1"]["verdict"] = "CONFIRMED"
    assert answer(s.questions["Q-01"], s, {**pb, "category": "IR"})["label"] == "Yes, confirmed"
    ev["E-1"]["verdict"] = "NEEDS REVIEW"
    assert answer(s.questions["Q-01"], s, pb)["label"] == "Pending analyst review"
    w = effort(s, [{"ts": "2026-12-10T09:00:00Z", "actor": "a"}, {"ts": "2026-12-11T12:30:00Z", "actor": "b"}])
    assert w["hours"] == 27.5 and w["days"] == 2 and w["evidence"] == 1 and w["analysts"] == ["a", "b"]


def test_decisions_approve_defer_done(client, tmp_path):
    """Recommendations become client decisions: approve, defer, alternative, done, all on the ledger."""
    from olympus_ir import catalog
    from olympus_ir.case import Case
    from olympus_ir.sitrep import draft
    lib = catalog.decisions()
    assert all(len(d["options"]) >= 2 and d["options"][0].get("recommended") for d in lib.values())
    eid = _open(client)
    for tid in ("revoke-sessions", "payment-callback", "log-retention"):
        assert client.post(f"/e/{eid}/decisions", data={"template": tid}, follow_redirects=False).status_code == 303
    case = Case(tmp_path / eid)
    brief = client.get(f"/e/{eid}/brief").text
    assert "Cut the attacker" in brief and "Our recommendation" in brief and "Decision 1 of 3" in brief
    # cannot approve without a name or with an unknown option
    assert client.post(f"/e/{eid}/decisions/D-01/decide", data={"choice": "zzz", "approved_by": "CEO"}).status_code == 400
    client.post(f"/e/{eid}/decisions/D-01/decide", data={"choice": "now", "approved_by": "Pat CEO", "channel": "On a call"})
    assert client.post(f"/e/{eid}/decisions/D-01/decide", data={"choice": "now", "approved_by": "x"}).status_code == 409
    assert "Business decision" not in client.get(f"/e/{eid}/brief").text
    assert "Verify payment" in client.get(f"/e/{eid}/brief").text.split("Decisions made")[0]
    client.post(f"/e/{eid}/decisions/D-02/defer", data={"note": "later"})
    assert "Keep enough logs" in client.get(f"/e/{eid}/brief").text.split("Decisions made")[0]
    client.post(f"/e/{eid}/decisions/D-03/decide", data={"choice": "thirty", "approved_by": "Pat CEO"})
    client.post(f"/e/{eid}/decisions/D-01/done", data={"note": "revoked 09:52"})
    s = case.state()
    assert s.decisions["D-01"]["state"] == "DONE" and s.decisions["D-02"]["state"] == "DEFERRED"
    assert s.decisions["D-03"]["approval"]["followed_recommendation"] is False
    assert case.ledger.verify()["ok"]
    text = draft(case)
    assert "DECISION D-02" in text and "We recommend: Call back" in text and "alternative to our recommendation" in text
    rep = client.get(f"/e/{eid}/report").text
    assert "Remediation decisions" in rep and "Awaiting decision" in rep and "Pat CEO" in rep


def test_brief_scope_isolates_agencies(client, tmp_path):
    """An agency's briefing shows only that agency's findings and decisions."""
    eid = _open(client)
    for sc, title in (("HPD", "Police step"), ("DWS", "Water step")):
        client.post(f"/e/{eid}/decisions", data={"template": "custom", "title": title, "scope": sc, "ref": f"{sc}-01",
                                                 "priority": "P1", "options": "Do it | fast\nDo not | slow"})
        client.post(f"/e/{eid}/findings", data={"title": f"{sc} finding", "severity": "High", "statement": "x", "scope": sc})
    hpd = client.get(f"/e/{eid}/brief?scope=HPD").text
    assert "Police step" in hpd and "HPD finding" in hpd
    assert "Water step" not in hpd and "DWS finding" not in hpd
    allv = client.get(f"/e/{eid}/brief").text
    assert "By agency" in allv and "Police step" in allv
    r = client.post(f"/e/{eid}/decisions/D-01/decide", data={"choice": "o1", "approved_by": "Chief", "view": "HPD"},
                    follow_redirects=False)
    assert r.headers["location"].endswith("/brief?scope=HPD")


def test_manual_identity_on_hsm_tool_renders(client):
    """An M365 credential recorded through the manual path (no receipt) still renders."""
    eid = _open(client)
    client.post(f"/e/{eid}/intake", data={"tool_m365": "on"})
    client.post(f"/e/{eid}/creds/C-01/received", data={"provided_by": "Jo", "received_at": "2026-12-12T09:00", "channel": "Call"})
    client.post(f"/e/{eid}/creds/C-01/manual", data={"action": "provisioned", "vault_ref": "kv/x", "identity": "ro"})
    client.post(f"/e/{eid}/creds/C-01/manual", data={"action": "verified", "notes": "ok"})
    r = client.get(f"/e/{eid}/creds/C-01")
    assert r.status_code == 200 and "Record revocation" in r.text
