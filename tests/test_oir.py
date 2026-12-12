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
