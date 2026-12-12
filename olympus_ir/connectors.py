"""
Olympus Incident Responder | Connectors
(c) 2026 Olympus Cyber. All rights reserved.

Microsoft Graph connector authenticated with a certificate whose private key
lives non-exportable in Olympus Azure Key Vault (HSM).

How the key stays put:
  1. The app builds the client-assertion JWT (header + claims) locally.
  2. It sends only the SHA-256 digest of that JWT to Key Vault /sign.
  3. Key Vault returns the RS256 signature. The private key never leaves the HSM.
  4. The signed assertion is exchanged for a Graph token (10 minute lifetime).
  5. The Graph token is held in memory for the call and never written to disk.

Olympus-side Key Vault access uses azure-identity if installed, otherwise the
Azure CLI session in the VM (az login).
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

GRAPH = "https://graph.microsoft.com/v1.0"
KV_API = "7.4"
MAX_PAGES = 10


class ConnectorError(Exception):
    pass


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _http(method: str, url: str, *, headers: dict | None = None, body: bytes | None = None,
          timeout: int = 300) -> dict:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:2000]
        raise ConnectorError(f"HTTP {e.code} from {urllib.parse.urlparse(url).netloc}: {detail}") from None
    except urllib.error.URLError as e:
        raise ConnectorError(f"Network error: {e.reason}") from None


# ---------- Olympus-side Key Vault token ----------
def keyvault_token() -> str:
    try:
        from azure.identity import DefaultAzureCredential  # type: ignore
        return DefaultAzureCredential().get_token("https://vault.azure.net/.default").token
    except ImportError:
        pass
    az = shutil.which("az")
    if not az:
        raise ConnectorError("No Key Vault credential: install azure-identity or run 'az login' in the VM")
    out = subprocess.run([az, "account", "get-access-token", "--resource", "https://vault.azure.net",
                          "--query", "accessToken", "-o", "tsv"], capture_output=True, text=True)
    if out.returncode != 0:
        raise ConnectorError("az CLI could not get a Key Vault token: " + out.stderr.strip()[:500])
    return out.stdout.strip()


def kv_sign(key_id: str, digest: bytes) -> bytes:
    """Ask Key Vault to sign a SHA-256 digest with RS256. key_id is the full /keys/<name>/<version> URL."""
    url = key_id.rstrip("/") + f"/sign?api-version={KV_API}"
    body = json.dumps({"alg": "RS256", "value": b64url(digest)}).encode()
    resp = _http("POST", url, body=body, headers={
        "Authorization": f"Bearer {keyvault_token()}", "Content-Type": "application/json"})
    v = resp["value"]
    return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))


# ---------- Client tenant Graph token ----------
def graph_token(identity: dict) -> str:
    """identity: provisioning receipt fields (TenantId, AppId, CertThumbprint, KeyVaultKeyId)."""
    import hashlib
    tenant, app_id = identity["TenantId"], identity["AppId"]
    thumb = bytes.fromhex(identity["CertThumbprint"])
    token_url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT", "x5t": b64url(thumb)}
    claims = {"aud": token_url, "iss": app_id, "sub": app_id, "jti": str(uuid.uuid4()),
              "nbf": now - 60, "iat": now, "exp": now + 600}
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
    sig = kv_sign(identity["KeyVaultKeyId"], hashlib.sha256(signing_input.encode()).digest())
    assertion = f"{signing_input}.{b64url(sig)}"
    form = urllib.parse.urlencode({
        "client_id": app_id,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion,
    }).encode()
    resp = _http("POST", token_url, body=form,
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    return resp["access_token"]


# ---------- Graph calls ----------
def graph_get(identity: dict, path: str) -> dict[str, Any]:
    token = graph_token(identity)
    url = path if path.startswith("https://") else GRAPH + path
    url = urllib.parse.quote(url, safe=":/?&=$,'()@-_.~%")
    rows: list = []
    pages = 0
    first: dict = {}
    while url and pages < MAX_PAGES:
        resp = _http("GET", url, headers={"Authorization": f"Bearer {token}",
                                          "ConsistencyLevel": "eventual"})
        pages += 1
        if not first:
            first = resp
        if "value" in resp:
            rows.extend(resp["value"])
            url = resp.get("@odata.nextLink")
        else:
            return {"request": {"method": "GET", "path": path}, "rows": 1, "pages": 1, "result": resp}
    return {"request": {"method": "GET", "path": path}, "rows": len(rows), "pages": pages,
            "truncated": bool(url), "result": rows}


def graph_hunt(identity: dict, query: str) -> dict[str, Any]:
    token = graph_token(identity)
    resp = _http("POST", GRAPH + "/security/runHuntingQuery",
                 body=json.dumps({"Query": query}).encode(),
                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    rows = resp.get("results", [])
    return {"request": {"method": "POST", "path": "/security/runHuntingQuery", "query": query},
            "rows": len(rows), "schema": resp.get("schema"), "result": rows}


def verify_identity(identity: dict) -> dict:
    org = graph_get(identity, "/organization?$select=id,displayName,verifiedDomains")
    rows = org["result"] if isinstance(org["result"], list) else [org["result"]]
    name = rows[0].get("displayName") if rows else None
    tid = rows[0].get("id") if rows else None
    ok = bool(tid) and tid.lower() == identity["TenantId"].lower()
    return {"result": "PASS" if ok else "FAIL", "tenant_name": name, "tenant_id": tid}
