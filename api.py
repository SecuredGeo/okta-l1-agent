"""Governed provisioning API.

Every request needs:
  X-API-Key   identifies the calling client. Clients have fixed roles:
                agent     may look up users, PROPOSE changes, and escalate
                approver  may confirm or deny a proposed change (nothing else)
  X-Operator  the human operator's name (goes into every audit entry)
Only routes defined here exist. Every request, allowed or denied, is audited.
Writes never run on request: they become pending changes that a human approves.
"""
import hmac
import os
import re
from dataclasses import dataclass

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

import audit
import changes
import policy
from okta_client import OktaClient, OktaError

load_dotenv()

app = FastAPI(title="Okta L1 Provisioning API", version="0.2.0")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

OPERATOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{1,63}$")
LOGIN_RE = re.compile(r"^[A-Za-z0-9._%+@\'\-]{1,100}$")
QUERY_RE = re.compile(r"^[A-Za-z0-9 ._@\'\-]{2,50}$")
MIN_KEY_LEN = 20


def _load_clients() -> dict:
    clients = {}
    for pair in os.environ.get("API_CLIENTS", "").split(","):
        if "=" in pair:
            name, key = pair.split("=", 1)
            if len(key.strip()) >= MIN_KEY_LEN:
                clients[name.strip()] = key.strip()
    return clients


CLIENTS = _load_clients()  # fail closed: no valid clients means nobody gets in
_okta = None


def okta() -> OktaClient:
    global _okta
    if _okta is None:
        _okta = OktaClient()
    return _okta


@dataclass
class Caller:
    client: str
    operator: str


def authenticate(
    request: Request,
    api_key: str | None = Depends(api_key_header),
    operator: str | None = Header(default=None, alias="X-Operator"),
) -> Caller:
    endpoint = f"{request.method} {request.url.path}"
    client = None
    for name, key in CLIENTS.items():  # check all, constant-time compare
        if api_key and hmac.compare_digest(api_key.encode(), key.encode()):
            client = name
    if client is None:
        audit.record(client="unknown", operator=operator, endpoint=endpoint,
                     decision="denied", reason="bad or missing API key")
        raise HTTPException(401, "Invalid or missing API key.")
    if not operator or not OPERATOR_RE.fullmatch(operator.strip()):
        audit.record(client=client, operator=operator, endpoint=endpoint,
                     decision="denied", reason="missing or invalid operator name")
        raise HTTPException(400, "X-Operator header required (2-64 letters, digits, space . _ -).")
    return Caller(client=client, operator=operator.strip())


def _log(caller: Caller, endpoint: str, args: dict, decision: str, **extra):
    audit.record(client=caller.client, operator=caller.operator, endpoint=endpoint,
                 args=args, decision=decision, **extra)


def _deny(caller: Caller, endpoint: str, args: dict, reason: str, status: int = 422, **extra):
    _log(caller, endpoint, args, "denied", reason=reason, **extra)
    raise HTTPException(status, reason)


def _require(caller: Caller, endpoint: str, args: dict, *allowed: str):
    if caller.client not in allowed:
        _deny(caller, endpoint, args, f"Client '{caller.client}' is not permitted to use this endpoint.", 403)


def _okta_failure(caller: Caller, endpoint: str, args: dict, e: OktaError, **extra):
    _log(caller, endpoint, args, "allowed", result="okta_error", detail=str(e)[:300], **extra)
    raise HTTPException(502, "Okta request failed. See the audit log.")


def _run(caller: Caller, endpoint: str, args: dict, fn):
    """Read-only Okta call: log the outcome and hide internal error details."""
    try:
        result = fn()
    except OktaError as e:
        if e.status == 404:
            _log(caller, endpoint, args, "allowed", result="not_found")
            raise HTTPException(404, "User not found.")
        if e.status == 403:
            _log(caller, endpoint, args, "denied", reason="Okta denied access (outside permitted scope)")
            raise HTTPException(403, "Okta denied access to this user. It is outside this agent's scope.")
        _okta_failure(caller, endpoint, args, e)
    _log(caller, endpoint, args, "allowed", result="ok")
    return result


# ------------------------------------------------------------------ reads
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/users/{login}")
def get_user(login: str, caller: Caller = Depends(authenticate)):
    endpoint, args = "GET /users/{login}", {"login": login}
    if not LOGIN_RE.fullmatch(login):
        _deny(caller, endpoint, args, "Invalid login format.")
    return _run(caller, endpoint, args, lambda: okta().get_user(login))


@app.get("/users")
def find_users(
    q: str = Query(..., description="Part of a name or email"),
    limit: int = Query(10, ge=1, le=20),
    caller: Caller = Depends(authenticate),
):
    endpoint, args = "GET /users", {"q": q, "limit": limit}
    if not QUERY_RE.fullmatch(q):
        _deny(caller, endpoint, args, "Invalid search text (2-50 letters, digits, space . _ @ ' -).")
    return _run(caller, endpoint, args, lambda: okta().find_users(q, limit))


# ------------------------------------------------------------ escalation
class Escalation(BaseModel):
    reason: str = Field(..., min_length=3, max_length=300)


@app.post("/escalations")
def escalate(body: Escalation, caller: Caller = Depends(authenticate)):
    """Out-of-scope requests land here: refused, never worked around, logged for admins."""
    endpoint, args = "POST /escalations", {"reason": body.reason}
    _require(caller, endpoint, args, "agent")
    _log(caller, endpoint, args, "escalated", result="logged_for_admins")
    return {"status": "logged", "message": "Logged for the admin team."}


# ------------------------------------------- write step 1: PROPOSE a change
class AttributeChange(BaseModel):
    attribute: str = Field(..., max_length=30)
    value: str = Field(..., min_length=1, max_length=100)


@app.post("/users/{login}/attributes")
def propose_attribute_change(login: str, body: AttributeChange, caller: Caller = Depends(authenticate)):
    """Nothing is changed here. This validates, checks the target is in scope, and
    creates a pending change whose preview is built by the API itself."""
    endpoint = "POST /users/{login}/attributes"
    args = {"login": login, "attribute": body.attribute, "value": body.value}
    _require(caller, endpoint, args, "agent")
    if not LOGIN_RE.fullmatch(login):
        _deny(caller, endpoint, args, "Invalid login format.")
    attr, val, err = policy.validate_change(body.attribute, body.value)
    if err:
        _deny(caller, endpoint, args, err)
    if changes.pending_count(caller.operator) >= changes.MAX_PENDING_PER_OPERATOR:
        _deny(caller, endpoint, args, "Too many unapproved changes. Approve or cancel some first.", 429)
    try:
        user, reason = policy.check_target(okta(), login)
    except OktaError as e:
        _okta_failure(caller, endpoint, args, e)
    if reason:
        _deny(caller, endpoint, args, reason, 403)
    profile = user.get("profile", {})
    name = f"{profile.get('firstName', '')} {profile.get('lastName', '')}".strip() or login
    preview = (f"Change {attr} for {name} ({profile.get('login', login)}): "
               f"'{profile.get(attr) or '(empty)'}' -> '{val}'")
    ch = changes.create("update_attribute", caller.operator, caller.client, login, user["id"],
                        {"attribute": attr, "value": val}, preview)
    _log(caller, endpoint, args, "pending", change_id=ch["id"], preview=preview)
    return {"change_id": ch["id"], "preview": preview, "expires_in_seconds": changes.TTL_SECONDS}


# ----------------------------------- write step 2: a human CONFIRMS or DENIES
@app.post("/changes/{change_id}/confirm")
def confirm_change(change_id: str, caller: Caller = Depends(authenticate)):
    endpoint, args = "POST /changes/{id}/confirm", {"change_id": change_id}
    _require(caller, endpoint, args, "approver")
    ch, err = changes.claim(change_id, caller.operator)
    if err:
        _deny(caller, endpoint, args, err, 409)
    params = ch["params"]
    try:
        # Re-check scope at execution time: group membership may have changed.
        user, reason = policy.check_target(okta(), ch["target_login"])
        if reason or user["id"] != ch["target_id"]:
            changes.set_state(change_id, "refused")
            _deny(caller, endpoint, args, reason or "Target changed since approval was requested.", 403,
                  change_id=change_id)
        result = okta().update_profile(ch["target_id"], {params["attribute"]: params["value"]}, approved=True)
    except OktaError as e:
        changes.set_state(change_id, "failed")
        _okta_failure(caller, endpoint, args, e, change_id=change_id)
    changes.set_state(change_id, "executed")
    _log(caller, endpoint, args, "executed", change_id=change_id, preview=ch["preview"], result="ok")
    return {"status": "executed", "user": result}


@app.post("/changes/{change_id}/deny")
def deny_change(change_id: str, caller: Caller = Depends(authenticate)):
    endpoint, args = "POST /changes/{id}/deny", {"change_id": change_id}
    _require(caller, endpoint, args, "approver")
    ch, err = changes.claim(change_id, caller.operator)
    if err:
        _deny(caller, endpoint, args, err, 409)
    changes.set_state(change_id, "cancelled")
    _log(caller, endpoint, args, "denied", change_id=change_id, preview=ch["preview"],
         reason="cancelled by operator")
    return {"status": "cancelled"}
