"""Pending changes: a write never runs when it is requested. It becomes a pending
change that expires, is locked to the operator who asked, and can run only once."""
import secrets
import threading
import time

TTL_SECONDS = 300
MAX_PENDING_PER_OPERATOR = 5
_lock = threading.Lock()
_changes: dict = {}


def _expire(now):
    for c in _changes.values():
        if c["state"] == "pending" and now > c["expires_at"]:
            c["state"] = "expired"


def create(action, operator, client, target_login, target_id, params, preview) -> dict:
    with _lock:
        now = time.time()
        _expire(now)
        cid = secrets.token_urlsafe(9)
        _changes[cid] = {
            "id": cid, "action": action, "operator": operator, "client": client,
            "target_login": target_login, "target_id": target_id, "params": params,
            "preview": preview, "state": "pending", "expires_at": now + TTL_SECONDS,
        }
        return dict(_changes[cid])


def pending_count(operator) -> int:
    with _lock:
        _expire(time.time())
        return sum(1 for c in _changes.values() if c["state"] == "pending" and c["operator"] == operator)


def claim(change_id, operator):
    """Atomically take a pending change so it can only be used once.
    Returns (change, None) or (None, reason). The same generic reason is used for
    unknown, expired, used, or someone else's change."""
    with _lock:
        now = time.time()
        _expire(now)
        c = _changes.get(change_id)
        if not c or c["state"] != "pending" or c["operator"] != operator:
            return None, "Change not found, expired, already used, or not yours."
        c["state"] = "claimed"
        return dict(c), None


def set_state(change_id, state):
    with _lock:
        if change_id in _changes:
            _changes[change_id]["state"] = state
