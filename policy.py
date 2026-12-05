"""Protected-target rules and input rules. The API calls these BEFORE any write
is even proposed, and again right before it runs.

A target must be inside the managed group and outside every protected group.
Anything else is refused, however the request was worded.
"""
import os
import re

from dotenv import load_dotenv

from okta_client import OktaError

load_dotenv()

MANAGED_GROUP = os.environ.get("L1_MANAGED_GROUP", "L1-Managed-Users")
PROTECTED_GROUPS = {
    g.strip() for g in os.environ.get("PROTECTED_GROUPS", "Protected-Admins").split(",") if g.strip()
}
WRITABLE_ATTRIBUTES = {"title", "department", "city"}   # explicit allowlist
VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,&'()/\-]{0,99}$")
BLOCKED_STATUSES = {"DEPROVISIONED", "SUSPENDED"}


def validate_change(attribute: str, value: str):
    """Return (clean_attribute, clean_value, error). error is None when valid."""
    attr = (attribute or "").strip().lower()
    val = (value or "").strip()
    if attr not in WRITABLE_ATTRIBUTES:
        return None, None, f"Attribute not allowed. Allowed: {', '.join(sorted(WRITABLE_ATTRIBUTES))}."
    if not VALUE_RE.fullmatch(val):
        return None, None, "Invalid value (1-100 characters: letters, digits, space and . , & ' ( ) / -)."
    return attr, val, None


def check_target(okta, login: str):
    """Return (user_record, None) if the target is in scope, else (None, reason)."""
    try:
        user = okta.get_user_raw(login)
    except OktaError as e:
        if e.status == 404:
            return None, "User not found."
        if e.status == 403:  # Okta's own role/resource set said no: second wall
            return None, "Okta denied access to this user, so it is outside this agent's scope."
        raise
    if user.get("status") in BLOCKED_STATUSES:
        return None, f"User status is {user.get('status')}; this agent cannot change them."
    groups = okta.get_user_groups(user["id"])   # if this fails we raise: fail closed
    if any(g in PROTECTED_GROUPS for g in groups):
        return None, "Target is in a protected group. This agent may not change them."
    if MANAGED_GROUP not in groups:
        return None, f"Target is not in {MANAGED_GROUP}, so it is outside this agent's scope."
    return user, None
