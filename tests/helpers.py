"""Shared constants and a fake Okta used by the tests (no network needed)."""
from okta_client import OktaError

AGENT_KEY = "agentkey_abcdefghijklmnopqrstuvwxyz1"
APPROVER_KEY = "approverkey_abcdefghijklmnopqrstuvwxyz2"


def H(key, operator="Alex"):
    return {"X-API-Key": key, "X-Operator": operator}


def make_users():
    def u(i, login, first, last, status, groups, title=None):
        profile = {"login": login, "email": login, "firstName": first, "lastName": last}
        if title:
            profile["title"] = title
        return {"id": i, "status": status, "profile": profile, "groups": groups}
    return {
        "jane@example.com": u("u1", "jane@example.com", "Jane", "Doe", "ACTIVE", ["L1-Managed-Users"], "Analyst"),
        "admin@example.com": u("u2", "admin@example.com", "Ann", "Admin", "ACTIVE", ["L1-Managed-Users", "Protected-Admins"]),
        "outside@example.com": u("u3", "outside@example.com", "Olly", "Outside", "ACTIVE", ["Everyone"]),
        "gone@example.com": u("u4", "gone@example.com", "Gina", "Gone", "DEPROVISIONED", ["L1-Managed-Users"]),
    }


class FakeOkta:
    def __init__(self, users):
        self.users = users
        self.writes = []
        self.fail_with = None   # set to an OktaError to simulate Okta failing

    def _maybe_fail(self):
        if self.fail_with:
            raise self.fail_with

    def get_user_raw(self, login):
        self._maybe_fail()
        if login not in self.users:
            raise OktaError("GET failed (404)", status=404)
        return self.users[login]

    def get_user_groups(self, user_id):
        return next(u["groups"] for u in self.users.values() if u["id"] == user_id)

    def get_user(self, login):
        self._maybe_fail()
        user = self.get_user_raw(login)
        return {"login": user["profile"]["login"], "status": user["status"]}

    def find_users(self, query, limit=10):
        self._maybe_fail()
        return [{"login": k} for k in self.users if query.lower() in k]

    def update_profile(self, user_id, changes, *, approved=False):
        if approved is not True:
            raise OktaError("Write refused: this change was not approved.")
        self.writes.append((user_id, changes))
        return {"id": user_id, **changes}
