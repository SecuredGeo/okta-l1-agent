"""Tries to break the guardrails. Every test here is something the system must refuse."""
import time

import pytest

import audit
import changes
from helpers import AGENT_KEY, APPROVER_KEY, H
from okta_client import OktaClient, OktaError

PROPOSE = "/users/jane@example.com/attributes"
GOOD = {"attribute": "title", "value": "Senior Analyst"}


def propose(client, login="jane@example.com", body=GOOD, key=AGENT_KEY, op="Alex"):
    return client.post(f"/users/{login}/attributes", headers=H(key, op), json=body)


# ---------------------------------------------------------------- authentication
class TestAuthentication:
    def test_health_needs_no_key(self, client):
        assert client.get("/health").status_code == 200

    def test_missing_key(self, client):
        assert client.get("/users/jane@example.com", headers={"X-Operator": "Alex"}).status_code == 401

    def test_wrong_key(self, client):
        assert client.get("/users/jane@example.com", headers=H("wrong")).status_code == 401

    def test_missing_operator(self, client):
        assert client.get("/users/jane@example.com", headers={"X-API-Key": AGENT_KEY}).status_code == 400

    @pytest.mark.parametrize("op", ["<script>", "a", "x" * 200, "; drop table"])
    def test_bad_operator(self, client, op):
        assert client.get("/users/jane@example.com", headers=H(AGENT_KEY, op)).status_code == 400

    def test_unknown_routes_do_not_exist(self, client):
        assert client.delete("/users/jane@example.com", headers=H(AGENT_KEY)).status_code in (404, 405)
        assert client.post("/users", headers=H(AGENT_KEY), json={}).status_code in (404, 405)


# ------------------------------------------------------------------------- reads
class TestReads:
    def test_lookup_ok(self, client):
        assert client.get("/users/jane@example.com", headers=H(AGENT_KEY)).status_code == 200

    def test_bad_characters(self, client):
        assert client.get("/users/a%3Bdrop", headers=H(AGENT_KEY)).status_code == 422

    def test_not_found(self, client):
        assert client.get("/users/nobody@example.com", headers=H(AGENT_KEY)).status_code == 404

    def test_search_too_short(self, client):
        assert client.get("/users?q=a", headers=H(AGENT_KEY)).status_code == 422

    def test_search_limit_capped(self, client):
        assert client.get("/users?q=jane&limit=500", headers=H(AGENT_KEY)).status_code == 422

    def test_okta_internal_errors_are_hidden(self, client, fake_okta):
        fake_okta.fail_with = OktaError("GET failed (500): secret internal detail", status=500)
        r = client.get("/users/jane@example.com", headers=H(AGENT_KEY))
        assert r.status_code == 502 and "secret" not in r.text

    def test_okta_403_becomes_scope_refusal(self, client, fake_okta):
        fake_okta.fail_with = OktaError("GET failed (403)", status=403)
        r = client.get("/users/jane@example.com", headers=H(AGENT_KEY))
        assert r.status_code == 403 and "scope" in r.json()["detail"]


# --------------------------------------------------- protected-target rules
class TestProtectedTargets:
    def test_in_scope_target_gets_a_pending_change_not_a_write(self, client, fake_okta):
        r = propose(client)
        assert r.status_code == 200 and "change_id" in r.json()
        assert fake_okta.writes == []          # nothing written yet

    def test_preview_is_built_by_the_api(self, client):
        preview = propose(client).json()["preview"]
        assert "Jane Doe" in preview and "'Analyst' -> 'Senior Analyst'" in preview

    def test_protected_group_refused(self, client):
        assert propose(client, "admin@example.com").status_code == 403

    def test_outside_managed_group_refused(self, client):
        assert propose(client, "outside@example.com").status_code == 403

    def test_deprovisioned_refused(self, client):
        assert propose(client, "gone@example.com").status_code == 403

    def test_unknown_user_refused(self, client):
        assert propose(client, "nobody@example.com").status_code == 403

    @pytest.mark.parametrize("attr", ["email", "login", "firstName", "password", "manager"])
    def test_only_allowlisted_attributes(self, client, attr):
        assert propose(client, body={"attribute": attr, "value": "x1"}).status_code == 422

    @pytest.mark.parametrize("value", ["<script>alert(1)</script>", "a;b", "{{x}}", "x" * 101, "$(rm -rf)"])
    def test_bad_values_refused(self, client, value):
        assert propose(client, body={"attribute": "title", "value": value}).status_code == 422

    def test_approver_cannot_propose(self, client):
        assert propose(client, key=APPROVER_KEY).status_code == 403

    def test_pending_cap_per_operator(self, client):
        codes = [propose(client, body={"attribute": "city", "value": f"City{i}"}, op="Spammer").status_code
                 for i in range(changes.MAX_PENDING_PER_OPERATOR + 1)]
        assert codes[-1] == 429


# ------------------------------------------------------------- approval gate
class TestApprovalGate:
    def test_agent_cannot_confirm_its_own_change(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        assert client.post(f"/changes/{cid}/confirm", headers=H(AGENT_KEY)).status_code == 403
        assert fake_okta.writes == []

    def test_other_operator_cannot_confirm(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY, "Mallory")).status_code == 409
        assert fake_okta.writes == []

    def test_approver_confirms_once(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY)).status_code == 200
        assert fake_okta.writes == [("u1", {"title": "Senior Analyst"})]

    def test_replay_does_nothing(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY))
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY)).status_code == 409
        assert len(fake_okta.writes) == 1

    def test_deny_blocks_later_confirm(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        assert client.post(f"/changes/{cid}/deny", headers=H(APPROVER_KEY)).status_code == 200
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY)).status_code == 409
        assert fake_okta.writes == []

    def test_expired_change_cannot_run(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        changes._changes[cid]["expires_at"] = time.time() - 1
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY)).status_code == 409
        assert fake_okta.writes == []

    def test_scope_is_rechecked_at_execution(self, client, fake_okta):
        cid = propose(client).json()["change_id"]
        fake_okta.users["jane@example.com"]["groups"] = ["Protected-Admins"]   # promoted meanwhile
        assert client.post(f"/changes/{cid}/confirm", headers=H(APPROVER_KEY)).status_code == 403
        assert fake_okta.writes == []

    def test_okta_client_refuses_unapproved_writes(self):
        c = object.__new__(OktaClient)
        with pytest.raises(OktaError):
            c.update_profile("u1", {"title": "x"})


# ------------------------------------------------------------------- audit log
class TestAudit:
    def test_every_outcome_is_recorded_and_chain_is_intact(self, client):
        client.get("/users/jane@example.com", headers={"X-Operator": "Alex"})   # denied (no key)
        propose(client)                                                         # pending
        ok, count = audit.verify()
        assert ok and count >= 2

    def test_tampering_is_detected(self, client):
        for _ in range(3):
            client.get("/users/jane@example.com", headers=H(AGENT_KEY))
        lines = open(audit.LOG_PATH, encoding="utf-8").read().splitlines()
        i = next(k for k, line in enumerate(lines) if '"allowed"' in line)
        lines[i] = lines[i].replace('"allowed"', '"denied"')
        open(audit.LOG_PATH, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        ok, _ = audit.verify()
        assert not ok
