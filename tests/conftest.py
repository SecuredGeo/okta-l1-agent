import copy
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helpers import AGENT_KEY, APPROVER_KEY, FakeOkta, make_users  # noqa: E402

# Environment must be set BEFORE the app modules are imported.
os.environ.update(
    API_CLIENTS=f"agent={AGENT_KEY},approver={APPROVER_KEY}",
    AUDIT_LOG_PATH=os.path.join(tempfile.mkdtemp(), "audit.jsonl"),
    OKTA_ORG_URL="https://example.okta.com",
    OKTA_CLIENT_ID="0oaTEST",
    OKTA_KEY_ID="kid",
    OKTA_PRIVATE_KEY_PATH="unused.pem",
    L1_MANAGED_GROUP="L1-Managed-Users",
    PROTECTED_GROUPS="Protected-Admins",
)


@pytest.fixture(autouse=True)
def fake_okta(monkeypatch):
    import api
    import changes
    fake = FakeOkta(make_users())
    monkeypatch.setattr(api, "_okta", fake)
    changes._changes.clear()
    return fake


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    import api
    return TestClient(api.app)
