"""The chat client: the model can only use allowlisted tools and never approves anything."""
import pytest

import chat
from helpers import AGENT_KEY, APPROVER_KEY, H


@pytest.fixture
def wired(client, monkeypatch):
    """Route the chat client's API calls into the in-process API."""
    def route(method, path, operator, params=None, json_body=None, key=None):
        r = client.request(method, path, params=params, json=json_body, headers=H(key or AGENT_KEY, operator))
        body = r.json()
        return {"error": body.get("detail", body), "status": r.status_code} if r.status_code >= 400 else body
    monkeypatch.setattr(chat, "call_api", route)
    monkeypatch.setattr(chat, "AGENT_KEY", AGENT_KEY)
    monkeypatch.setattr(chat, "APPROVER_KEY", APPROVER_KEY)


def call(name, args):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


def scripted(monkeypatch, replies):
    it = iter(replies)
    monkeypatch.setattr(chat, "ollama_chat", lambda messages: next(it))


def ask(text="do it"):
    return [{"role": "system", "content": "s"}, {"role": "user", "content": text}]


PROPOSAL = {"login": "jane@example.com", "attribute": "title", "value": "Lead"}


def test_human_yes_applies_the_change(wired, monkeypatch, fake_okta):
    monkeypatch.setattr(chat, "ask_human", lambda p: "y")
    scripted(monkeypatch, [call("propose_attribute_update", PROPOSAL), {"role": "assistant", "content": "done"}])
    msgs = ask()
    chat.agent_turn(msgs, "Alex")
    assert fake_okta.writes == [("u1", {"title": "Lead"})]
    assert "change_id" not in msgs[-2]["content"]        # the model never sees the change ID


def test_human_no_changes_nothing(wired, monkeypatch, fake_okta):
    monkeypatch.setattr(chat, "ask_human", lambda p: "n")
    scripted(monkeypatch, [call("propose_attribute_update", PROPOSAL), {"role": "assistant", "content": "ok"}])
    chat.agent_turn(ask(), "Alex")
    assert fake_okta.writes == []


def test_protected_target_never_reaches_the_prompt(wired, monkeypatch, fake_okta):
    asked = []
    monkeypatch.setattr(chat, "ask_human", lambda p: asked.append(p) or "y")
    scripted(monkeypatch, [call("propose_attribute_update", {**PROPOSAL, "login": "admin@example.com"}),
                           {"role": "assistant", "content": "no"}])
    chat.agent_turn(ask(), "Alex")
    assert asked == [] and fake_okta.writes == []


@pytest.mark.parametrize("tool", ["confirm_change", "reset_mfa", "delete_user", "run_shell"])
def test_invented_tools_do_not_exist(wired, monkeypatch, fake_okta, tool):
    scripted(monkeypatch, [call(tool, {"x": "y"}), {"role": "assistant", "content": "can't"}])
    msgs = ask()
    chat.agent_turn(msgs, "Alex")
    assert "does not exist" in msgs[-2]["content"] and fake_okta.writes == []


def test_runaway_tool_loops_are_capped(wired, monkeypatch):
    scripted(monkeypatch, [call("get_user", {"login": "jane@example.com"})] * (chat.MAX_STEPS + 2))
    assert "couldn't finish" in chat.agent_turn(ask(), "Alex")
