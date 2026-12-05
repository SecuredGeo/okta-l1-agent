# Okta L1 Support Agent: a governed AI agent for identity help-desk tasks

An AI assistant that handles routine Okta L1 support requests in plain English, **without ever being trusted**.
A self-hosted model (Qwen3 via Ollama) can only *propose* actions. A governed provisioning API decides what is
allowed, a human approves every change, and everything lands in a tamper-evident audit log.

> **Status: work in progress (learning lab).** Lookups and the first approved write (a profile attribute
> update) are verified against a real Okta org, and the guardrails are covered by 52 automated tests using a
> simulated Okta. Password/MFA resets and group assignment are next. See [Status](#status) and the
> [screenshots](#demo-screenshots).

![Architecture](docs/architecture.png)

*Editable source: [`docs/architecture.drawio`](docs/architecture.drawio), PDF: [`docs/architecture.pdf`](docs/architecture.pdf).
The diagram labels the Okta operations layer `okta_ops.py`; in the code that is `okta_client.py`.*

## Why this design

L1 identity tickets (password resets, MFA resets, attribute changes) are repetitive and follow predictable steps,
which makes them a good fit for automation, and a risky one if the automation has too much power. The point of
this project is the **governance**, not the chat:

| Layer | What it stops |
|---|---|
| **Model has no credentials** and only an allowlist of tools | A confused or prompt-injected model reaching Okta directly. Unknown tool calls are refused and logged. |
| **Provisioning API (FastAPI)** with per-client keys and fixed roles | Anything that skips the rules. `agent` may look up and *propose*; only `approver` may confirm. |
| **Operator attribution** (`X-Operator` required) | Anonymous actions. Every audit entry names the human. |
| **Input validation + write allowlist** (`title`, `department`, `city`) | Edits to email/login/other attributes; injection-style values. |
| **Protected-target rules** (must be in the managed group, never in a protected group), checked at request time *and* again at execution | Changes to admins or out-of-scope users, including a user promoted mid-approval. |
| **Approval gate**: writes become pending changes (expire in 5 min, single use, locked to the requesting operator); the preview is built by the API, not the model | The model describing one change and running another; replays; stale approvals. |
| **Okta least privilege**: scoped service app, `private_key_jwt`, custom admin role + resource set | A bug or stolen key in the API layer: Okta itself refuses out-of-scope targets. |
| **Hash-chained audit log** (`audit.jsonl`) + Okta System Log | Silent tampering. `python audit.py` verifies the chain. |

## How a request flows

1. The operator starts the chat and enters their name.
2. They type a request, e.g. *"set Jane's title to Team Lead"*.
3. The model picks an allowed tool (`find_users`, `get_user`, `propose_attribute_update`, `escalate_to_admin`).
4. The chat client calls the **API** with the agent key. The agent never calls Okta.
5. The API authenticates, validates, and checks the target is in scope.
6. Reads run immediately. Writes become a **pending change** with an API-written preview.
7. A human sees the preview and answers y/n. Only that answer triggers the `approver` call.
8. On approval the API re-checks scope, then the Okta client performs the write (it refuses without an approval flag).
9. Okta enforces its own role and logs the change; the local audit log ties it to the operator.

## Status

**Verified end to end against a real Okta org:** OAuth 2.0 client credentials with `private_key_jwt`; user lookup
through the governed API; chat with a model served by Ollama on a cloud VM over an SSH tunnel; and an
approval-gated write: a department change on a test user, proposed by the agent, approved by the operator,
applied in Okta, and recorded in the audit log.

**Also covered by automated tests (simulated Okta):** client roles, operator attribution, validation,
protected-target rules, pending changes, approver/agent separation, expiry, replay protection, scope re-check,
audit chain and tamper detection, and the chat client's tool allowlist.

**Not done yet:** password reset, MFA reset, group assignment, create user, an escalation inbox for admins,
DPoP, and verifying that Okta itself refuses out-of-scope targets (the custom-role "second wall") in a live tenant.

## Demo screenshots

**1. The governed API.** Only these routes exist; anything else is refused.

![API docs](docs/screenshots/01-api-docs.png)

**2. Chat client.** The model chooses the `get_user` tool; the answer comes from Okta through the API.

![Chat lookup](docs/screenshots/02-chat-lookup.png)

**3. Audit log.** Every request is recorded with the calling client and the operator, including denied ones
(missing operator, bad key). Note the separate `agent` and `approver` clients.

![Audit log](docs/screenshots/03-audit-log.png)

**4. Approved write.** The agent proposes a change, then the approver client confirms it (`200 OK`).

![API log](docs/screenshots/04-api-log-approved-write.png)

**5. Result in Okta.** The department value on the test user's profile after the operator approved the change.

![Okta profile](docs/screenshots/05-okta-profile-after-approval.png)

## Quick start

**Prerequisites:** Python 3.11+, an Okta org (a free developer/integrator org works), and [Ollama](https://ollama.com)
with a model pulled (for example `ollama pull qwen3:4b`).

### 1. Okta setup
1. Create test users and two groups: `L1-Managed-Users` (the agent's scope) and `Protected-Admins`.
2. Create an **API Services** app. Under Client Credentials choose **Public key / Private key**, add a key,
   and save the private key outside any cloud-synced folder. Leave **DPoP off** for v1.
3. Grant scopes: `okta.users.read`, `okta.groups.read` (add `okta.users.manage` only when you enable writes).
4. Assign an admin role to the app. Start with Read-only Administrator. For writes, create a **custom role**
   with only *Edit users' profile attributes*, *View users and their details*, *View groups and their details*,
   and a **resource set** containing `L1-Managed-Users`. Do **not** enable "Public client app admins".

### 2. Configure
```
pip install -r requirements.txt
copy .env.example .env      # then fill it in. Never commit .env
```
Set your org URL, client ID, key ID, key path, two long random API client keys
(`API_CLIENTS=agent=...,approver=...`), and `OLLAMA_MODEL` (run `ollama list`). Group names must match Okta exactly.

### 3. Run
```
python test_lookup.py Lebron    # optional: authenticates to Okta and looks up a user
run_api.bat                     # or: python -m uvicorn api:app --host 127.0.0.1 --port 8000
run_chat.bat                    # or: python chat.py
```
API docs are at http://127.0.0.1:8000/docs. If Ollama runs on another machine, tunnel to it
(`ssh -N -L 11435:127.0.0.1:11434 user@host`) and set `OLLAMA_URL=http://127.0.0.1:11435`.
**Never expose Ollama's port to the internet; it has no authentication.**

## Tests
```
pip install -r requirements-dev.txt
pytest
```
The suite tries to *break* the guardrails: wrong keys, protected targets, forged or replayed approvals,
expired changes, scope drift, invented tools, and a tampered audit log. No Okta account is needed.

## Repo layout
```
api.py            governed API: auth, roles, validation, propose/confirm/deny, escalation
policy.py         protected-target rules and the write allowlist
changes.py        pending changes: expiry, single use, operator-locked
audit.py          hash-chained audit log (python audit.py verifies it)
okta_client.py    Okta OAuth (private_key_jwt) and API calls; writes need an approval flag
chat.py           chat client: Ollama tool calling, human approval prompt
tests/            pytest suite (simulated Okta)
docs/             architecture diagram (.drawio / .pdf / .png) and demo screenshots
```

## Known limitations
- A small local model sometimes picks the wrong tool or words things inaccurately (it once claimed a request was
  "submitted for approval" when it was only logged). **Trust the audit log, not the chat text.**
- Pending changes live in memory and are lost on restart.
- The approver key sits on the same machine as the chat client. In production, approval would be a separate service.
- The API binds to `127.0.0.1` only and has no rate limiting beyond a pending-change cap.
- Escalations are log entries, not a ticket queue.

## Lessons learned
- Okta returns empty results (not an error) when a service app has no admin role.
- A one-character group-name mismatch made the guardrail refuse a legitimate user. Strict matching is a feature.
- Keys do not belong in synced folders, chat logs, or screenshots; rotate on exposure.
- Okta's `q` search matches the *start* of a name, so a full name finds nothing until the client searches each word.

## Roadmap
Custom-role verification in a live tenant, then password reset, MFA reset, group assignment, create user
(one tool, one scope, one permission, one approval step at a time), an admin escalation inbox, DPoP, and a
service-separated approval flow.

## License
MIT. See [LICENSE](LICENSE). Educational project, not production software. See [SECURITY.md](SECURITY.md).
