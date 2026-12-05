"""Minimal Okta client: OAuth 2.0 client credentials with private_key_jwt.

Read-only for now. Returns only the few user fields the agent needs.
"""
import os
import re
import time
import uuid
from urllib.parse import quote

import jwt  # PyJWT
from jwt.algorithms import RSAAlgorithm
import requests
from cryptography.hazmat.primitives import serialization
from dotenv import load_dotenv

load_dotenv()

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class OktaError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _load_private_key(path: str):
    """Read the private key from disk, tolerating common Windows quirks:
    UTF-16 / BOM encodings, CRLF line endings, and JWK (JSON) format."""
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    text = text.strip()

    if text.startswith("{"):  # JWK format
        try:
            return RSAAlgorithm.from_jwk(text)
        except Exception:
            raise OktaError(
                "Key file is JSON (JWK) but is not a usable RSA private key. "
                "In Okta, generate a new key and copy the PRIVATE key (it must "
                "include the 'd' field)."
            ) from None
    if "BEGIN PUBLIC KEY" in text and "PRIVATE KEY" not in text:
        raise OktaError("This file is the PUBLIC key. You need the PRIVATE key.")
    m = re.search(
        r"-----BEGIN (RSA )?PRIVATE KEY-----(.*?)-----END (RSA )?PRIVATE KEY-----",
        text,
        re.DOTALL,
    )
    if not m:
        raise OktaError(
            "Could not find a complete private key in the file. It must start with "
            "-----BEGIN PRIVATE KEY----- and end with -----END PRIVATE KEY-----. "
            "Copy the whole key again from Okta."
        )
    label = "RSA PRIVATE KEY" if m.group(1) else "PRIVATE KEY"
    # Keep only valid base64 characters: removes stray '{', quotes, spaces, etc.
    body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(2))
    wrapped = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    pem = f"-----BEGIN {label}-----\n{wrapped}\n-----END {label}-----\n"
    try:
        serialization.load_pem_private_key(pem.encode(), password=None)
    except Exception:
        raise OktaError(
            "The key text is damaged or incomplete (it was cleaned but still "
            "will not load). Generate a new key in Okta and copy the whole "
            "PRIVATE key."
        ) from None
    return pem



class OktaClient:
    def __init__(self):
        try:
            self.org = os.environ["OKTA_ORG_URL"].rstrip("/")
            self.client_id = os.environ["OKTA_CLIENT_ID"]
            self.kid = os.environ["OKTA_KEY_ID"]
            key_path = os.environ["OKTA_PRIVATE_KEY_PATH"]
        except KeyError as e:
            raise OktaError(f"Missing setting in .env: {e}") from None
        try:
            self._private_key = _load_private_key(key_path)
        except FileNotFoundError:
            raise OktaError(f"Private key file not found: {key_path}") from None
        self.scopes = os.environ.get("OKTA_SCOPES", "okta.users.read okta.groups.read")
        self._token = None
        self._token_expires_at = 0.0

    # --- authentication -------------------------------------------------
    def _client_assertion(self) -> str:
        now = int(time.time())
        claims = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": f"{self.org}/oauth2/v1/token",
            "iat": now,
            "exp": now + 300,  # 5 minutes; Okta allows up to 60
            "jti": str(uuid.uuid4()),
        }
        try:
            return jwt.encode(
                claims, self._private_key, algorithm="RS256", headers={"kid": self.kid}
            )
        except jwt.exceptions.InvalidKeyError:
            raise OktaError(
                "Could not use the private key. Re-download or re-copy it from "
                "Okta (PEM, starting with -----BEGIN PRIVATE KEY-----)."
            ) from None

    def _get_token(self) -> str:
        if self._token and time.time() < self._token_expires_at - 60:
            return self._token
        resp = requests.post(
            f"{self.org}/oauth2/v1/token",
            data={
                "grant_type": "client_credentials",
                "scope": self.scopes,
                "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": self._client_assertion(),
            },
            headers={"Accept": "application/json"},
            timeout=15,
        )
        if resp.status_code != 200:
            raise OktaError(f"Token request failed ({resp.status_code}): {resp.text}")
        body = resp.json()
        self._token = body["access_token"]
        self._token_expires_at = time.time() + int(body.get("expires_in", 3600))
        return self._token

    # --- low-level request ---------------------------------------------
    def _request(self, method: str, path: str, params: dict | None = None, json_body: dict | None = None):
        resp = requests.request(
            method,
            f"{self.org}{path}",
            params=params,
            json=json_body,
            headers={
                "Authorization": f"Bearer {self._get_token()}",
                "Accept": "application/json",
            },
            timeout=15,
        )
        if resp.status_code != 200:
            raise OktaError(
                f"{method} {path} failed ({resp.status_code}): {resp.text}", status=resp.status_code
            )
        return resp.json()

    def _get(self, path: str, params: dict | None = None):
        return self._request("GET", path, params=params)

    # --- read-only operations ------------------------------------------
    @staticmethod
    def _slim_user(u: dict) -> dict:
        """Return only the fields the agent needs, nothing more."""
        p = u.get("profile", {})
        return {
            "id": u.get("id"),
            "status": u.get("status"),
            "login": p.get("login"),
            "email": p.get("email"),
            "first_name": p.get("firstName"),
            "last_name": p.get("lastName"),
            "created": u.get("created"),
            "last_login": u.get("lastLogin"),
        }

    def get_user(self, login_or_id: str) -> dict:
        return self._slim_user(self._get(f"/api/v1/users/{quote(login_or_id, safe='')}"))

    def find_users(self, query: str, limit: int = 10) -> list[dict]:
        """Okta's q search matches the START of a first name, last name or email, so a
        full name like 'lebron james' finds nothing. Search each word, then keep only
        users that match every word."""
        tokens = [t for t in query.split() if t][:3]
        if not tokens:
            return []
        found: dict = {}
        for tok in tokens:
            for u in self._get("/api/v1/users", params={"q": tok, "limit": limit}):
                found[u["id"]] = u
        users = list(found.values())
        if len(tokens) > 1:
            def matches(u: dict) -> bool:
                p = u.get("profile", {})
                hay = " ".join(str(p.get(k, "")).lower()
                               for k in ("firstName", "lastName", "email", "login"))
                return all(t.lower() in hay for t in tokens)
            users = [u for u in users if matches(u)]
        return [self._slim_user(u) for u in users[:limit]]

    # --- helpers the policy layer needs (full records stay inside the API) ---
    def get_user_raw(self, login_or_id: str) -> dict:
        return self._get(f"/api/v1/users/{quote(login_or_id, safe='')}")

    def get_user_groups(self, user_id: str) -> list[str]:
        groups = self._get(f"/api/v1/users/{quote(user_id, safe='')}/groups")
        return [g.get("profile", {}).get("name") for g in groups]

    # --- WRITE operations: refuse unless the approval flag is set ---------
    def update_profile(self, user_id: str, changes: dict, *, approved: bool = False) -> dict:
        if approved is not True:
            raise OktaError("Write refused: this change was not approved.")
        data = self._request(
            "POST", f"/api/v1/users/{quote(user_id, safe='')}", json_body={"profile": changes}
        )
        return self._slim_user(data)
