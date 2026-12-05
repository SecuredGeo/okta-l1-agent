# Security notes

This is a learning lab, not production software. Treat it accordingly.

## Never commit secrets
`.env`, private keys (`*.pem`, `*.key`, `*.jwk`) and `audit.jsonl` are in `.gitignore`.
The GitHub **web uploader does not read `.gitignore`**, so check what you drag in.

## If a key may be exposed
1. In Okta, open the app > General > Client Credentials and add a new key.
2. Update `OKTA_KEY_ID` and the key file path in your local `.env`.
3. Delete the old key in Okta. Rotation, not hoping, is the fix.
4. If an API client key (`API_CLIENTS`) leaked, generate new ones and restart the API.

## Known limits (by design, for a lab)
- The API listens on `127.0.0.1` only. Do not expose it or Ollama to the internet.
- Pending changes are held in memory and are lost on restart (they expire in 5 minutes anyway).
- The approver key lives on the same machine as the chat client. In production the
  approval step would be a separate service with its own identity.
- DPoP is turned off in v1.

## Reporting
Open an issue, or contact the maintainer directly for anything sensitive.
