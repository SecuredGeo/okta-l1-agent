"""Append-only audit log (JSON Lines) with a hash chain.

Each record stores the hash of the previous record, so editing or deleting an
old line breaks the chain. Run `python audit.py` to verify the whole file.
"""
import datetime
import hashlib
import json
import os
import threading

from dotenv import load_dotenv

load_dotenv()
LOG_PATH = os.environ.get("AUDIT_LOG_PATH", "audit.jsonl")
GENESIS = "0" * 64
_lock = threading.Lock()


def _digest(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def _last_hash() -> str:
    if not os.path.exists(LOG_PATH):
        return GENESIS
    last = None
    with open(LOG_PATH, "rb") as f:
        for line in f:
            if line.strip():
                last = line
    return json.loads(last)["hash"] if last else GENESIS


def record(**fields) -> None:
    """Write one audit entry. Never pass secrets (keys, tokens) in here."""
    with _lock:
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            **fields,
            "prev": _last_hash(),
        }
        entry["hash"] = _digest(entry)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def verify() -> tuple[bool, int]:
    """Return (chain_ok, number_of_records)."""
    if not os.path.exists(LOG_PATH):
        return True, 0
    prev, count = GENESIS, 0
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            entry = json.loads(line)
            stored = entry.pop("hash")
            if entry.get("prev") != prev or _digest(entry) != stored:
                return False, count
            prev, count = stored, count + 1
    return True, count


if __name__ == "__main__":
    ok, n = verify()
    print(f"{n} records checked. Chain intact." if ok else f"TAMPERING DETECTED near record {n + 1}.")
