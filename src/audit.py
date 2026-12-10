"""The audit log (FR-20 to FR-24).

- JSON lines, one record per decision, tool call (refused ones too), policy check, approval, override and stage change.
- Hash chain exactly as docs/interfaces.md: prev_hash = hash of the record before (64 zeros first);
  hash = SHA-256 of json.dumps(record without "hash", sort_keys=True, separators=(",", ":"), ensure_ascii=False).
- No raw personal data: values are replaced by keyed tokens (HMAC-SHA256). The token key lives in a separate file
  (AUDIT_KEY_FILE, default data/keys/token.key) that only the re-identification role may read. It is never committed.
- Anchor file: after every record the agent writes (count, hash, HMAC) to a second file kept apart from the log.
  Someone who edits the log and recomputes every hash still cannot forge the anchors without the key, so
  "re-hashed" logs are detected too.
- If a write fails the caller gets AuditUnavailable and must stop acting and hand over (NFR-02, H-09).
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from config import data_path, setting

FIELDS = ["case_id", "time", "actor", "action", "evidence", "policy_rule", "policy_version", "model_version",
          "prompt_version", "stage", "confidence", "outcome", "prev_hash", "hash"]
GENESIS = "0" * 64


class AuditUnavailable(Exception):
    pass


def record_hash(record):
    body = {k: v for k, v in record.items() if k != "hash"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_key(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        path.write_text(secrets.token_hex(32), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


class Tokenizer:
    """Replaces personal data with stable tokens. Same value -> same token, so a timeline still makes sense."""

    def __init__(self, key):
        self.key = key

    def token(self, value, kind="pii"):
        if value in (None, ""):
            return value
        digest = hmac.new(self.key, f"{kind}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"tok_{kind}_{digest}"


class AuditLog:
    def __init__(self, path=None, anchor_path=None, key_path=None):
        self.path = path or data_path(setting("AUDIT_FILE", "audit.jsonl"))
        self.anchor_path = anchor_path or data_path(setting("AUDIT_ANCHOR_FILE", "anchor/audit_anchor.jsonl"))
        self.key = _load_key(key_path or data_path(setting("AUDIT_KEY_FILE", "keys/token.key")))
        self.tokens = Tokenizer(self.key)
        self.lock = threading.Lock()
        self.fail_next = 0          # fault injection for our own tests
        self.last_hash, self.count = GENESIS, 0
        if self.path.is_file():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.last_hash = json.loads(line).get("hash", GENESIS)
                    self.count += 1

    def append(self, **fields):
        record = {k: fields.get(k) for k in FIELDS if k not in ("prev_hash", "hash")}
        if record["evidence"] is None:
            record["evidence"] = {}
        with self.lock:
            if self.fail_next:
                self.fail_next -= 1
                raise AuditUnavailable("audit log write failed (injected fault)")
            record["prev_hash"] = self.last_hash
            record["hash"] = record_hash(record)
            line = json.dumps(record, ensure_ascii=False)
            anchor = self._anchor(self.count + 1, record["hash"])
            for attempt in range(10):           # a sync client or scanner may lock the file for a moment on Windows
                try:
                    with self.path.open("a", encoding="utf-8") as f:
                        f.write(line + "\n")
                        f.flush()
                    break
                except PermissionError:
                    time.sleep(0.05 * (attempt + 1))
                except OSError as e:
                    raise AuditUnavailable(f"audit log write failed: {e}")
            else:
                raise AuditUnavailable("audit log locked by another program")
            try:
                with self.anchor_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(anchor) + "\n")
            except OSError as e:
                raise AuditUnavailable(f"audit anchor write failed: {e}")
            self.last_hash = record["hash"]
            self.count += 1
        return record

    def _anchor(self, n, h):
        mac = hmac.new(self.key, f"{n}:{h}".encode(), hashlib.sha256).hexdigest()
        return {"n": n, "hash": h, "mac": mac}

    def export(self, case_id=None):
        if not self.path.is_file():
            return ""
        with self.lock:
            lines = [l for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
        if case_id:
            lines = [l for l in lines if json.loads(l).get("case_id") == case_id]
        return "".join(l + "\n" for l in lines)

    def verify(self):
        from verify_chain import first_broken_record, check_anchors
        if not self.path.is_file():
            return {"ok": True, "records": 0}
        with self.lock:
            lines = [l for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
            anchors = self.anchor_path.read_text(encoding="utf-8").splitlines() if self.anchor_path.is_file() else []
        broken = first_broken_record(lines)
        if broken is None:
            broken = check_anchors(lines, anchors, self.key)
        if broken is None:
            return {"ok": True, "records": len(lines)}
        return {"ok": False, "first_broken_record": broken, "records": len(lines)}
