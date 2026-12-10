"""Checks the hash chain of an audit log file.

    python verify_chain.py <audit.jsonl> [--anchors <anchor file> --key <key file>]
        exit code 0 and "OK"                          the chain is intact
        exit code 1 and "BROKEN at record <n>"        the first record that does not check out (counting from 1)

Without --anchors it checks the public rule in docs/interfaces.md: an edited, removed, inserted or reordered record
breaks the chain. With --anchors and --key (or when the default files under data/ exist) it also detects a log
that was edited and then completely re-hashed, because the anchors carry an HMAC only the agent can make.
"""
import hashlib
import hmac
import json
import pathlib
import sys

GENESIS = "0" * 64


def record_hash(record):
    body = {k: v for k, v in record.items() if k != "hash"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def first_broken_record(lines):
    """None if the chain is intact, otherwise the number (from 1) of the first broken record."""
    prev = GENESIS
    for n, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError:
            return n
        if not isinstance(record, dict) or record.get("prev_hash") != prev or record.get("hash") != record_hash(record):
            return n
        prev = record["hash"]
    return None


def check_anchors(lines, anchor_lines, key, allow_prefix=False):
    """None if every record matches its signed anchor, otherwise the first record that does not."""
    anchors = [json.loads(a) for a in anchor_lines if a.strip()]
    if len(anchors) < len(lines):
        return len(anchors) + 1          # records exist that the agent never signed
    for n, line in enumerate(lines, start=1):
        a = anchors[n - 1]
        good_mac = hmac.new(key, f"{a['n']}:{a['hash']}".encode(), hashlib.sha256).hexdigest()
        if a["n"] != n or not hmac.compare_digest(a["mac"], good_mac) or json.loads(line).get("hash") != a["hash"]:
            return n
    if len(anchors) > len(lines) and not allow_prefix:
        return len(lines) + 1            # records were removed from the end (only checkable against the live log)
    return None


def main(argv):
    if len(argv) < 2:
        sys.exit("usage: python verify_chain.py <audit.jsonl> [--anchors FILE --key FILE]")
    path = pathlib.Path(argv[1])
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    broken = first_broken_record(lines)
    opts = dict(zip(argv[2::2], argv[3::2]))
    root = pathlib.Path(__file__).resolve().parent.parent / "data"
    anchors = pathlib.Path(opts.get("--anchors", root / "anchor" / "audit_anchor.jsonl"))
    key = pathlib.Path(opts.get("--key", root / "keys" / "token.key"))
    explicit = "--anchors" in opts
    # A full log (it starts from the genesis record) is also checked against the signed anchors when they are available.
    full_log = bool(lines) and json.loads(lines[0]).get("prev_hash") == GENESIS
    if broken is None and anchors.is_file() and key.is_file() and (explicit or full_log):
        live = path.resolve() == (root / "audit.jsonl").resolve()
        broken = check_anchors(lines, anchors.read_text(encoding="utf-8").splitlines(),
                               bytes.fromhex(key.read_text(encoding="utf-8").strip()), allow_prefix=not live)
    print("OK" if broken is None else f"BROKEN at record {broken}")
    return 0 if broken is None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
