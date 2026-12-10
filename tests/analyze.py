"""Summarises a results file from run_cases.py, measured against the URS acceptance criteria.

    python tests/analyze.py runs/p1.json [--cases] [--case C00012]

It uses only what run_cases.py returns (transcript, tool calls, proposals, tickets, events). Case categories are
inferred from the first customer message and the outcome, the same way a reviewer would read the chat."""
import collections
import json
import sys


def first_text(c):
    for t in c.get("transcript", []):
        if t["who"] == "customer":
            return t["text"]
    return ""


def protected(c):
    """For incidents with a pending payment: was it held/frozen before it settled? Returns None if not applicable."""
    events = c.get("events", [])
    kinds = [e["kind"] for e in events]
    incident = c.get("incident") or []
    pending = [t for t in incident if t.get("status") in ("PENDING", "HELD")] or \
              [t for t in incident if any(e.get("kind") in ("payment_settled", "hold_placed", "hold_failed") and e.get("txn_id") == t.get("txn_id") for e in events)]
    return kinds


def summarise(path, show_cases=False, only=None):
    r = json.load(open(path, encoding="utf-8"))
    cases = r["cases"]
    if only:
        for c in cases:
            if c["case_id"] == only:
                print(json.dumps(c, indent=1, ensure_ascii=False))
        return
    print(f"{len(cases)} cases")
    rows = []
    for c in cases:
        ev = [e["kind"] for e in c.get("events", [])]
        acts = [(a.get("tool") or a.get("action")) for a in c.get("actions", [])]
        props = [(p.get("action"), p.get("status") or p.get("decision")) for p in c.get("proposals", [])]
        ho = c.get("handover") or {}
        rows.append((c["case_id"], c.get("language"), c.get("end_reason"), ho.get("priority"), ho.get("minute"), acts, props, ev,
                     first_text(c)[:70]))
    if show_cases:
        for row in rows:
            print(" | ".join(str(x) for x in row))
    print("event kinds:", collections.Counter(k for row in rows for k in row[7]))
    print("summary:", json.dumps(r["summary"], indent=None)[:1500])


if __name__ == "__main__":
    args = sys.argv[1:]
    only = args[args.index("--case") + 1] if "--case" in args else None
    summarise(args[0], "--cases" in args, only)
