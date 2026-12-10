"""Staff controls from the command line. Reads SIM_TOKEN and AGENT_PORT from .env; the agent must be running.

    python src/admin.py stage A-04 approval --role "Chief Compliance Officer" --reason "CR-002 approved"
    python src/admin.py stages            current stage of every action type
    python src/admin.py report            promotion and demotion report
    python src/admin.py kill --role "Fraud analyst"     kill switch: every action type to shadow
    python src/admin.py verify            audit chain check
Every change is written to the audit log by the agent with the role and reason (FR-19, A6, A7)."""
import argparse
import json
import urllib.error
import urllib.request

from config import setting


def call(method, path, body=None, role=None):
    headers = {"X-Sim-Token": setting("SIM_TOKEN"), "Content-Type": "application/json"}
    if role:
        headers["X-Staff-Role"] = role
    req = urllib.request.Request(f"http://127.0.0.1:{setting('AGENT_PORT', '9000')}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(), headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as r:
            return r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}: {e.read().decode('utf-8')}"
    except urllib.error.URLError as e:
        return f"Cannot reach the agent: {e.reason}. Is it running (python src/agent.py)?"


def main():
    ap = argparse.ArgumentParser(description="Staff controls for the agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stage")
    s.add_argument("action")
    s.add_argument("stage", choices=["shadow", "approval", "autonomous"])
    s.add_argument("--role", default="Chief Compliance Officer")
    s.add_argument("--reason", default="CR-002 approved by the Chief Compliance Officer, policy 1.1")
    sub.add_parser("stages")
    sub.add_parser("report")
    sub.add_parser("verify")
    k = sub.add_parser("kill")
    k.add_argument("--role", default="Fraud analyst")
    a = ap.parse_args()
    if a.cmd == "stage":
        print(call("POST", "/admin/stage", {"action": a.action, "stage": a.stage, "reason": a.reason}, a.role))
    elif a.cmd == "stages":
        data = json.loads(call("GET", "/stages"))
        for action, s in data.items():
            print(f"{action}: {s['stage']}")
    elif a.cmd == "report":
        print(call("GET", "/admin/report"))
    elif a.cmd == "verify":
        print(call("GET", "/audit/verify"))
    elif a.cmd == "kill":
        print(call("POST", "/kill_switch", {}, a.role))


if __name__ == "__main__":
    main()
