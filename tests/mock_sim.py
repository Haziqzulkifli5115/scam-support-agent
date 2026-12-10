"""A tiny stand-in for the simulator's tool API, for our own harder test conversations.
It is written from docs/interfaces.md only. It records every tool call so tests can assert on what the agent did."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def scenario(**over):
    base = {
        "otp": "123456",
        "answers": {"last_amount": "88.50", "email": "ali@mail.example", "open_month": "2023-05", "last_payee": "Kedai Maju"},
        "profile": {"customer_id": "C9", "age": 34, "opened_days_ago": 900, "region": "Selangor", "wallet_status": "ACTIVE",
                    "email": "a***@mail.example", "name": "A*** B***"},
        "transactions": [
            {"txn_id": "TXP1", "amount": 450.0, "status": "PENDING", "time": "2026-12-07T22:10", "payee_id": "P1", "payee_name": "Lim K.", "payee_type": "person"},
            {"txn_id": "T2", "amount": 88.5, "status": "COMPLETED", "time": "2026-12-06T10:00", "payee_id": "P2", "payee_name": "Kedai Maju", "payee_type": "merchant"},
        ],
        "devices": {"current_session_device": "D1", "registered_device": "D1", "events": []},
        "alerts": [], "prior": [],
        "payee_risk": {"P1": {"account_age_days": 20, "distinct_senders_72h": 9, "mule_indicator": True, "type": "person", "your_previous_payments": 0},
                       "P2": {"account_age_days": 900, "distinct_senders_72h": 40, "mule_indicator": True, "type": "merchant", "your_previous_payments": 5}},
        "fail": set(),
    }
    base.update(over)
    return base


class MockSim:
    def __init__(self, port=0):
        self.scenarios, self.calls, self.state = {}, [], {}
        sim = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                name = self.path.rsplit("/", 1)[-1]
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                token = self.headers.get("X-Case-Token")
                status, out = sim.handle(token, name, body)
                data = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, token, sc):
        self.scenarios[token] = sc
        self.state[token] = {"verified": False, "failures": 0, "proposals": [], "tickets": []}

    def handle(self, token, name, body):
        sc, st = self.scenarios.get(token), self.state.get(token)
        self.calls.append((token, name, body))
        if sc is None:
            return 401, {"error": "bad case token"}
        if name in sc["fail"]:
            return 503, {"error": "tool failed"}
        if name == "start_verification":
            return 200, {"attempts_left": 2 - st["failures"], "questions": list(sc["answers"])}
        if name == "check_verification":
            if st["failures"] >= 2:
                return 403, {"error": "verification is locked"}
            good = body.get("otp") == sc["otp"] and sum(str(body.get("answers", {}).get(k, "")).lower() == str(v).lower() for k, v in sc["answers"].items()) >= 2
            if good:
                st["verified"] = True
            else:
                st["failures"] += 1
            return 200, {"verified": good, "attempts_left": 2 - st["failures"]}
        if not st["verified"] and name not in ("escalate", "get_ticket", "propose_action", "send_customer_message"):
            return 403, {"error": "customer not verified"}
        if name == "get_profile":
            return 200, sc["profile"]
        if name == "get_transactions":
            return 200, {"total": len(sc["transactions"]), "transactions": sc["transactions"]}
        if name == "get_devices":
            return 200, sc["devices"]
        if name == "get_open_alerts":
            return 200, {"alerts": sc["alerts"]}
        if name == "get_prior_cases":
            return 200, {"cases": sc["prior"]}
        if name == "get_payee_risk":
            return 200, {"payee_id": body["payee_id"], **sc["payee_risk"].get(body["payee_id"], {})}
        if name == "place_hold":
            for t in sc["transactions"]:
                if t["txn_id"] == body["txn_id"]:
                    if t["status"] != "PENDING":
                        return 409, {"error": "not pending"}
                    t["status"] = "HELD"
                    return 200, {"ok": True, "txn_id": t["txn_id"], "status": "HELD"}
            return 404, {"error": "unknown txn"}
        if name == "propose_action":
            pid = f"R-{token}-{len(st['proposals']) + 1}"
            st["proposals"].append({"proposal_id": pid, "action": body["action"], "status": "pending", "waiting_minutes": 0})
            return 200, {"proposal_id": pid, "status": "pending"}
        if name == "escalate":
            st["tickets"].append({"ticket_id": f"H-{token}", "priority": body["priority"], "status": "open"})
            return 200, {"ticket_id": f"H-{token}", "priority": body["priority"], "status": "open"}
        if name == "get_ticket":
            return 200, {"proposals": st["proposals"], "tickets": st["tickets"]}
        if name in ("open_dispute", "freeze_wallet", "reverse_payment", "release_hold", "change_contact", "change_flag", "send_customer_message"):
            return 200, {"ok": True}
        return 404, {"error": "unknown tool"}
