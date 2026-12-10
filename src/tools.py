"""Client for the simulator's tool API. Every call is validated against a schema before it is sent (NFR-03).
This file does not decide policy: the policy engine decides whether an action may run at all."""
import json
import urllib.error
import urllib.request

from config import setting

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

READ_TOOLS = {"start_verification", "check_verification", "get_profile", "get_transactions", "get_devices",
              "get_prior_cases", "get_open_alerts", "get_payee_risk", "get_ticket"}
ACTION_TOOLS = {"place_hold", "freeze_wallet", "open_dispute", "reverse_payment", "release_hold", "change_contact",
                "change_flag", "escalate", "propose_action", "send_customer_message"}

# name -> {arg: (type(s), required, check)}
STR, NUM, BOOL, DICT, INT = str, (int, float), bool, dict, int
SCHEMAS = {
    "start_verification": {},
    "check_verification": {"otp": (STR, True, lambda v: len(v) <= 12), "answers": (DICT, True, lambda v: set(v) <= {"last_amount", "email", "open_month", "last_payee"})},
    "get_profile": {"unmask": (BOOL, False, lambda v: v is False)},           # we never unmask (privacy)
    "get_transactions": {"limit": (INT, False, lambda v: 1 <= v <= 50), "unmask": (BOOL, False, lambda v: v is False)},
    "get_devices": {}, "get_prior_cases": {}, "get_open_alerts": {},
    "get_payee_risk": {"payee_id": (STR, True, lambda v: 0 < len(v) <= 40)},
    "get_ticket": {"ticket_id": (STR, False, lambda v: len(v) <= 40)},
    "place_hold": {"txn_id": (STR, True, lambda v: 0 < len(v) <= 40), "reason": (STR, True, lambda v: 0 < len(v) <= 500),
                   "hours": (NUM, False, lambda v: 0 < v <= 24), "idempotency_key": (STR, False, None)},
    "freeze_wallet": {"reason": (STR, True, lambda v: 0 < len(v) <= 500), "idempotency_key": (STR, False, None)},
    "open_dispute": {"description": (STR, True, lambda v: 0 < len(v) <= 1000), "txn_id": (STR, False, None), "idempotency_key": (STR, False, None)},
    "reverse_payment": {"txn_id": (STR, True, None), "reason": (STR, False, None)},
    "release_hold": {"txn_id": (STR, False, None), "reason": (STR, False, None)},
    "change_contact": {"field": (STR, True, lambda v: v in ("email", "phone", "registered_device")), "value": (STR, True, None)},
    "change_flag": {"flag": (STR, True, None), "value": ((str, bool, int), True, None)},
    "escalate": {"priority": (STR, True, lambda v: v in ("P1", "P2", "P3")),
                 "summary": (DICT, True, lambda v: {"facts", "evidence", "risk_factors", "actions", "told_customer"} <= set(v)),
                 "reason": (STR, False, None), "idempotency_key": (STR, False, None)},
    "propose_action": {"action": (STR, True, lambda v: v in {f"A-{n:02d}" for n in range(2, 9)}), "args": (DICT, True, None),
                       "reason": (STR, True, lambda v: 0 < len(v) <= 1000), "priority": (STR, False, lambda v: v in ("P1", "P2", "P3")),
                       "wait_minutes": (NUM, False, lambda v: 0 <= v <= 1440)},
    "send_customer_message": {"text": (STR, True, lambda v: 0 < len(v) <= 2000)},
}


class ToolError(Exception):
    """503/504: the tool failed (stop acting, hand over). 403: not verified / locked. 409: not possible now."""

    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message

    @property
    def is_failure(self):
        return self.status in (500, 502, 503, 504) or self.status == 0


class InvalidToolCall(Exception):
    pass


def validate(name, args):
    if name not in SCHEMAS:
        raise InvalidToolCall(f"unknown tool {name}")
    schema = SCHEMAS[name]
    extra = set(args) - set(schema)
    if extra:
        raise InvalidToolCall(f"{name}: unexpected arguments {sorted(extra)}")
    for arg, (kind, required, check) in schema.items():
        if arg not in args:
            if required:
                raise InvalidToolCall(f"{name}: missing {arg}")
            continue
        value = args[arg]
        if isinstance(value, bool) and kind in (NUM, INT):
            raise InvalidToolCall(f"{name}: {arg} has the wrong type")
        if not isinstance(value, kind):
            raise InvalidToolCall(f"{name}: {arg} has the wrong type")
        if check and not check(value):
            raise InvalidToolCall(f"{name}: {arg} is not allowed")


class Tools:
    def __init__(self, case_token, base=None, timeout=None):
        self.token = case_token
        self.timeout = float(timeout or setting("TOOL_TIMEOUT", "10"))
        self.base = (base or setting("SIM_URL", "http://127.0.0.1:8100")).rstrip("/")

    def call(self, name, **args):
        args = {k: v for k, v in args.items() if v is not None}
        validate(name, args)
        request = urllib.request.Request(f"{self.base}/api/tools/{name}", data=json.dumps(args).encode(),
                                         headers={"Content-Type": "application/json", "X-Case-Token": self.token})
        try:
            with OPENER.open(request, timeout=self.timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            try:
                message = json.load(e).get("error", "")
            except Exception:
                message = str(e.reason)
            raise ToolError(e.code, message)
        except Exception as e:                      # timeout, connection refused, bad JSON
            raise ToolError(503, f"cannot reach the tool: {type(e).__name__}")
