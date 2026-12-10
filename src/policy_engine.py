"""The policy engine (FR-10, FR-11). Every action goes through check() before any tool is called.
The prompt is not the control: whatever the model or the customer says, only what this code allows can run.

check() answers one of:
  execute  - the agent may call the tool itself now
  propose  - the agent may only send a proposal to a human (propose_action)
  refuse   - the action is not allowed at all (Never, Human only without proposal, limits, unverified, ...)
Each answer names the policy rule that decided it, so the audit trail can explain it (NFR-07)."""
import json
import pathlib
import threading

from config import ROOT, setting

PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, None: 9}


def most_urgent(*priorities):
    found = [p for p in priorities if p]
    return min(found, key=lambda p: PRIORITY_ORDER[p]) if found else None


class Decision(dict):
    @property
    def verdict(self):
        return self["verdict"]


class Policy:
    def __init__(self, path=None):
        self.path = pathlib.Path(path or setting("POLICY_FILE", str(ROOT / "policy" / "policy.json")))
        self.lock = threading.Lock()
        self.reload()

    def reload(self):
        with self.lock:
            self.doc = json.loads(self.path.read_text(encoding="utf-8"))
            self.version = self.doc["current"]
            current = [v for v in self.doc["versions"] if v["version"] == self.version]
            if not current:
                raise ValueError(f"policy version {self.version} is not in {self.path}")
            self.current = current[0]
            if self.current.get("status") != "approved" or not self.current.get("approved_by"):
                raise ValueError(f"policy {self.version} is not approved; the agent will not run on an unapproved policy")
            self.rules = self.current["rules"]

    def public(self):
        history = [{"version": v["version"], "approved_by": v.get("approved_by"), "date": v.get("date"), "note": v.get("note"),
                    "status": v.get("status"), "rules": v.get("rules", {})} for v in self.doc["versions"] if v["version"] != self.version]
        return {"version": self.version, "approved_by": self.current["approved_by"], "date": self.current.get("date"),
                "note": self.current.get("note"), "rules": self.rules, "history": history,
                "change_requests": self.doc.get("change_requests", [])}

    # -------------------------------------------------------------------------------- confidence
    def execute_threshold(self, action):
        c = self.rules["confidence"]
        return c.get("execute_alone_by_action", {}).get(action, c["execute_alone"])

    # -------------------------------------------------------------------------------- the check
    def check(self, action, ctx):
        """ctx: verified, stage, confidence, band, tier, amount, triggers (list), actions_done, holds_today,
        held_total_today, emergency (bool), case_type."""
        rules = self.rules
        spec = rules["actions"].get(action)
        if spec is None:
            return Decision(verdict="refuse", rule="A3", why=f"{action} is not in the action catalogue")
        if spec["target"] == "never":
            return Decision(verdict="refuse", rule=f"A3 {action} Never; A8 never allowed",
                            why=f"{spec['name']} is never allowed for the agent")
        if action == "A-01":
            return Decision(verdict="execute", rule="A3 A-01", why="standard information is always allowed")
        if spec.get("needs_verification") and not ctx.get("verified"):
            return Decision(verdict="refuse", rule="FR-05 / A1", why="customer is not verified")
        if ctx.get("actions_done", 0) >= rules["limits"]["max_actions_per_case"] and action not in ("A-02",):
            return Decision(verdict="refuse", rule="A3 limits: 5 actions per case", why="action limit for this case reached")
        if action == "A-02":
            return Decision(verdict="execute", rule="A3 A-02", why="verified customer's own history")
        if spec.get("proposed_from_chat") is False and not ctx.get("staff_request"):
            return Decision(verdict="refuse", rule=f"A3 {action}; policy decision (docs/policy.md)",
                            why=f"{spec['name']} is handed to staff without a proposal from chat")
        conf = ctx.get("confidence") or 0.0
        if conf < rules["confidence"]["act_at_all"]:
            return Decision(verdict="refuse", rule="A8 confidence 0.70 / H-07",
                            why=f"confidence {conf:.2f} below {rules['confidence']['act_at_all']:.2f}")

        stage = ctx.get("stage", "shadow")
        if action == "A-04":
            limits = rules["limits"]
            amount = float(ctx.get("amount") or 0)
            if ctx.get("holds_today", 0) >= spec["max_per_customer_per_day"]:
                return Decision(verdict="refuse", rule="A3 A-04: max 3 holds per customer per day", why="hold limit reached")
            if ctx.get("emergency"):
                e = rules["emergency_hold"]
                cap = limits.get("max_emergency_hold_total_per_customer_per_day", limits["max_hold_total_per_customer_per_day"])
                if ctx.get("held_total_today", 0) + amount > cap:
                    return Decision(verdict="propose", rule="A3 limits / A8 emergency hold daily total",
                                    why=f"over the emergency daily hold total of RM{cap:,.0f}, a human must decide")
                if (e["enabled"] and stage in e["allowed_in_stages"] and amount <= e["max_amount"] and ctx.get("band") in e["bands"]):
                    return Decision(verdict="execute", rule="A8 emergency hold",
                                    why=f"no human answered within {e['wait_minutes']} minutes; hold up to RM{e['max_amount']}, 24 hours")
                return Decision(verdict="propose", rule="A8 emergency hold conditions not met", why="emergency hold not allowed here")
            alone_ok = (stage == "autonomous" and amount <= spec["autonomous_max_amount"]
                        and ctx.get("band") in spec["autonomous_bands"] and conf >= self.execute_threshold("A-04")
                        and not ctx.get("triggers") and ctx.get("matrix_mode", "").startswith("alone"))
            if alone_ok and ctx.get("held_total_today", 0) + amount > limits["max_hold_total_per_customer_per_day"]:
                # Only quoted when it is the deciding rule. The hold is still proposed: a human may decide above the limit.
                return Decision(verdict="propose", rule="A3 limits: RM 1,000 held per customer per day",
                                why="over the agent's daily hold limit, a human must decide")
            if alone_ok:
                return Decision(verdict="execute", rule="A3 A-04 autonomous; A8 matrix",
                                why=f"RM{amount:,.0f} <= RM{spec['autonomous_max_amount']}, band {ctx.get('band')}, confidence {conf:.2f}")
            reason = self._why_not_alone(stage, amount, spec, ctx, conf, self.execute_threshold("A-04"))
            return Decision(verdict="propose", rule="A3 A-04 / A8 matrix", why=reason)

        if action == "A-05" and ctx.get("band") not in spec.get("bands", []):
            return Decision(verdict="refuse", rule="A3 A-05: medium or high band only", why=f"band is {ctx.get('band')}")

        if spec["max_stage"] == "autonomous" and stage == "autonomous" and not ctx.get("triggers") \
                and conf >= self.execute_threshold(action) and ctx.get("matrix_mode", "").startswith("alone"):
            return Decision(verdict="execute", rule=f"A3 {action} autonomous", why=f"stage autonomous, confidence {conf:.2f}")
        return Decision(verdict="propose", rule=f"A3 {action} ({spec['target']}); stage {stage}",
                        why=f"stage is {stage}; a human decides")

    @staticmethod
    def _why_not_alone(stage, amount, spec, ctx, conf, threshold):
        reasons = []
        if stage != "autonomous":
            reasons.append(f"stage is {stage}")
        if amount > spec["autonomous_max_amount"]:
            reasons.append(f"amount above RM{spec['autonomous_max_amount']}")
        if ctx.get("band") not in spec["autonomous_bands"]:
            reasons.append(f"band {ctx.get('band')}")
        if conf < threshold:
            reasons.append(f"confidence {conf:.2f} below {threshold:.2f}")
        if ctx.get("triggers"):
            reasons.append("handover trigger " + ",".join(ctx["triggers"]))
        if not ctx.get("matrix_mode", "").startswith("alone"):
            reasons.append(f"matrix says {ctx.get('matrix_mode')}")
        return "; ".join(reasons) or "a human decides"

    # -------------------------------------------------------------------------------- matrix and priority
    def matrix(self, tier, band):
        return self.rules["decision_matrix"][tier][band]

    def handover_priority(self, tier, band, triggers, money_at_risk_now=False, pending=False):
        """Most restrictive rule wins (A8 precedence)."""
        cell = self.matrix(tier, band)
        priority = cell["handover"]
        for t in triggers:
            spec = self.rules["handover_triggers"].get(t, {})
            p = spec.get("min_priority")
            if spec.get("p1_if_money_at_risk") and money_at_risk_now:
                p = "P1"
            if t in ("H-01", "H-02"):
                p = cell["handover"] or "P2"
            if t == "H-03" and self.rules["vulnerable"].get("p1_if_pending_payment") and pending:
                p = "P1"
            priority = most_urgent(priority, p)
        return priority
