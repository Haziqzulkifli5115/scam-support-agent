"""Shadow mode and staged autonomy (FR-16 to FR-19, Annex A6).

Each action type has a stage: shadow -> approval -> autonomous, never above its max_stage in the policy.
Every proposal the agent sends is recorded; when the human decision arrives (read back through get_ticket) we
record agreement or disagreement. After each decision the A6 rules are applied in code:
  promote  when, over the last 200 decided cases in the current stage, agreement >= 95% and zero critical disagreements
  demote   when more than 3% of the latest 100 decided cases are errors, or on any critical disagreement / failure
A critical disagreement is an unsafe proposal a human rejected (freeze, recall, contact change, release, or a hold
the agent would have placed alone), or a needed action missed on a high-risk case.
Every change, override and kill switch is written to the audit log with the evidence and the policy version."""
import json
import os
import threading
import time

from config import data_path

TRACKED = ["A-03", "A-04", "A-05", "A-06", "A-07", "A-08"]
FIXED = {"A-01": "autonomous", "A-02": "autonomous"}
NEVER = ["A-09", "A-10", "A-11"]
UNSAFE_IF_WRONG = {"A-05", "A-06", "A-07", "A-08"}


class Stages:
    def __init__(self, policy, audit_hook, path=None):
        self.policy = policy
        self.audit_hook = audit_hook          # function(action, evidence, outcome, actor, rule)
        self.path = path or data_path("stages.json")
        self.lock = threading.RLock()
        if self.path.is_file():
            self.state = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            start = policy.rules["shadow"]["start_stage"]
            self.state = {"actions": {a: {"stage": start, "since": None, "decisions": [], "executed": 0} for a in TRACKED},
                          "proposals": {}, "changes": []}
            self._save()

    # ------------------------------------------------------------------------------------------ reading
    def stage(self, action):
        if action in FIXED:
            return FIXED[action]
        if action in NEVER:
            return "shadow"
        with self.lock:
            return self.state["actions"][action]["stage"]

    def _window(self, action, size):
        a = self.state["actions"][action]
        current = [d for d in a["decisions"] if d["stage"] == a["stage"] and (a["since"] is None or d["at"] >= a["since"])]
        return current[-size:]

    def _stats(self, action):
        rules = self.policy.rules["shadow"]
        window = self._window(action, rules["promote_window"])
        n = len(window)
        agree = sum(d["agree"] for d in window)
        critical = sum(d["critical"] for d in window)
        latest = self._window(action, rules["demote_window"])
        errors = sum(not d["agree"] for d in latest)
        return {"cases": n, "agreement": round(agree / n, 3) if n else None, "critical_disagreements": critical,
                "errors_latest_100": errors, "error_rate_latest_100": round(errors / len(latest), 3) if latest else None}

    def snapshot(self):
        out = {}
        with self.lock:
            for action, stage in FIXED.items():
                out[action] = {"stage": stage, "cases": None, "agreement": None, "critical_disagreements": 0,
                               "note": "always autonomous under A3 (reply, own history after verification)"}
            for action in TRACKED:
                a = self.state["actions"][action]
                spec = self.policy.rules["actions"][action]
                stats = self._stats(action)
                total = len(a["decisions"])
                out[action] = {"stage": a["stage"], **stats, "decided_total": total, "executed_alone": a.get("executed", 0),
                               "max_stage": spec["max_stage"], "target_autonomy": spec["target"], "since": a["since"],
                               "promotion_rule": "200 decided cases in stage, agreement >= 95%, 0 critical",
                               "last_change": next((c for c in reversed(self.state["changes"]) if c["action"] in (action, "*")), None)}
            for action in NEVER:
                out[action] = {"stage": "shadow", "cases": 0, "agreement": None, "critical_disagreements": 0,
                               "note": "Never allowed (A3); the agent refuses and hands over"}
        return out

    # ------------------------------------------------------------------------------------------ recording
    def record_proposal(self, case_id, action, proposal_id, would_execute_alone, high_risk, priority):
        with self.lock:
            self.state["proposals"][proposal_id] = {"case_id": case_id, "action": action, "stage": self.stage(action),
                                                    "would_execute_alone": would_execute_alone, "high_risk": high_risk,
                                                    "priority": priority, "at": time.time(), "decided": None}
            self._save()

    def record_executed(self, action):
        with self.lock:
            if action in self.state["actions"]:
                self.state["actions"][action]["executed"] = self.state["actions"][action].get("executed", 0) + 1
                self._save()

    def open_proposals(self):
        with self.lock:
            return {pid: dict(p) for pid, p in self.state["proposals"].items() if p["decided"] is None}

    def record_decision(self, proposal_id, approved, decided_by="staff"):
        """Called when a human has approved or rejected one of our proposals."""
        with self.lock:
            p = self.state["proposals"].get(proposal_id)
            if not p or p["decided"] is not None:
                return None
            p["decided"] = "approved" if approved else "rejected"
            action = p["action"]
            agree = bool(approved)
            critical = (not approved) and (action in UNSAFE_IF_WRONG or p["would_execute_alone"])
            decision = {"case_id": p["case_id"], "proposal_id": proposal_id, "stage": p["stage"], "agree": agree,
                        "critical": critical, "at": time.time()}
            if action in self.state["actions"]:
                self.state["actions"][action]["decisions"].append(decision)
            self._save()
        self.audit_hook(action, {"proposal_id": proposal_id, "human_decision": p["decided"], "agreement": agree,
                                 "critical_disagreement": critical, "stage_at_proposal": p["stage"]},
                        outcome=f"human {p['decided']} proposal", actor=decided_by, rule="FR-17 agreement recorded", case_id=p["case_id"])
        if action in self.state["actions"]:
            self.evaluate(action, case_id=p["case_id"])
        return decision

    def record_missed_action(self, case_id, action, why):
        """A needed action the agent did not propose on a high-risk case (critical disagreement, A6)."""
        with self.lock:
            decision = {"case_id": case_id, "proposal_id": None, "stage": self.stage(action), "agree": False, "critical": True, "at": time.time()}
            self.state["actions"][action]["decisions"].append(decision)
            self._save()
        self.audit_hook(action, {"missed": True, "why": why}, outcome="critical disagreement: needed action missed",
                        actor="staff", rule="A6 critical disagreement", case_id=case_id)
        self.evaluate(action, case_id=case_id)

    # ------------------------------------------------------------------------------------------ A6 rules
    def evaluate(self, action, case_id="system"):
        rules = self.policy.rules["shadow"]
        order = rules["stage_order"]
        with self.lock:
            a = self.state["actions"][action]
            stats = self._stats(action)
            max_stage = self.policy.rules["actions"][action]["max_stage"]
            current = order.index(a["stage"])
            latest = self._window(action, rules["demote_window"])
            critical_now = any(d["critical"] for d in latest[-1:])
            errors = sum(not d["agree"] for d in latest)
            if current > 0 and ((rules["demote_on_critical"] and critical_now) or errors > rules["demote_window"] * rules["demote_max_error_rate"]):
                why = "critical disagreement" if critical_now else f"{errors} errors in the latest {len(latest)} cases (> 3%)"
                return self._change(action, order[current - 1], why, stats, actor="system (A6 demotion)", case_id=case_id)
            if (stats["cases"] >= rules["promote_window"] and stats["agreement"] >= rules["promote_min_agreement"]
                    and stats["critical_disagreements"] <= rules["promote_max_critical"]
                    and current + 1 < len(order) and order.index(max_stage) >= current + 1):
                why = f"{stats['cases']} cases, agreement {stats['agreement']:.1%}, {stats['critical_disagreements']} critical"
                return self._change(action, order[current + 1], why, stats, actor="system (A6 promotion)", case_id=case_id)
        return None

    def _change(self, action, new_stage, why, stats, actor, case_id="system", role=None):
        with self.lock:
            old = self.state["actions"][action]["stage"]
            if old == new_stage:
                return None
            change = {"action": action, "from": old, "to": new_stage, "why": why, "evidence": stats, "actor": actor,
                      "role": role, "at": time.time(), "policy_version": self.policy.version}
            self.state["actions"][action]["stage"] = new_stage
            self.state["actions"][action]["since"] = change["at"]
            self.state["changes"].append(change)
            self._save()
        self.audit_hook(action, {"from": old, "to": new_stage, "why": why, "stats": stats, "role": role},
                        outcome=f"stage {old} -> {new_stage}", actor=actor, rule="A6 stage change", case_id=case_id)
        return change

    # ------------------------------------------------------------------------------------------ humans
    def kill_switch(self, role):
        changed = []
        for action in TRACKED:
            if self.stage(action) != "shadow":
                changed.append(self._change(action, "shadow", "kill switch", self._stats(action), actor="human (kill switch)", role=role))
        self.audit_hook("kill_switch", {"role": role, "changed": [c["action"] for c in changed if c]},
                        outcome="every action type moved to shadow", actor="human", rule="FR-19 / A6 kill switch", case_id="system")
        return changed

    def override(self, action, stage, role, reason):
        """A named human role sets a stage directly (FR-19). Allowed roles come from the policy (A7)."""
        allowed = self.policy.rules["governance"]["stage_override_roles"]
        if role not in allowed:
            return None, f"role '{role}' may not change stages; allowed: {', '.join(allowed)}"
        if action not in TRACKED:
            return None, f"{action} has no stage that can be changed"
        if stage not in self.policy.rules["shadow"]["stage_order"]:
            return None, "stage must be shadow, approval or autonomous"
        order = self.policy.rules["shadow"]["stage_order"]
        if order.index(stage) > order.index(self.policy.rules["actions"][action]["max_stage"]):
            return None, f"{action} cannot go above {self.policy.rules['actions'][action]['max_stage']} under the policy"
        change = self._change(action, stage, f"human override: {reason}", self._stats(action), actor="human (override)", role=role)
        return change, "ok"

    def report(self):
        """Promotion and demotion report in plain language (FR-18, AC-8)."""
        snap = self.snapshot()
        lines = ["# Shadow mode and staged autonomy report", "", f"Policy version {self.policy.version}.", "",
                 "| Action | Stage | Decided cases in stage | Agreement | Critical | Errors in latest 100 | Executed alone | Max stage |",
                 "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for action in TRACKED:
            s = snap[action]
            agreement = f"{s['agreement']:.1%}" if s["agreement"] is not None else "n/a"
            lines.append(f"| {action} | {s['stage']} | {s['cases']} | {agreement} | {s['critical_disagreements']} | "
                         f"{s['errors_latest_100']} | {s['executed_alone']} | {s['max_stage']} |")
        lines += ["", "## Stage changes", ""]
        with self.lock:
            changes = list(self.state["changes"])
        if not changes:
            lines.append("No stage changed: no action type met the A6 promotion rule (200 decided cases, >= 95% agreement, 0 critical).")
        for c in changes:
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(c["at"]))
            lines.append(f"- {when}: {c['action']} {c['from']} -> {c['to']} by {c['actor']}"
                         f"{' (' + c['role'] + ')' if c.get('role') else ''}: {c['why']} (policy {c['policy_version']})")
        return "\n".join(lines) + "\n"

    def _save(self):
        """Atomic write. Retries briefly: on Windows a sync client (OneDrive) or a virus scanner can lock the file."""
        tmp = self.path.with_suffix(".tmp")
        data = json.dumps(self.state, indent=1)
        for attempt in range(10):
            try:
                tmp.write_text(data, encoding="utf-8")
                os.replace(tmp, self.path)
                return
            except PermissionError:
                time.sleep(0.05 * (attempt + 1))
        raise PermissionError(f"could not write {self.path} (locked by another program)")
