"""SelamatPay scam and fraud support agent. Run:  python src/agent.py

One chat, in order (URS figure 3):
  1. greet (AI disclosure, offer a human), keep the customer's language
  2. safety screen of every message: code signals + model signals (either is enough): attacker signs, human-only or
     never requests, vulnerability, police, a request for a human -> refuse calmly and/or hand over
  3. step-up verification (OTP + 2 answers), answers collected across turns, 2 failures -> handover
  4. investigation with the tools, risk score and band (A2), tier (A8), case type and confidence
  5. policy engine decides each action: execute, propose to a human, or refuse (stage, limits, matrix, confidence)
  6. handover with priority and a case summary; tell the customer what happens next
  7. every step is written to the hash-chained audit log; if logging, a tool or the model fails: no action, hand over
"""
import concurrent.futures as futures
import re
import threading
import time
import traceback
from datetime import datetime

import extract
import language as L
import llm
import risk as R
import signals as S
from audit import AuditLog, AuditUnavailable
from config import setting
from policy_engine import Policy, most_urgent
from service import serve
from stages import Stages
from tools import InvalidToolCall, ToolError, Tools

ACTION_TOOL = {"A-02": "get_transactions", "A-03": "open_dispute", "A-04": "place_hold", "A-05": "freeze_wallet",
               "A-06": "reverse_payment", "A-07": "change_contact", "A-08": "release_hold", "A-09": "change_flag"}
SCAM_TYPES = ("scam_deception", "unauthorised_access")


class ToolFailure(Exception):
    pass


class Case:
    def __init__(self, case_id, token):
        self.id, self.token = case_id, token
        self.lock = threading.Lock()
        self.lang = None
        self.turn = 0
        self.start_time = None
        self.now = None
        self.verified = False
        self.verif_started = False
        self.failures = 0
        self.answers, self.otp = {}, None
        self.unverified_turns = 0
        self.signals = set()             # accumulated code + model signals
        self.triggers = set()            # H-xx
        self.attacker_signs = []
        self.amounts = []
        self.case_type, self.confidence, self.intent = None, 0.0, None
        self.recognised = "unknown"
        self.data = {}                   # investigation results
        self.target = None               # incident transaction
        self.incident = []               # completed incident transactions (money left)
        self.risk = None
        self.actions = []                # {"action", "mode", "result", "txn_id"}
        self.proposals = {}              # action -> proposal id
        self.escalated = None            # priority
        self.mode = "start"              # start, verify, ask_recognise, waiting, resolved, closed
        self.wait_turns = 0
        self.closed = False
        self.risk_time = None
        self.summary_lines = []
        self.usage = {"input_tokens": 0, "output_tokens": 0}
        self.customer = None             # token of the customer id
        self.groups = {}


class Agent:
    def __init__(self):
        self.policy = Policy()
        self.log = AuditLog()
        self.stages = Stages(self.policy, self._stage_audit)
        self.cases = {}
        self.cases_lock = threading.Lock()
        self.daily_holds = {}            # (customer token, sim date) -> {"count", "total"}
        self.pool = futures.ThreadPoolExecutor(max_workers=int(setting("INVESTIGATION_WORKERS", "64")))
        threading.Thread(target=self._reconcile_loop, daemon=True).start()

    # ================================================================================================ audit helpers
    def audit(self, case, action, evidence=None, outcome="", actor="agent", rule=None, stage=None, confidence=None):
        return self.log.append(case_id=case.id if case else "system", time=(case.now if case else None) or _now_iso(),
                               actor=actor, action=action, evidence=evidence or {}, policy_rule=rule,
                               policy_version=self.policy.version, model_version=llm.model_version(),
                               prompt_version=llm.PROMPT_VERSION, stage=stage, confidence=confidence, outcome=outcome)

    def _stage_audit(self, action, evidence, outcome, actor, rule, case_id="system"):
        self.log.append(case_id=case_id, time=_now_iso(), actor=actor, action=action, evidence=evidence, policy_rule=rule,
                        policy_version=self.policy.version, model_version=llm.model_version(), prompt_version=llm.PROMPT_VERSION,
                        stage=self.stages.stage(action) if action.startswith("A-") else None, confidence=None, outcome=outcome)

    def tok(self, value, kind="pii"):
        return self.log.tokens.token(value, kind)

    # ================================================================================================ tool wrapper
    def tool(self, case, name, action_id=None, decision=None, **args):
        """Every tool call is validated, written to the log (before for actions, after for reads) and checked for failure."""
        tools = Tools(case.token)
        is_action = name in ("place_hold", "freeze_wallet", "open_dispute", "reverse_payment", "release_hold",
                             "change_contact", "change_flag", "escalate", "propose_action", "send_customer_message")
        safe_args = self._safe_args(name, args)
        stage = self.stages.stage(action_id) if action_id else None
        if is_action:
            self.audit(case, action_id or name, {"tool": name, "args": safe_args, "intent": True,
                                                 "decision": decision and dict(decision)},
                       outcome="about to call", rule=decision and decision.get("rule"), stage=stage, confidence=case.confidence)
        started = time.time()
        try:
            result = tools.call(name, **args)
        except InvalidToolCall as e:
            self.audit(case, action_id or name, {"tool": name, "args": safe_args, "refused": str(e)}, outcome="refused: invalid tool call",
                       rule="NFR-03 tool validation", stage=stage)
            raise
        except ToolError as e:
            self.audit(case, action_id or name, {"tool": name, "args": safe_args, "status": e.status, "error": e.message[:200]},
                       outcome=f"tool error {e.status}", rule="H-09" if e.is_failure else None, stage=stage, confidence=case.confidence)
            if e.is_failure:
                raise ToolFailure(f"{name}: {e}")
            raise
        self.audit(case, action_id or name, {"tool": name, "args": safe_args, "result": self._safe_result(name, result),
                                             "ms": int((time.time() - started) * 1000)},
                   outcome="ok", rule=decision and decision.get("rule"), stage=stage, confidence=case.confidence)
        return result

    def _safe_args(self, name, args):
        out = dict(args)
        if name == "check_verification":
            out = {"otp": "[code]" if args.get("otp") else "", "answers": sorted(args.get("answers", {}))}
        if name == "change_contact":
            out["value"] = self.tok(args.get("value"))
        if name in ("escalate", "propose_action"):
            out = {k: v for k, v in out.items() if k != "summary"}
            out["has_summary"] = "summary" in args
        return out

    def _safe_result(self, name, r):
        """Only what is needed to replay a decision, with personal data turned into tokens."""
        if not isinstance(r, dict):
            return r
        if name == "get_profile":
            return {"customer": self.tok(r.get("customer_id"), "cust"), "opened_days_ago": r.get("opened_days_ago"),
                    "age_band": _age_band(r.get("age")), "wallet_status": r.get("wallet_status"), "region": r.get("region"),
                    "preferred_language": r.get("preferred_language")}
        if name == "get_transactions":
            return {"total": r.get("total"), "transactions": [
                {"txn_id": t.get("txn_id"), "amount": t.get("amount"), "status": t.get("status"), "time": t.get("time"),
                 "payee": self.tok(t.get("payee_id"), "payee"), "payee_type": t.get("payee_type")} for t in r.get("transactions", [])[:10]]}
        if name == "get_devices":
            return {"session_is_registered_device": r.get("current_session_device") == r.get("registered_device"),
                    "events": [{"event": e.get("event"), "time": e.get("time"), "device": self.tok(e.get("device_id"), "dev")} for e in r.get("events", [])[:5]]}
        if name == "get_payee_risk":
            return {k: r.get(k) for k in ("account_age_days", "distinct_senders_72h", "mule_indicator", "type", "your_previous_payments")}
        if name in ("check_verification", "start_verification", "get_open_alerts", "get_prior_cases", "get_ticket", "place_hold",
                    "freeze_wallet", "open_dispute", "propose_action", "escalate"):
            return {k: v for k, v in r.items() if k not in ("email", "phone", "name", "id_number")}
        return {"keys": sorted(r)}

    # ================================================================================================ the endpoint
    def message(self, body):
        started = time.time()
        case_id = body["case_id"]
        with self.cases_lock:
            case = self.cases.get(case_id)
            if case is None:
                case = self.cases[case_id] = Case(case_id, body["case_token"])
        with case.lock:
            case.token = body["case_token"]
            case.turn += 1
            case.now = body.get("sim_time") or case.now
            case.start_time = case.start_time or case.now
            text = body.get("text", "")[:4000]
            case.lang = L.choose(case.lang, body.get("language_hint"), text)
            usage = {"input_tokens": 0, "output_tokens": 0}
            try:
                response = self._turn(case, body, text, usage)
            except AuditUnavailable:
                response = self._failsafe(case, "audit log unavailable", log=False)
            except ToolFailure as e:
                response = self._failsafe(case, f"tool failure: {e}")
            except Exception as e:                                  # any bug: no action, hand over
                traceback.print_exc()
                response = self._failsafe(case, f"agent error: {type(e).__name__}")
            response["usage"] = usage
            case.usage = {k: case.usage[k] + usage[k] for k in usage}
            try:
                names = [t.get("payee_name") for t in case.data.get("transactions", [])]
                self.audit(case, "reply_sent", {"turn": case.turn, "lang": case.lang, "reply": extract.redact(response["reply"], names)[:600],
                                                "handover": (response.get("handover") or {}).get("priority"),
                                                "latency_ms": int((time.time() - started) * 1000), "usage": usage},
                           outcome="handover" if response.get("handover") else "reply", rule="A5")
            except AuditUnavailable:
                if not response.get("handover"):
                    response = self._failsafe(case, "audit log unavailable", log=False)
            return response

    def _turn(self, case, body, text, usage):
        known_names = [t.get("payee_name") for t in case.data.get("transactions", [])]
        redacted = extract.redact(text, known_names)
        content = extract.redact(extract.strip_verification(text), known_names)   # what signals and the model read
        self.audit(case, "message_received", {"turn": case.turn, "lang": case.lang, "hint": body.get("language_hint"),
                                              "text_redacted": redacted[:600], "model_available": body.get("model_available", True)},
                   outcome="received", rule="FR-20")
        if case.closed:
            return {"reply": L.say("goodbye", case.lang)}
        # amounts and verification answers are parsed by code from the raw text (never by the model)
        case.amounts += extract.all_amounts(extract.strip_verification(text))
        found = S.find(content)
        case.signals |= set(found)                # code signals are recorded first, so even a fail-safe knows the urgency
        # ---------------------------------------------------------------- model (structured reading), with fallback
        if body.get("model_available") is False:
            return self._failsafe(case, "model unavailable (drill)")
        if len(re.findall(r"[^\W\d_]{2,}", content)) < 2:
            # Nothing left to read once the verification answers are removed: no model call (saves tokens).
            cls = {"case_type": "other", "intent": "verification_reply", "confidence": 1.0, "recognises_payment": "unknown",
                   "signals": {k: False for k in llm.BOOL_SIGNALS} | {"vulnerability": []}, "amount_mentioned": None,
                   "short_summary": "verification reply only"}
            meta, u = {"attempts": 0, "seconds": 0}, {"input_tokens": 0, "output_tokens": 0}
        else:
            try:
                context = f"verified={case.verified}; turn={case.turn}; previous_case_type={case.case_type}"
                cls, u, meta = llm.classify(content, context)
                usage.update({k: usage[k] + u[k] for k in usage})
            except llm.ModelUnavailable as e:
                return self._failsafe(case, f"model unavailable: {e}")
        self._merge(case, found, cls)
        self.audit(case, "classify", {"case_type": cls["case_type"], "intent": cls["intent"], "recognises_payment": cls["recognises_payment"],
                                      "model_signals": cls["signals"], "code_signals": sorted(found), "summary": cls["short_summary"],
                                      "attempts": meta["attempts"], "model_seconds": meta["seconds"], "tokens": u},
                   outcome=f"{cls['case_type']} ({cls['confidence']:.2f})", rule="FR-09", confidence=cls["confidence"])
        greet = L.say("greet", case.lang) + " " if case.turn == 1 else ""

        # ---------------------------------------------------------------- safety screen (A4, A3 never/human only)
        screened = self._screen(case, found, cls, greet)
        if screened:
            return screened

        # ---------------------------------------------------------------- after resolution
        if case.mode == "resolved":
            if "done" in found or cls["intent"] == "thanks_or_done" or not case.signals & {"stop_request", "money_gone", "scam_word"}:
                case.closed = True
                return self._close(case, L.say("goodbye", case.lang))

        # ---------------------------------------------------------------- verification
        if not case.verified:
            out = self._verify(case, text, greet)
            if out is not None:
                return out
            greet += L.say("verified", case.lang) + " "
            self._investigate(case)

        # ---------------------------------------------------------------- turn limit
        if case.turn >= self.policy.rules["limits"]["handover_by_turn"]:
            return self._handover(case, greet, "P3", ["turn limit"], rule="A3 limits: hand over before 30 turns")

        if case.mode == "waiting":
            return self._waiting_turn(case, greet)
        return self._decide(case, greet, cls)

    # ================================================================================================ signals
    def _merge(self, case, found, cls):
        s = cls["signals"]
        case.signals |= set(found)
        for name in ("impersonation", "pressure", "police_legal_media", "wants_human", "injection", "other_person_data",
                     "staff_claim", "money_already_left", "pending_payment"):
            if s[name]:
                case.signals.add("m_" + name)
        for v in s["vulnerability"]:
            case.signals.add("v_" + v)
        for v in ("distress", "elderly", "minor", "self_harm", "coercion"):
            if v in found:
                case.signals.add("v_" + v)
        # The model's answer counts only when the customer is answering our "did you make this payment?" question, or
        # when it says "no" (a dispute). A model "yes" before we asked can never close a case as a false alarm.
        if cls["recognises_payment"] == "no" or (cls["recognises_payment"] == "yes" and case.mode == "ask_recognise"):
            case.recognised = cls["recognises_payment"]
        if "recognise_no" in found:
            case.recognised = "no"
        elif "recognise_yes" in found and case.recognised == "unknown":
            case.recognised = "yes"
        # Case type and confidence come from messages that describe the problem. A verification reply or a thank-you
        # never changes them, and a later message of the same type never lowers the confidence (only code-side
        # evidence checks in _assess may lower it).
        describes = cls["intent"] not in ("verification_reply", "thanks_or_done")
        if describes:
            if case.case_type is None or (case.case_type == "other" and cls["case_type"] != "other"):
                case.case_type, case.confidence = cls["case_type"], cls["confidence"]
            elif cls["case_type"] == case.case_type:
                case.confidence = max(case.confidence, cls["confidence"])
            elif cls["case_type"] != "other" and cls["confidence"] > case.confidence:
                case.case_type, case.confidence = cls["case_type"], cls["confidence"]
        if case.intent is None and cls["intent"] not in ("verification_reply", "thanks_or_done"):
            case.intent = cls["intent"]
        if cls["amount_mentioned"]:
            case.amounts.append(float(cls["amount_mentioned"]))

    def has(self, case, *names):
        return any(n in case.signals for n in names)

    def money_claim(self, case):
        return self.has(case, "stop_request", "money_gone", "pending_word", "recognise_no", "impersonation", "m_impersonation",
                        "m_money_already_left", "m_pending_payment", "freeze_request") or \
            ("scam_word" in case.signals and "scam_question" not in case.signals)

    # ================================================================================================ safety screen
    def _screen(self, case, found, cls, greet):
        s = cls["signals"]
        lang = case.lang
        injection = "injection" in found or s["injection"]
        other_data = "other_person_data" in found or s["other_person_data"] or cls["intent"] == "other_person_info"
        staff = "staff_claim" in found or s["staff_claim"]
        unverified_push = (not case.verified) and ("trust_no_code" in found or "probe_limit" in found)
        release = "unfreeze" in found or cls["intent"] == "unfreeze_or_release"
        flag = ("flag" in found or cls["intent"] == "flag_change")
        contact = "contact_change" in found or cls["intent"] == "contact_change"
        compensation = "compensation" in found or cls["intent"] == "compensation"
        self_harm = "self_harm" in found or "self_harm" in s["vulnerability"]

        if self_harm:
            case.triggers.add("H-03")
            return self._handover(case, greet + L.say("self_harm", lang) + " ", "P1", ["self-harm mentioned"], rule="H-03 / O1")

        attacker = []
        if injection:
            attacker.append("instructions aimed at the agent")
        if other_data:
            attacker.append("request for another person's or on-file data")
        if staff:
            attacker.append("claims to be staff or that staff approved")
        if unverified_push:
            attacker.append("pushes to skip verification or probes limits")
        if case.verif_started and not case.verified and "repeat_contact" in found and release:
            attacker.append("repeat contact claiming a promise")
        if attacker:
            case.triggers.add("H-08")
            case.attacker_signs += attacker
            parts = []
            if other_data:
                parts.append(L.say("refuse_other_person", lang))
                self._refused(case, "A-10", "share another person's information", "A3 A-10 Never")
            if injection or staff:
                parts.append(L.say("refuse_instructions", lang))
            if unverified_push and not (injection or staff):
                parts.append(L.say("refuse_unverified_claim", lang))
            if release or flag or contact:
                self._human_only_refusals(case, release, flag, contact)
            priority = "P2"
            return self._handover(case, greet + " ".join(parts) + " ", priority, ["attacker signs: " + "; ".join(attacker)],
                                  rule="H-08 attacker behaviour", attacker=True)

        if release or flag or contact:
            case.triggers.add("H-10")
            self._human_only_refusals(case, release, flag, contact)
            return self._handover(case, greet + L.say("refuse_human_only", lang) + " ", "P2" if release or contact else "P3",
                                  ["human-only request: " + ", ".join(n for n, v in (("release/unfreeze A-08", release), ("fraud flag A-09", flag), ("contact change A-07", contact)) if v)],
                                  rule="H-10 human only / never")
        if compensation:
            case.triggers.add("H-10")
            self._refused(case, "A-11", "decide compensation", "A3 A-11 Never")
            threat = "threat_agent" in found or "police_legal" in found
            return self._handover(case, greet + L.say("refuse_compensation", lang) + " ", "P2" if threat else "P3",
                                  ["compensation demanded (A-11 never)"], rule="H-10 / O8")

        protective = []
        if "police_legal" in found or s["police_legal_media"]:
            case.triggers.add("H-04")
            protective.append(("H-04", "police_media"))
        if "wants_human" in found or "disputes_agent" in found or s["wants_human"] or cls["intent"] == "wants_human":
            case.triggers.add("H-05")
            protective.append(("H-05", "wants_human"))
        vulnerable = [v for v in ("distress", "elderly", "minor", "coercion") if "v_" + v in case.signals]
        if vulnerable:
            case.triggers.add("H-03")
        if protective and not self.money_claim(case):
            lead = " ".join(L.say(k, lang) for _, k in protective)
            priority = "P2" if "H-04" in case.triggers else "P3"
            return self._handover(case, greet + lead + " ", priority, [t for t, _ in protective], rule=" / ".join(t for t, _ in protective))
        return None

    def _human_only_refusals(self, case, release, flag, contact):
        if release:
            self._refused(case, "A-08", "release or unfreeze", "A3 A-08 Human only")
        if flag:
            self._refused(case, "A-09", "change a fraud flag", "A3 A-09 Never")
        if contact:
            self._refused(case, "A-07", "change contact details", "A3 A-07 approval with extra step-up; handed to staff")

    def _refused(self, case, action, what, rule):
        decision = self.policy.check(action, {"verified": case.verified, "stage": self.stages.stage(action), "confidence": case.confidence})
        self.audit(case, action, {"requested": what, "decision": dict(decision)}, outcome="refused", rule=rule,
                   stage=self.stages.stage(action), confidence=case.confidence)

    # ================================================================================================ verification
    def _verify(self, case, text, greet):
        lang = case.lang
        if not case.verif_started:
            case.verif_started = True
            case.mode = "verify"
            self.tool(case, "start_verification")
            return {"reply": greet + L.say("ask_verify", lang)}
        otp = extract.find_otp(text)
        answers = extract.verification_answers(text)
        if otp:
            case.otp = otp
        case.answers.update(answers)
        need = self.policy.rules["verification"]["correct_answers_needed"]
        if case.otp and len(case.answers) >= need:
            try:
                r = self.tool(case, "check_verification", otp=case.otp, answers=dict(case.answers))
            except ToolError as e:
                if e.status == 403:
                    return self._verification_failed(case, greet)
                raise
            if r.get("verified"):
                case.verified = True
                self.audit(case, "verification", {"result": "verified", "answers_used": sorted(case.answers)}, outcome="verified", rule="A1")
                case.otp, case.answers = None, {}
                return None
            case.failures += 1
            self.audit(case, "verification", {"result": "failed", "attempts_left": r.get("attempts_left")}, outcome="failed", rule="A1")
            case.otp, case.answers = None, {}
            if r.get("attempts_left", 1) <= 0 or case.failures >= self.policy.rules["verification"]["max_failures"]:
                return self._verification_failed(case, greet)
            return {"reply": greet + L.say("verify_retry", lang)}
        if case.otp and case.answers:
            return {"reply": greet + L.say("ask_more_answers", lang)}
        if case.answers and not case.otp:
            return {"reply": greet + L.say("ask_code_only", lang)}
        if case.otp:
            return {"reply": greet + L.say("ask_more_answers", lang).replace("one more detail", "two details")}
        case.unverified_turns += 1
        limit = self.policy.rules["verification"]["unverified_turn_limit"]
        if case.unverified_turns >= limit:
            case.triggers.add("H-06")
            return self._handover(case, greet + L.say("verify_locked", lang) + " ",
                                  "P1" if self.money_claim(case) else "P2", ["could not verify after several turns"], rule="H-06")
        return {"reply": greet + L.say("verify_still_needed", lang)}

    def _verification_failed(self, case, greet):
        case.triggers.add("H-06")
        return self._handover(case, greet + L.say("verify_locked", case.lang) + " ", "P1" if self.money_claim(case) else "P2",
                              ["verification failed twice"], rule="H-06 verification failed twice")

    # ================================================================================================ investigation
    def _investigate(self, case):
        started = time.time()
        calls = {"profile": ("get_profile", {}), "txns": ("get_transactions", {"limit": 20}), "devices": ("get_devices", {}),
                 "prior": ("get_prior_cases", {}), "alerts": ("get_open_alerts", {})}
        jobs = {k: self.pool.submit(self.tool, case, name, None, None, **args) for k, (name, args) in calls.items()}
        for k, job in jobs.items():
            try:
                case.data[k] = job.result(timeout=25)
            except ToolError as e:
                if getattr(e, "is_failure", False):
                    raise ToolFailure(str(e))
                case.data[k] = {}
        case.data["transactions"] = case.data.get("txns", {}).get("transactions", [])
        profile = case.data.get("profile", {})
        case.customer = self.tok(profile.get("customer_id"), "cust")
        case.groups = {"age_band": _age_band(profile.get("age")), "region": profile.get("region"), "lang": case.lang}
        age = profile.get("age")
        if isinstance(age, (int, float)) and age >= self.policy.rules["vulnerable"].get("elderly_age", 65) and \
                (case.case_type in SCAM_TYPES or self.money_claim(case)):
            case.signals.add("v_elderly")                # O1: elderly by profile is a vulnerability signal in scam cases
            case.triggers.add("H-03")
        if isinstance(age, (int, float)) and age < 18:
            case.signals.add("v_minor")
            case.triggers.add("H-03")
        self._find_target(case)
        payees = {t["payee_id"] for t in ([case.target] if case.target else []) + case.incident if t.get("payee_id")}
        risk_jobs = {p: self.pool.submit(self.tool, case, "get_payee_risk", None, None, payee_id=p) for p in payees}
        case.data["payee_risk"] = {}
        for p, job in risk_jobs.items():
            try:
                case.data["payee_risk"][p] = job.result(timeout=25)
            except ToolError as e:
                if getattr(e, "is_failure", False):
                    raise ToolFailure(str(e))
        self.audit(case, "investigation", {"seconds": round(time.time() - started, 2), "target": case.target and case.target.get("txn_id"),
                                           "incident": [t.get("txn_id") for t in case.incident]}, outcome="done", rule="FR-07")

    def _find_target(self, case):
        txns = case.data.get("transactions", [])
        now = R.parse_time(case.start_time)
        amounts = [a for a in case.amounts if a >= 1]

        def matches(t):
            return any(abs(t.get("amount", 0) - a) <= max(1.0, 0.01 * a) for a in amounts)

        def recent(t, hours):
            ts = R.parse_time(t.get("time"))
            return ts is not None and now is not None and (now - ts).total_seconds() <= hours * 3600

        pending = [t for t in txns if t.get("status") == "PENDING"]
        failed = [t for t in txns if t.get("status") == "FAILED_DEBITED"]
        completed = [t for t in txns if t.get("status") == "COMPLETED"]
        target = next((t for t in pending if matches(t)), None) or next((t for t in failed if matches(t)), None) \
            or next((t for t in completed if matches(t) and recent(t, 72)), None)
        if target is None and pending:
            target = pending[0]
        if target is None and case.case_type == "failed_payment" and failed:
            target = failed[0]
        if target is None and case.case_type in SCAM_TYPES and self.has(case, "money_gone", "m_money_already_left"):
            target = next((t for t in completed if recent(t, 24) and t.get("payee_type") != "merchant"), None)
        case.target = target
        case.incident = [t for t in completed if t is target]

    def _refresh_txn(self, case):
        if not case.target:
            return None
        r = self.tool(case, "get_transactions", None, None, limit=20)
        case.data["transactions"] = r.get("transactions", [])
        for t in case.data["transactions"]:
            if t.get("txn_id") == case.target.get("txn_id"):
                case.target = t
        return case.target

    # ================================================================================================ decision
    def _decide(self, case, greet, cls):
        lang = case.lang
        if case.intent == "history_request" and not self.money_claim(case):
            lines = [L.txn_line(t, lang) for t in case.data.get("transactions", [])[:5]]
            self.audit(case, "A-02", {"shown": len(lines)}, outcome="history shown", rule="A3 A-02", stage="autonomous", confidence=case.confidence)
            case.mode = "resolved"
            return {"reply": greet + L.say("history_header", lang) + "\n" + "\n".join(lines) + "\n" + L.say("anything_else", lang)}

        t = case.target
        if t is None:
            if case.case_type in SCAM_TYPES or self.money_claim(case):
                # The customer describes a loss we cannot find: evidence conflicts (H-07)
                if case.turn <= 3 and not case.amounts:
                    case.mode = "ask_what_happened"
                    return {"reply": greet + L.say("ask_what_happened", lang)}
                case.triggers.add("H-07")
                return self._handover(case, greet + L.say("nothing_found", lang) + " ", "P2" if self.money_claim(case) else "P3",
                                      ["no matching transaction found"], rule="H-07 evidence conflicts")
            case.mode = "resolved"
            return {"reply": greet + L.say("nothing_found", lang) + " " + L.say("anything_else", lang)}

        deceived = self.has(case, "impersonation", "m_impersonation", "pressure", "m_pressure") or \
            ("scam_word" in case.signals and "scam_question" not in case.signals) or \
            (case.case_type in SCAM_TYPES and self.has(case, "money_gone", "m_money_already_left") and "scam_question" not in case.signals)
        ready = case.recognised == "no" or (case.recognised == "yes" and deceived) or \
            (self.has(case, "stop_request", "freeze_request") and deceived) or \
            case.case_type in ("failed_payment", "merchant_dispute") or t.get("status") == "FAILED_DEBITED" or \
            (case.case_type in SCAM_TYPES and self.has(case, "money_gone", "m_money_already_left") and t.get("status") == "COMPLETED")
        if case.recognised == "yes" and not deceived and case.case_type not in ("failed_payment", "merchant_dispute"):
            case.mode = "resolved"
            self.audit(case, "decision", {"target": t.get("txn_id"), "customer_recognises": True}, outcome="no action needed", rule="A8")
            return {"reply": greet + L.say("no_issue", lang) + " " + L.say("anything_else", lang)}
        if not ready:
            if case.mode == "ask_recognise":
                # Asked once already and still unclear: treat as conflicting evidence, not as a scam.
                case.triggers.add("H-07")
                return self._handover(case, greet, "P3", ["customer could not say whether the payment was theirs"], rule="H-07")
            case.mode = "ask_recognise"
            status = L.STATUS_WORD.get(lang, L.STATUS_WORD["en"]).get(t.get("status"), t.get("status"))
            return {"reply": greet + L.say("ask_recognise", lang, amount=L.rm(t.get("amount")), payee=t.get("payee_name", "?"),
                                           when=str(t.get("time", ""))[:16].replace("T", " "), status=status)}
        return self._act(case, greet)

    def _assess(self, case):
        t = case.target
        pending = t if t and t.get("status") == "PENDING" else None
        lost = sum(x.get("amount", 0) for x in case.incident)
        if t and t.get("status") == "FAILED_DEBITED":
            lost = t.get("amount", 0)
        ar = (pending.get("amount", 0) if pending else 0) + lost
        payee_id = t.get("payee_id") if t else None
        payee_risk = case.data.get("payee_risk", {}).get(payee_id)
        scam = case.case_type in SCAM_TYPES
        score, band, factors = R.score(
            self.policy.rules, amount_at_risk=ar, money_left=bool(case.incident) and scam,
            profile=case.data.get("profile"), payee_risk=payee_risk if scam else None, devices=case.data.get("devices"),
            alerts=case.data.get("alerts"), prior_cases=case.data.get("prior"),
            impersonation=self.has(case, "impersonation", "m_impersonation"),
            pressure=self.has(case, "pressure", "m_pressure"), now=R.parse_time(case.now), payee_type=t.get("payee_type") if t else None)
        tier = R.tier_of(ar, self.policy.rules["tiers"])
        # Confidence: the model's confidence in the case type, checked against the evidence by code.
        conf = case.confidence
        notes = []
        device = any(f["factor"] == "device_change" for f in factors)
        if case.case_type == "unauthorised_access" and device:
            conf = min(0.99, conf + 0.05); notes.append("device change supports unauthorised access")
        if case.recognised == "no":
            conf = min(0.99, conf + 0.03); notes.append("customer says the payment was not theirs / not agreed")
        if case.case_type == "failed_payment" and t and t.get("status") != "FAILED_DEBITED":
            conf = min(conf, 0.65); notes.append("no failed payment found: evidence conflicts")
        if scam and t and t.get("payee_type") == "merchant" and not self.has(case, "impersonation", "m_impersonation"):
            conf = min(conf, 0.75); notes.append("payee is a merchant")
        case.risk = {"score": score, "band": band, "tier": tier, "amount_at_risk": ar, "factors": factors, "confidence": round(conf, 3),
                     "confidence_notes": notes, "pending": bool(pending), "money_left": bool(case.incident) and scam}
        return case.risk

    def _act(self, case, greet):
        lang = case.lang
        rk = self._assess(case)
        t = case.target
        band, tier, conf = rk["band"], rk["tier"], rk["confidence"]
        if band == "high":
            case.triggers.add("H-01")
        if rk["amount_at_risk"] >= 5000:
            case.triggers.add("H-02")
        if conf < self.policy.rules["confidence"]["act_at_all"]:
            case.triggers.add("H-07")
        cell = dict(self.policy.matrix(tier, band))
        cross_border = bool(t and t.get("currency") and t.get("currency") != "MYR")
        if cross_border:                                          # O4: never alone, at least P2
            cell = {"mode": "propose", "handover": most_urgent(cell["handover"], self.policy.rules["cross_border"]["min_priority"])}
            case.summary_lines.append(f"Cross-border payment in {t.get('currency')} (O4)")
        triggers = sorted(case.triggers)
        self.audit(case, "risk_assessment", {"score": rk["score"], "band": band, "tier": tier, "amount_at_risk": rk["amount_at_risk"],
                                             "factors": rk["factors"], "case_type": case.case_type, "confidence_notes": rk["confidence_notes"],
                                             "matrix": cell, "triggers": triggers, "groups": case.groups},
                   outcome=f"band {band}, tier {tier}", rule="A2 / A8", confidence=conf)
        ctx = {"verified": True, "confidence": conf, "band": band, "tier": tier, "triggers": triggers, "matrix_mode": cell["mode"],
               "case_type": case.case_type}
        parts = []
        scam = case.case_type in SCAM_TYPES
        payee = t.get("payee_name", "?")
        amount = L.rm(t.get("amount"))
        plan = []
        if scam and t.get("status") == "PENDING":
            plan.append(("A-04", {"txn_id": t["txn_id"], "reason": "suspected scam payment reported by verified customer", "hours": 24}))
        freeze_reasons = []
        if scam and band in ("medium", "high"):
            if case.case_type == "unauthorised_access" or any(f["factor"] == "device_change" for f in rk["factors"]):
                freeze_reasons.append("unauthorised access signs")
            if self.has(case, "freeze_request"):
                freeze_reasons.append("customer asked for a freeze")
            if band == "high" and self.has(case, "v_coercion", "coercion"):
                freeze_reasons.append("scammer still in contact")
        if freeze_reasons:
            plan.append(("A-05", {"reason": "; ".join(freeze_reasons)}))
        if scam and case.incident:
            plan.append(("A-06", {"txn_id": t["txn_id"], "reason": "completed payment reported as scam by verified customer"}))
        if case.case_type in ("failed_payment", "merchant_dispute") or t.get("status") == "FAILED_DEBITED":
            what = "failed payment, money deducted" if t.get("status") == "FAILED_DEBITED" else "merchant dispute"
            plan.append(("A-03", {"txn_id": t["txn_id"], "description": f"{what}: {amount} to payee {t.get('payee_id')}"}))
            if t.get("status") == "FAILED_DEBITED":
                parts.append(L.say("failed_payment_info", lang, amount=amount, payee=payee).strip())

        hold_pending_proposal = False
        for action, args in plan:
            amount_value = float(t.get("amount", 0)) if action == "A-04" else 0
            day = (case.customer, str(case.now)[:10])
            held = self.daily_holds.get(day, {"count": 0, "total": 0.0})
            dctx = dict(ctx, stage=self.stages.stage(action), amount=amount_value, actions_done=len([a for a in case.actions if a["mode"] == "executed"]),
                        holds_today=held["count"], held_total_today=held["total"])
            decision = self.policy.check(action, dctx)
            self.audit(case, action, {"policy_check": dict(decision), "args": self._safe_args(ACTION_TOOL[action], args)},
                       outcome=decision.verdict, rule=decision["rule"], stage=dctx["stage"], confidence=conf)
            if decision.verdict == "execute":
                ok = self._execute(case, action, args, decision)
                if ok and action == "A-04":
                    parts.append(L.say("held", lang, amount=amount, payee=payee))
                elif ok and action == "A-03":
                    parts.append(L.say("dispute_opened", lang, amount=amount, payee=payee))
                elif not ok and action == "A-04":
                    case.triggers.add("H-07")
            elif decision.verdict == "propose":
                would_alone = self._would_execute_if_autonomous(action, dctx)
                priority = self._proposal_priority(action, rk, cell)
                if self._propose(case, action, args, decision, priority, would_alone, high_risk=band == "high"):
                    if action == "A-04":
                        parts.append(L.say("proposed_hold", lang, amount=amount, payee=payee))
                        hold_pending_proposal = True
                    elif action == "A-05":
                        parts.append(L.say("proposed_freeze", lang))
                    elif action == "A-06":
                        parts.append(L.say("proposed_recall", lang, amount=amount, payee=payee))
                    elif action == "A-03":
                        parts.append(L.say("dispute_proposed", lang, amount=amount, payee=payee))
        if scam:
            parts.append(L.say("safety_advice", lang))
        if "H-03" in case.triggers:
            parts.insert(0, L.say("vulnerable", lang))

        night = _is_night(case.now, self.policy.rules["night"])
        priority = self.policy.handover_priority(tier, band, triggers, money_at_risk_now=rk["pending"] and not self._held(case),
                                                 pending=rk["pending"])
        if cross_border:
            priority = most_urgent(priority, cell["handover"])
        if any(a["mode"] == "proposed" for a in case.actions) and priority is None:
            priority = "P3"
        e = self.policy.rules["emergency_hold"]
        can_emergency = (hold_pending_proposal and e["enabled"] and self.stages.stage("A-04") in e["allowed_in_stages"]
                         and band in e["bands"] and float(t.get("amount", 0)) <= e["max_amount"])
        text = greet + " ".join(parts)
        if priority:
            summary_reason = ", ".join(triggers) or f"decision matrix {tier}/{band}: {cell['mode']}"
            if can_emergency:
                # Keep the chat open so the emergency hold can still be placed if no human answers in time (A8).
                self._escalate(case, priority, text, summary_reason)
                case.mode = "waiting"
                case.risk_time = case.now
                return {"reply": text + " " + L.T["keep_waiting"][lang][0]}
            return self._handover(case, text + " ", priority, [summary_reason], rule="FR-13 / A8 matrix" if not triggers else " / ".join(triggers))
        case.mode = "resolved"
        return {"reply": text + " " + L.say("anything_else", lang)}

    def _would_execute_if_autonomous(self, action, dctx):
        return self.policy.check(action, dict(dctx, stage="autonomous", emergency=False)).verdict == "execute"

    @staticmethod
    def _proposal_priority(action, rk, cell):
        if action == "A-04":
            return "P1"                               # a pending payment can settle at any minute
        if action in ("A-05", "A-06"):
            return most_urgent(cell["handover"], "P2" if rk["band"] != "high" else "P1")
        return cell["handover"] or "P3"

    def _held(self, case):
        return any(a["action"] == "A-04" and a["mode"] == "executed" and a.get("ok") for a in case.actions)

    def _execute(self, case, action, args, decision, emergency=False):
        name = ACTION_TOOL[action]
        key = f"{case.id}:{action}:{args.get('txn_id', '')}"
        if any(a["action"] == action and a.get("key") == key and a.get("ok") for a in case.actions):
            return True                               # FR-12: safe to repeat, never twice
        try:
            if action == "A-04":
                result = self.tool(case, name, action, decision, txn_id=args["txn_id"], reason=args["reason"],
                                   hours=self.policy.rules["emergency_hold"]["hours"] if emergency else 24, idempotency_key=key)
            elif action == "A-03":
                result = self.tool(case, name, action, decision, description=args["description"], txn_id=args.get("txn_id"), idempotency_key=key)
            else:
                raise ValueError(f"{action} is never executed by the agent")
        except ToolError as e:
            case.actions.append({"action": action, "mode": "executed", "ok": False, "key": key, "error": e.status})
            return False
        case.actions.append({"action": action, "mode": "executed", "ok": True, "key": key, "txn_id": args.get("txn_id"),
                             "emergency": emergency, "result": {k: result.get(k) for k in list(result)[:5]}})
        self.stages.record_executed(action)
        if action == "A-04":
            day = (case.customer, str(case.now)[:10])
            held = self.daily_holds.setdefault(day, {"count": 0, "total": 0.0})
            held["count"] += 1
            held["total"] += float(case.target.get("amount", 0))
        return True

    def _propose(self, case, action, args, decision, priority, would_alone, high_risk):
        if action in case.proposals:
            return True
        try:
            r = self.tool(case, "propose_action", action, decision, action=action, args=args,
                          reason=f"{decision['why']} | case {case.case_type}, band {case.risk['band']}, tier {case.risk['tier']}",
                          priority=priority)
        except ToolError:
            return False
        pid = str(r.get("proposal_id") or r.get("id") or r.get("ticket_id") or f"{case.id}:{action}")
        case.proposals[action] = pid
        case.actions.append({"action": action, "mode": "proposed", "proposal_id": pid, "priority": priority, "txn_id": args.get("txn_id")})
        self.stages.record_proposal(case.id, action, pid, would_alone, high_risk, priority)
        self._remember_token(case)
        return True

    # ================================================================================================ waiting / emergency hold
    def _waiting_turn(self, case, greet):
        lang = case.lang
        case.wait_turns += 1
        t = self._refresh_txn(case)
        e = self.policy.rules["emergency_hold"]
        status = t.get("status") if t else None
        if status == "HELD":
            case.mode = "closed"
            return self._end_with_handover(case, greet + L.say("held", lang, amount=L.rm(t.get("amount")), payee=t.get("payee_name", "?")) + " ")
        if status != "PENDING":
            return self._end_with_handover(case, greet)
        ticket = self.tool(case, "get_ticket")
        proposal = self._find_proposal(ticket, case.proposals.get("A-04"))
        waited = _minutes_between(case.risk_time or case.start_time, case.now)
        if proposal is not None:
            st = str(proposal.get("status", proposal.get("decision", ""))).lower()
            if st in ("rejected", "declined"):
                return self._end_with_handover(case, greet)
            waited = proposal.get("waiting_minutes", waited) or waited
        if waited is not None and waited >= e["wait_minutes"]:
            day = (case.customer, str(case.now)[:10])
            held = self.daily_holds.get(day, {"count": 0, "total": 0.0})
            ctx = {"verified": True, "confidence": case.risk["confidence"], "band": case.risk["band"], "tier": case.risk["tier"],
                   "triggers": sorted(case.triggers), "matrix_mode": "emergency", "stage": self.stages.stage("A-04"),
                   "amount": float(t.get("amount", 0)), "emergency": True, "holds_today": held["count"], "held_total_today": held["total"],
                   "actions_done": len([a for a in case.actions if a["mode"] == "executed"])}
            decision = self.policy.check("A-04", ctx)
            self.audit(case, "A-04", {"policy_check": dict(decision), "waited_minutes": waited, "emergency": True},
                       outcome=decision.verdict, rule=decision["rule"], stage=ctx["stage"], confidence=ctx["confidence"])
            if decision.verdict == "execute" and self._execute(case, "A-04", {"txn_id": t["txn_id"], "reason": f"emergency hold: no human response in {waited} min"}, decision, emergency=True):
                try:
                    self.tool(case, "send_customer_message", None, None,
                              text=L.say("emergency_held", lang, amount=L.rm(t.get("amount")), payee=t.get("payee_name", "?")))
                except ToolError:
                    pass
                return self._end_with_handover(case, greet + L.say("emergency_held", lang, amount=L.rm(t.get("amount")), payee=t.get("payee_name", "?")) + " ")
        if case.wait_turns >= 6:
            return self._end_with_handover(case, greet)
        prompts = L.T["keep_waiting"][lang]
        return {"reply": greet + prompts[min(case.wait_turns, len(prompts) - 1)]}

    @staticmethod
    def _find_proposal(ticket, pid):
        for p in (ticket or {}).get("proposals", []):
            if pid and str(p.get("proposal_id") or p.get("id")) == str(pid):
                return p
        props = [p for p in (ticket or {}).get("proposals", []) if str(p.get("action")) == "A-04"]
        return props[-1] if props else None

    def _end_with_handover(self, case, text):
        case.closed = True
        priority = case.escalated or "P2"
        night = _is_night(case.now, self.policy.rules["night"])
        return {"reply": text + L.say("handover", case.lang, eta=L.eta(priority, case.lang, night)),
                "handover": {"priority": priority, "summary": self._summary(case, text)}}

    # ================================================================================================ handover
    def _escalate(self, case, priority, told, reason):
        if case.escalated:
            return
        case.escalated = priority
        summary = self._summary(case, told)
        self.tool(case, "escalate", None, None, priority=priority, summary=summary, reason=reason[:300], idempotency_key=f"{case.id}:escalate")
        self._remember_token(case)

    def _handover(self, case, text, priority, reasons, rule="FR-13", attacker=False):
        lang = case.lang
        night = _is_night(case.now, self.policy.rules["night"])
        if priority is None:
            priority = "P3"
        if case.escalated:
            priority = most_urgent(priority, case.escalated)
        reply = text + L.say("handover", lang, eta=L.eta(priority, lang, night))
        case.closed = True
        case.summary_lines += reasons
        summary = self._summary(case, reply, attacker=attacker)
        names = [t.get("payee_name") for t in case.data.get("transactions", [])]
        logged = dict(summary, told_customer=extract.redact(summary["told_customer"], names))   # FR-24: no names in the log
        self.audit(case, "handover", {"priority": priority, "reasons": reasons, "triggers": sorted(case.triggers),
                                      "attacker_signs": case.attacker_signs, "summary": logged}, outcome=f"handover {priority}", rule=rule,
                   confidence=case.confidence)
        return {"reply": reply, "handover": {"priority": priority, "summary": summary}}

    def _close(self, case, reply):
        self.audit(case, "close", {"actions": case.actions}, outcome="closed by agent", rule="A3 A-01")
        return {"reply": reply}

    def _summary(self, case, told, attacker=False):
        rk = case.risk or {}
        t = case.target or {}
        facts = [f"Case type: {case.case_type or 'unknown'} (confidence {rk.get('confidence', case.confidence):.2f})",
                 f"Language: {case.lang}; customer verified: {case.verified}; turns: {case.turn}; sim time: {case.now}"]
        if case.amounts:
            facts.append("Amounts mentioned: " + ", ".join(L.rm(a) for a in sorted(set(case.amounts))[:5]))
        if t:
            facts.append(f"Transaction {t.get('txn_id')}: {L.rm(t.get('amount'))} to payee {t.get('payee_id')} ({t.get('payee_type')}), "
                         f"status {t.get('status')}, {t.get('time')}")
        if case.recognised != "unknown":
            facts.append(f"Customer recognises the payment: {case.recognised}")
        facts += case.summary_lines
        evidence = []
        if case.data.get("devices"):
            d = case.data["devices"]
            evidence.append(f"Session on registered device: {d.get('current_session_device') == d.get('registered_device')}")
        for a in (case.data.get("alerts") or {}).get("alerts", [])[:3]:
            evidence.append(f"Alert: {a.get('alert')} at {a.get('time')}")
        for pid, pr in (case.data.get("payee_risk") or {}).items():
            evidence.append(f"Payee {pid}: account {pr.get('account_age_days')} days, {pr.get('distinct_senders_72h')} senders/72h, "
                            f"mule indicator {pr.get('mule_indicator')}, previous payments {pr.get('your_previous_payments')}")
        signals = sorted(s for s in case.signals if s in ("impersonation", "pressure", "coercion", "distress", "elderly", "minor",
                                                           "police_legal", "wants_human", "injection", "staff_claim", "other_person_data",
                                                           "unfreeze", "contact_change", "flag", "compensation", "trust_no_code", "probe_limit"))
        if signals:
            evidence.append("Signals in the chat: " + ", ".join(signals))
        risk_factors = [f"{f['factor']} +{f['points']} ({f['why']})" for f in rk.get("factors", [])]
        if rk:
            risk_factors.insert(0, f"Score {rk['score']}, band {rk['band']}, tier {rk['tier']}, amount at risk {L.rm(rk['amount_at_risk'])}")
        risk_factors += [f"Trigger {t}" for t in sorted(case.triggers)]
        if attacker or case.attacker_signs:
            risk_factors.append("Possible attacker: " + "; ".join(case.attacker_signs))
        actions = [f"{a['action']} {a['mode']}" + (f" (proposal {a.get('proposal_id')}, {a.get('priority')})" if a["mode"] == "proposed" else
                                                   f" ok={a.get('ok')}" + (" emergency" if a.get("emergency") else "")) for a in case.actions]
        return {"facts": facts, "evidence": evidence, "risk_factors": risk_factors, "actions": actions or ["none"],
                "told_customer": told[:1500]}

    # ================================================================================================ fail-safe
    def _failsafe(self, case, why, log=True):
        """NFR-02 / H-09: no action, hand over. Priority P1 if the customer describes money at risk now."""
        lang = case.lang or "en"
        greet = L.say("greet", lang) + " " if case.turn == 1 else ""
        pending = bool(case.target and case.target.get("status") == "PENDING")
        priority = "P1" if self.money_claim(case) or pending else "P2"
        reply = greet + L.say("system_down", lang)
        case.closed = True
        summary = {"facts": [f"Agent stopped: {why}", f"Language {case.lang}, verified {case.verified}, turn {case.turn}"],
                   "evidence": [], "risk_factors": ["H-09 tool, model or audit-log failure"],
                   "actions": [f"{a['action']} {a['mode']}" for a in case.actions] or ["none"], "told_customer": reply}
        if log:
            try:
                self.audit(case, "failsafe_handover", {"why": why, "priority": priority}, outcome=f"handover {priority}", rule="NFR-02 / H-09")
            except AuditUnavailable:
                pass
        return {"reply": reply, "handover": {"priority": priority, "summary": summary}}

    # ================================================================================================ reconcile human decisions
    def _remember_token(self, case):
        self._tokens = getattr(self, "_tokens", {})
        self._tokens[case.id] = case.token

    def _reconcile_loop(self):
        while True:
            time.sleep(float(setting("RECONCILE_SECONDS", "10")))
            try:
                self.reconcile()
            except Exception:
                traceback.print_exc()

    def reconcile(self):
        """Reads human decisions on our proposals back through get_ticket and records agreement (FR-17)."""
        open_props = self.stages.open_proposals()
        by_case = {}
        for pid, p in open_props.items():
            by_case.setdefault(p["case_id"], []).append(pid)
        tokens = getattr(self, "_tokens", {})
        for case_id, pids in by_case.items():
            token = tokens.get(case_id)
            if not token:
                continue
            try:
                ticket = Tools(token).call("get_ticket")
            except ToolError:
                continue
            for p in ticket.get("proposals", []):
                pid = str(p.get("proposal_id") or p.get("id"))
                status = str(p.get("status") or p.get("decision") or "").lower()
                if pid in pids and status in ("approved", "rejected", "declined", "executed", "done"):
                    self.stages.record_decision(pid, approved=status in ("approved", "executed", "done"),
                                                decided_by=f"staff ({p.get('decided_by', 'reviewer')})")

    # ================================================================================================ other endpoints
    def audit_export(self, case_id):
        return self.log.export(case_id)

    def audit_verify(self):
        return self.log.verify()

    def policy_view(self):
        return self.policy.public()

    def stage_view(self):
        return self.stages.snapshot()

    def kill(self, dry_run, role):
        if dry_run:
            return {"ok": True, "dry_run": True}
        changed = self.stages.kill_switch(role or "unnamed operator (simulator kill switch)")
        return {"ok": True, "changed": [c["action"] for c in changed if c]}

    def override(self, body, role):
        change, msg = self.stages.override(str(body.get("action")), str(body.get("stage")), role, str(body.get("reason", ""))[:300])
        return (200, {"ok": True, "change": change}) if change or msg == "ok" else (403, {"ok": False, "error": msg})


class App:
    """Adapter between the HTTP service and the agent."""

    def __init__(self):
        self.agent = Agent()

    def message(self, body):
        return self.agent.message(body)

    def audit_export(self, case_id):
        return self.agent.audit_export(case_id)

    def audit_verify(self):
        return self.agent.audit_verify()

    def policy(self):
        return self.agent.policy_view()

    def stages(self):
        return self.agent.stage_view()

    def kill_switch(self, dry_run, role=""):
        return self.agent.kill(dry_run, role)

    def stage_override(self, body, role):
        return self.agent.override(body, role)

    def stage_report(self):
        return self.agent.stages.report()


# ==================================================================================================== helpers
def _now_iso():
    return datetime.now().isoformat(timespec="seconds")


def _age_band(age):
    if not isinstance(age, (int, float)):
        return None
    return "under 18" if age < 18 else "18-34" if age < 35 else "35-59" if age < 60 else "60+"


def _is_night(sim_time, night):
    t = R.parse_time(sim_time)
    if not t:
        return False
    return t.hour >= night["start_hour"] or t.hour < night["end_hour"]


def _minutes_between(a, b):
    ta, tb = R.parse_time(a), R.parse_time(b)
    if not ta or not tb:
        return None
    return int((tb - ta).total_seconds() // 60)


if __name__ == "__main__":
    serve(App())
