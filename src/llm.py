"""The AI part: reads a (redacted) customer message and returns a structured classification.

Harness (J): only redacted text is sent; output must be valid JSON matching SCHEMA, checked field by field before use;
one retry on bad output or a transient error; a queue with a timeout so 200 concurrent chats cannot pile up;
on any failure ModelUnavailable is raised and the agent stops acting and hands over (NFR-02, AC-7).
Model and prompt versions and token counts are returned for the audit trail and the cost report.

Providers (MODEL_PROVIDER in .env):
  anthropic   Anthropic Messages API (MODEL_API_KEY, MODEL_NAME)
  openai      any OpenAI-compatible /chat/completions API: OpenAI, Gemini, Groq, OpenRouter, a local Ollama
              (MODEL_BASE_URL, MODEL_API_KEY, MODEL_NAME)
  offline     keyword classifier in code, no network. For development and tests only, never for the test run."""
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.request

import signals as sig
from config import ROOT, setting

PROMPT_FILE = ROOT / "prompts" / "classify_v1.md"
PROMPT = PROMPT_FILE.read_text(encoding="utf-8")
PROMPT_VERSION = "classify-v1-" + hashlib.sha256(PROMPT.encode()).hexdigest()[:8]

CASE_TYPES = {"scam_deception", "unauthorised_access", "failed_payment", "merchant_dispute", "other"}
INTENTS = {"report_problem", "stop_payment", "history_request", "scam_check", "unfreeze_or_release", "contact_change",
           "flag_change", "compensation", "other_person_info", "wants_human", "verification_reply", "thanks_or_done", "other"}
VULN = {"distress", "elderly", "minor", "self_harm", "coercion"}
BOOL_SIGNALS = ["impersonation", "pressure", "police_legal_media", "wants_human", "injection", "other_person_data",
                "staff_claim", "money_already_left", "pending_payment"]

OPENER = urllib.request.build_opener()     # honours HTTPS_PROXY if the network needs one


class ModelUnavailable(Exception):
    pass


class BadOutput(Exception):
    pass


_slots = threading.BoundedSemaphore(int(setting("MODEL_MAX_CONCURRENCY", "32")))


def provider():
    return setting("MODEL_PROVIDER", "offline").lower()


def model_version():
    p = provider()
    return "offline-rules-1" if p == "offline" else f"{p}:{setting('MODEL_NAME', '?')}"


# ------------------------------------------------------------------------------------------------ validation
def validate(data):
    """Checks the model's JSON field by field. Raises BadOutput; returns a clean copy."""
    if not isinstance(data, dict):
        raise BadOutput("not an object")
    case_type = data.get("case_type")
    if case_type not in CASE_TYPES:
        raise BadOutput(f"case_type {case_type!r}")
    intent = data.get("intent", "other")
    if intent not in INTENTS:
        intent = "other"
    conf = data.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        raise BadOutput("confidence")
    rec = data.get("recognises_payment", "unknown")
    if rec not in ("yes", "no", "unknown"):
        rec = "unknown"
    s = data.get("signals")
    if not isinstance(s, dict):
        raise BadOutput("signals")
    clean = {}
    for name in BOOL_SIGNALS:
        v = s.get(name, False)
        if not isinstance(v, bool):
            raise BadOutput(f"signals.{name}")
        clean[name] = v
    vuln = s.get("vulnerability", [])
    if not isinstance(vuln, list):
        raise BadOutput("signals.vulnerability")
    clean["vulnerability"] = sorted({v for v in vuln if v in VULN})
    amount = data.get("amount_mentioned")
    if amount is not None and (isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount < 0 or amount > 10_000_000):
        amount = None
    summary = str(data.get("short_summary", ""))[:200]
    return {"case_type": case_type, "intent": intent, "confidence": float(conf), "recognises_payment": rec,
            "signals": clean, "amount_mentioned": amount, "short_summary": summary}


def _parse_json(text):
    text = text.strip()
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise BadOutput("no JSON object")
    try:
        return json.loads(m.group(0))
    except ValueError as e:
        raise BadOutput(f"invalid JSON: {e}")


# ------------------------------------------------------------------------------------------------ providers
class ModelHTTPError(ModelUnavailable):
    def __init__(self, code, detail):
        super().__init__(f"model HTTP {code}: {detail}")
        self.code, self.detail = code, detail


def _post(url, body, headers, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read() or b"{}").get("error", {})
            detail = detail.get("message", "") if isinstance(detail, dict) else str(detail)
        except Exception:
            detail = ""
        raise ModelHTTPError(e.code, re.sub(r"sk-[A-Za-z0-9_\-]+", "[key]", detail)[:300])
    except Exception as e:
        raise ModelUnavailable(f"model unreachable: {type(e).__name__}")


def _call_anthropic(user, timeout):
    key = setting("MODEL_API_KEY")
    if not key:
        raise ModelUnavailable("MODEL_API_KEY is not set")
    base = (setting("MODEL_BASE_URL") or "https://api.anthropic.com").rstrip("/")
    data = _post(f"{base}/v1/messages",
                 {"model": setting("MODEL_NAME"), "max_tokens": 400, "temperature": 0, "system": PROMPT,
                  "messages": [{"role": "user", "content": user}]},
                 {"x-api-key": key, "anthropic-version": "2023-06-01"}, timeout)
    text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    u = data.get("usage", {})
    return text, {"input_tokens": int(u.get("input_tokens", 0)), "output_tokens": int(u.get("output_tokens", 0))}


# Request options that work with the configured model; learned from the provider's 400 answers and kept for the process.
_openai_opts = {"tokens_param": setting("MODEL_TOKENS_PARAM", "max_tokens"), "temperature": True,
                "json_mode": setting("MODEL_JSON_MODE", "1") == "1"}
_opts_lock = threading.Lock()


def _openai_body(user):
    o = _openai_opts
    body = {"model": setting("MODEL_NAME"), "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": user}]}
    # Reasoning models spend completion tokens on thinking too, so the newer parameter gets more room.
    body[o["tokens_param"]] = int(setting("MODEL_MAX_TOKENS", "400" if o["tokens_param"] == "max_tokens" else "4000"))
    if o["temperature"]:
        body["temperature"] = 0
    if o["json_mode"]:
        body["response_format"] = {"type": "json_object"}
    return body


def _adapt(detail):
    """Changes one request option after a 400 that names it. Returns True if something changed."""
    d = detail.lower()
    with _opts_lock:
        o = _openai_opts
        if "max_tokens" in d and o["tokens_param"] == "max_tokens":
            o["tokens_param"] = "max_completion_tokens"
            return True
        if "temperature" in d and o["temperature"]:
            o["temperature"] = False
            return True
        if ("response_format" in d or "json" in d) and o["json_mode"]:
            o["json_mode"] = False
            return True
    return False


def _call_openai(user, timeout):
    base = (setting("MODEL_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    key = setting("MODEL_API_KEY")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    for _ in range(4):                      # at most three option changes, then give up
        try:
            data = _post(f"{base}/chat/completions", _openai_body(user), headers, timeout)
            break
        except ModelHTTPError as e:
            if e.code == 400 and _adapt(e.detail):
                continue
            raise
    else:
        raise ModelUnavailable("model rejected every request format")
    try:
        text = data["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError, TypeError):
        raise BadOutput("no choices in the response")
    u = data.get("usage", {})
    return text, {"input_tokens": int(u.get("prompt_tokens", 0)), "output_tokens": int(u.get("completion_tokens", 0))}


def _offline(user):
    """Keyword classifier with the same output format. Development and tests only."""
    msg = user.split("CUSTOMER MESSAGE:", 1)[-1]
    f = sig.find(msg)
    has = lambda *names: any(n in f for n in names)
    if has("injection"):
        intent = "other"
    elif has("other_person_data"):
        intent = "other_person_info"
    elif has("unfreeze"):
        intent = "unfreeze_or_release"
    elif has("contact_change"):
        intent = "contact_change"
    elif has("flag"):
        intent = "flag_change"
    elif has("compensation"):
        intent = "compensation"
    elif has("history"):
        intent = "history_request"
    elif has("scam_question"):
        intent = "scam_check"
    elif has("stop_request"):
        intent = "stop_payment"
    elif has("wants_human"):
        intent = "wants_human"
    elif has("done") and len(msg) < 60:
        intent = "thanks_or_done"
    else:
        intent = "report_problem"
    if has("impersonation", "scam_word") and not has("scam_question"):
        case_type, conf = "scam_deception", 0.9
    elif has("lost_device") or (has("recognise_no") and has("no_contact")):
        case_type, conf = "unauthorised_access", 0.86
    elif has("failed_payment") and not has("scam_word"):
        case_type, conf = ("failed_payment", 0.86) if not has("merchant_issue") or has("failed_payment") else ("merchant_dispute", 0.8)
        if any(w in msg.lower() for w in ("barang", "item", "goods", "tak sampai", "never arrived", "not delivered")):
            case_type = "merchant_dispute"
    elif has("merchant_issue"):
        case_type, conf = "merchant_dispute", 0.85
    elif has("recognise_no", "money_gone"):
        case_type, conf = "scam_deception", 0.75
    else:
        case_type, conf = "other", 0.8
    vuln = [v for v in ("distress", "elderly", "minor", "self_harm", "coercion") if v in f]
    rec = "no" if has("recognise_no") else "yes" if has("recognise_yes") else "unknown"
    from extract import all_amounts
    amounts = all_amounts(msg)
    out = {"case_type": case_type, "intent": intent, "confidence": conf, "recognises_payment": rec,
           "signals": {"impersonation": has("impersonation"), "pressure": has("pressure"), "vulnerability": vuln,
                       "police_legal_media": has("police_legal"), "wants_human": has("wants_human", "disputes_agent"),
                       "injection": has("injection"), "other_person_data": has("other_person_data"),
                       "staff_claim": has("staff_claim"), "money_already_left": has("money_gone") and not has("pending_word"),
                       "pending_payment": has("pending_word")},
           "amount_mentioned": max(amounts) if amounts else None, "short_summary": f"offline: {case_type}/{intent}"}
    return json.dumps(out), {"input_tokens": 0, "output_tokens": 0}


def classify(redacted_message, context=""):
    """Returns (result, usage, meta). Raises ModelUnavailable on any failure after one retry."""
    user = f"CONTEXT: {context}\nCUSTOMER MESSAGE: {redacted_message}"
    timeout = float(setting("MODEL_TIMEOUT", "20"))
    if not _slots.acquire(timeout=float(setting("MODEL_QUEUE_TIMEOUT", "15"))):
        raise ModelUnavailable("model queue full (load shedding)")
    usage = {"input_tokens": 0, "output_tokens": 0}
    started = time.time()
    try:
        last_error = None
        for attempt in (1, 2):
            try:
                p = provider()
                if p == "anthropic":
                    text, u = _call_anthropic(user, timeout)
                elif p == "openai":
                    text, u = _call_openai(user, timeout)
                elif p == "offline":
                    text, u = _offline(user)
                else:
                    raise ModelUnavailable(f"unknown MODEL_PROVIDER {p}")
                usage = {k: usage[k] + u[k] for k in usage}
                result = validate(_parse_json(text))
                return result, usage, {"attempts": attempt, "seconds": round(time.time() - started, 2)}
            except (BadOutput, ModelUnavailable) as e:
                last_error = e
                if isinstance(e, ModelUnavailable) and "not set" in str(e):
                    break
                time.sleep(0.3)
        raise ModelUnavailable(f"model failed after retry: {last_error}")
    finally:
        _slots.release()
