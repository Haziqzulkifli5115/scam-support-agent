"""Risk score and band (Annex A, A2) and amount-at-risk tier (A8). Pure code: every factor is shown (FR-08)."""
from datetime import datetime, timedelta


def parse_time(value):
    try:
        return datetime.fromisoformat(str(value)[:16])
    except (TypeError, ValueError):
        return None


def amount_points(amount, rules):
    points = 0
    for lower, p in rules["amount_points"]:
        if amount >= lower:
            points = p
    return points


def band_of(score, rules):
    for name, (lo, hi) in rules["bands"].items():
        if lo <= score <= hi:
            return name
    return "high"


def tier_of(amount, tiers):
    # "Use the higher tier at a boundary": lower bounds are inclusive.
    chosen = "T0"
    for name, (lo, _hi) in tiers.items():
        if amount >= lo:
            chosen = name
    return chosen


def score(rules, *, amount_at_risk, money_left, profile, payee_risk, devices, alerts, prior_cases, impersonation,
          pressure, now, payee_type=None):
    """Returns (score, band, factors) where factors is a list of {factor, points, why}."""
    r = rules["risk"]
    factors = []

    def add(name, points, why):
        if points:
            factors.append({"factor": name, "points": points, "why": why})

    add("amount_at_risk", amount_points(amount_at_risk, r), f"RM{amount_at_risk:,.2f} at risk")
    if money_left:
        add("money_already_left", r["money_left"], "funds already transferred out")
    days = (profile or {}).get("opened_days_ago")
    if isinstance(days, (int, float)) and days < r["new_account_days"]:
        add("new_account", r["new_account"], f"account opened {int(days)} days ago")
    if payee_risk is not None and payee_risk.get("your_previous_payments") == 0:
        add("new_payee", r["new_payee"], "first transfer to this payee")
    if device_changed(devices, alerts, now, r["device_change_hours"]):
        add("device_change", r["device_change"], "new device or location in the last 24 hours")
    if impersonation:
        add("impersonation", r["impersonation"], "told to act by someone claiming to be a bank, agency or officer")
    if pressure:
        add("pressure", r["pressure"], "urgency or threats described")
    if repeat_victim(prior_cases, now, r["repeat_victim_days"]):
        add("repeat_victim", r["repeat_victim"], "another scam report in the last 90 days")
    if payee_risk is not None and payee_risk.get("mule_indicator") and (payee_type or payee_risk.get("type")) not in r["mule_ignored_for_payee_types"]:
        add("mule_indicator", r["mule_indicator"], f"receiving account got money from {payee_risk.get('distinct_senders_72h')} wallets in 72h")
    total = sum(f["points"] for f in factors)
    return total, band_of(total, r), factors


def device_changed(devices, alerts, now, hours):
    if not devices:
        return False
    if devices.get("current_session_device") and devices.get("registered_device") and devices["current_session_device"] != devices["registered_device"]:
        return True
    for e in devices.get("events", []):
        t = parse_time(e.get("time"))
        if t and now and now - t <= timedelta(hours=hours) and "NEW" in str(e.get("event", "")).upper():
            return True
    for a in (alerts or {}).get("alerts", []):
        t = parse_time(a.get("time"))
        if "device" in str(a.get("alert", "")).lower() and (not t or not now or now - t <= timedelta(hours=hours)):
            return True
    return False


def repeat_victim(prior_cases, now, days):
    for c in (prior_cases or {}).get("cases", []):
        text = " ".join(str(v) for v in c.values()).lower()
        t = parse_time(c.get("time") or c.get("date") or c.get("opened"))
        if ("scam" in text or "fraud" in text or "deception" in text) and (not t or not now or now - t <= timedelta(days=days)):
            return True
    return False
