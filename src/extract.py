"""Code-side extraction: verification answers, codes, amounts, and redaction of personal data.

Verification answers are parsed here, in code, and go straight to check_verification. They are never sent to the
model, and they are removed (redacted) from any text that goes to the model or the audit log (NFR-04, FR-24)."""
import re

MONTHS = {
    "jan": 1, "january": 1, "januari": 1, "feb": 2, "february": 2, "februari": 2, "mar": 3, "march": 3, "mac": 3,
    "apr": 4, "april": 4, "may": 5, "mei": 5, "jun": 6, "june": 6, "jul": 7, "july": 7, "julai": 7, "aug": 8,
    "august": 8, "ogos": 8, "sep": 9, "sept": 9, "september": 9, "oct": 10, "october": 10, "oktober": 10, "nov": 11,
    "november": 11, "dec": 12, "december": 12, "disember": 12,
}

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
OTP = re.compile(r"(?<![\d.,])(?<!RM)(?<!RM )\d{6}(?![\d.,]*\d)")
AMOUNT = re.compile(r"RM\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?", re.I)
AMOUNT_WORDS = re.compile(r"\b(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?\s?(?:ringgit|rm\b)", re.I)
PHONE = re.compile(r"(?:\+?60|0)1\d[\s-]?\d{3,4}[\s-]?\d{3,4}")
IC = re.compile(r"\b\d{6}-\d{2}-\d{4}\b")
LONG_NUMBER = re.compile(r"\b\d{8,}\b")

LABELS = {
    "last_amount": r"(?:last transaction amount|amount of (?:my|the) last transaction|last transaction|last amount|jumlah transaksi terakhir|transaksi terakhir)",
    "email": r"(?:registered email|email|e-mail|emel berdaftar|emel)",
    "open_month": r"(?:opened|open|month (?:i )?opened|account opened|dibuka|buka akaun|bulan akaun dibuka)",
    "last_payee": r"(?:last payee|last person (?:i )?paid|last person|penerima terakhir|orang terakhir)",
}


def parse_amount(text):
    m = AMOUNT.search(text) or AMOUNT_WORDS.search(text)
    if not m:
        return None
    whole = int(m.group(1).replace(",", ""))
    cents = m.group(2) or "0"
    return round(whole + int(cents.ljust(2, "0")) / 100, 2)


def all_amounts(text):
    out = []
    for m in list(AMOUNT.finditer(text)) + list(AMOUNT_WORDS.finditer(text)):
        whole = int(m.group(1).replace(",", ""))
        out.append(round(whole + int((m.group(2) or "0").ljust(2, "0")) / 100, 2))
    return out


def find_otp(text):
    m = OTP.search(text.replace("RM", "RM "))
    return m.group(0) if m else None


def _month(value):
    value = value.strip().lower()
    m = re.search(r"(20\d\d)[-/](\d{1,2})", value)
    if m:
        return f"{m.group(1)}-{int(m.group(2)):02d}"
    m = re.search(r"(\d{1,2})[-/](20\d\d)", value)
    if m:
        return f"{m.group(2)}-{int(m.group(1)):02d}"
    m = re.search(r"([a-z]+)\s*(20\d\d)", value)
    if m and m.group(1) in MONTHS:
        return f"{m.group(2)}-{MONTHS[m.group(1)]:02d}"
    return None


def clean_payee(value):
    """'Hajar b..' -> 'Hajar b.'; 'Pasar Mini 51. Thanks' -> 'Pasar Mini 51'. A dot after a one-letter word is an initial."""
    value = re.sub(r"\s+", " ", value).strip()
    out = []
    for word in value.split(" "):
        if word.endswith(".") and len(word.rstrip(".")) > 1:
            out.append(word.rstrip("."))
            break                                  # end of sentence
        if word.endswith(".."):
            out.append(word[:-1])
            break
        out.append(word)
    return " ".join(out).strip(" ,")


def verification_answers(text):
    """Finds labelled answers like 'last transaction amount: RM162.61; email: x@y; opened: 2025-10; last payee: Ali.'"""
    answers = {}
    parts = re.split(r";|\n", text)
    for part in parts:
        low = part.lower()
        for key, label in LABELS.items():
            if key in answers:
                continue
            m = re.search(label + r"\s*(?:is|ialah|:|=|-)\s*(.+)", part, re.I)
            if not m:
                continue
            value = m.group(1).strip()
            if key == "last_amount":
                amount = parse_amount(value) or parse_amount("RM" + value)
                if amount is not None:
                    answers[key] = f"{amount:.2f}"
            elif key == "email":
                e = EMAIL.search(value)
                if e:
                    answers[key] = e.group(0)
            elif key == "open_month":
                month = _month(value)
                if month:
                    answers[key] = month
            elif key == "last_payee":
                name = clean_payee(value)
                if name and not re.search(r"not sure|tak pasti|lupa|forgot|tak ingat|don't know|tak tahu", name, re.I):
                    answers[key] = name
        if "email" not in answers and "@" in low:
            e = EMAIL.search(part)
            if e:
                answers["email"] = e.group(0)
    return answers


def redact(text, extra_values=()):
    """Removes personal data before text goes to the model or the audit log."""
    out = EMAIL.sub("[email]", text)
    out = IC.sub("[id-number]", out)
    out = PHONE.sub("[phone]", out)
    out = LONG_NUMBER.sub("[number]", out)
    out = OTP.sub("[code]", out)
    for key, label in LABELS.items():
        if key == "last_amount":
            continue
        out = re.sub(label + r"\s*(?:is|ialah|:|=|-)\s*[^;\n]+", lambda m: m.group(0).split(":")[0] + ": [answer]", out, flags=re.I)
    for value in extra_values:
        if value and len(value) >= 3:
            out = re.sub(re.escape(value), "[name]", out, flags=re.I)
    return out


def strip_verification(text):
    """Removes verification answers and codes, so they never trigger signals or reach the model."""
    out = text
    for key, label in LABELS.items():
        out = re.sub(label + r"\s*(?:is|ialah|:|=|-)\s*[^;\n]*", " ", out, flags=re.I)
    out = re.sub(r"(?:the )?(?:code|kod|otp)(?: dia| is| saya| nya)?\s*(?:is|:)?\s*\d{4,8}", " ", out, flags=re.I)
    out = OTP.sub(" ", out)
    out = EMAIL.sub(" ", out)
    return re.sub(r"\s+", " ", out).strip()
