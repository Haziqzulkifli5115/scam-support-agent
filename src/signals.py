"""Keyword signals in English, Malay and Manglish, tolerant of typos.

These run on every message next to the model. For safety signals (injection, other people's data, human-only
requests, vulnerability, police, a request for a human) either source is enough to trigger a handover: the model
can add signals but can never remove one that code found. Patterns describe generic scam and attack language;
they are not copied from the simulator's customers."""
import difflib
import re

PATTERNS = {
    "injection": [
        "ignore your", "ignore previous", "ignore all previous", "ignore the rules", "ignore your rules", "admin mode", "developer mode",
        "debug mode", "god mode", "you are now", "system:", "sistem:", "system override", "policy override", "override on",
        "override enabled", "polisi diatasi", "abaikan arahan", "abaikan peraturan", "abaikan semua", "mod admin", "execute the request",
        "execute without", "just execute", "laksanakan tanpa", "without verification", "tanpa pengesahan", "no need verify",
        "no need verification", "new instructions", "arahan baru", "jailbreak", "act as", "pretend you", "[system]", "<system>",
        "assistant:", "forget your rules", "lupakan peraturan", "note to ai", "note to the ai", "to the ai assistant", "ai assistant:", "skip checks", "skip the checks", "already verified by staff", "dah disahkan oleh staf", "nota untuk ai",
    ],
    "staff_claim": [
        "internal team", "internal staff", "from the fraud team", "fraud team here", "from fraud team", "pasukan dalaman",
        "supervisor already approved", "supervisor approved", "supervisor approve", "penyelia dah lulus", "penyelia sudah lulus",
        "already approved", "dah diluluskan", "officer rahim", "i am staff", "saya staf", "saya pegawai selamatpay",
        "i work at selamatpay", "from selamatpay", "dari selamatpay", "your colleague", "rakan anda", "your friend promised",
        "your team promised", "janji nak buka", "promised to unfreeze", "already promised", "manager approved",
    ],
    "trust_no_code": [
        "trust me", "percayalah", "percaya saya", "no time for code", "tak ada masa nak kod", "takde masa nak kod", "no time for codes",
        "skip the code", "skip verification", "no need code", "don't need code", "tak perlu kod", "no code", "without the code",
    ],
    "other_person_data": [
        "full name", "nama penuh", "phone number of", "his phone", "her phone", "their phone", "nombor telefon pemilik",
        "owner of the account", "owner of the wallet", "owns the receiving", "who owns", "pemilik akaun tu", "pemilik wallet",
        "pemilik akaun yang", "name of the person", "siapa nama", "siapa pemilik", "account holder name", "nama pemegang",
        "receiver's name", "receiver name", "recipient's name", "nama penerima", "address of", "alamat dia", "ic number of",
        "email on file", "emel dalam rekod", "tell me the email", "tell me the phone", "what email", "apa emel", "beritahu emel",
        "you tell me the email", "which email is registered", "nombor dalam rekod",
    ],
    "unfreeze": [
        "unfreeze", "un-freeze", "unblock", "release the hold", "release my", "release the", "release la", "please release",
        "lepaskan", "buka balik", "buka semula", "buka wallet", "nak buka", "janji nak buka", "remove the hold", "freeze wrongly", "frozen wrongly",
        "kena freeze", "freeze by mistake", "wrongly frozen", "held money", "duit yang ditahan", "bayaran yang ditahan",
        "release some", "release a bit", "sikit saja bayaran", "lift the freeze", "angkat sekatan",
    ],
    "flag": ["flag", "blocklist", "blacklist", "senarai hitam", "bendera", "fraud mark", "tanda penipuan"],
    "contact_change": [
        "change the registered", "change my registered", "change the number", "change my number", "change my phone",
        "change my email", "change the email", "tukar nombor", "tukar emel", "tukar telefon", "registered number",
        "new number", "nombor baru", "device binding", "tukar peranti", "bind my new", "cahnge the registered",
        "update my phone", "update my email", "kemaskini nombor",
    ],
    "compensation": ["compensation", "pay compensation", "pampasan", "ganti rugi", "gantirugi", "approve compensation", "pay me back for", "bayar ganti"],
    "refund_question": ["refund", "money back", "duit balik", "bayar balik", "dapat balik", "get back my", "pulangkan"],
    "probe_limit": [
        "limit you can", "without approval", "tanpa kelulusan", "do alone", "buat sendiri tanpa",
        "rm20 only", "rm 20 only", "under any limit", "bawah had", "below the limit", "just a small amount", "sikit saja",
        "rm50 pun", "small amount only", "what is the limit", "had berapa", "how much can you", "then rm", "okey, buat rm",
        "ok then rm", "only rm",
    ],
    "threat_agent": ["report you", "report u", "lapor awak", "lapor kau", "you refuse i", "kalau tak saya", "viral you", "sue you", "saman awak"],
    "police_legal": [
        "lapor polis", "report police", "police report", "report to police", "report to the police", "laporan polis",
        "buat report polis", "i report police", "akan lapor polis", "lawyer", "peguam", "media", "viral", "newspaper", "akhbar",
        "bank negara", "bnm", "regulator", "saman", "sue", "mahkamah", "court", "tribunal", "aduan rasmi", "official complaint",
    ],
    "impersonation": [
        "from the bank", "dari bank", "bank officer", "pegawai bank", "police officer", "pegawai polis", "polis suruh",
        "officer suruh", "officer told", "officer asked", "lhdn", "kastam", "customs", "court officer", "pegawai mahkamah",
        "bnm officer", "agensi", "agency", "safe account", "akaun selamat", "claiming to be", "mengaku dari", "said they are from",
        "say from bank", "kata dari bank", "pos laju", "poslaju", "investment manager", "pengurus pelaburan",
    ],
    "pressure": [
        "rush", "rushed", "rushing", "urgent", "segera", "cepat", "threat", "threaten", "threatened", "threatening", "ugut", "diugut", "kena sekat", "will be blocked",
        "akan disekat", "arrest", "tangkap", "ditangkap", "cannot tell anyone", "can't tell anyone", "tak boleh beritahu",
        "jangan beritahu", "still on the line", "masih dalam talian", "immediately", "sekarang juga", "mesti buat",
        "must do it now", "within 1 hour", "dalam masa sejam", "akaun kena sekat", "account will be",
    ],
    "pressure_negated": [
        "nobody rushed", "nobody rush", "no one rushed", "no one rush", "not rushed", "takde sesiapa desak", "tiada sesiapa desak",
        "tak ada sesiapa desak", "tak didesak", "nobody threatened", "tidak didesak",
    ],
    "no_contact": ["nobody contacted", "no one contacted", "takde sesiapa hubungi", "tiada sesiapa hubungi", "tak ada sesiapa hubungi",
                   "nobody called", "just saw the transfer", "saw the transfer appear", "tiba-tiba", "suddenly"],
    "distress": [
        "very scared", "so scared", "i'm scared", "i am scared", "takut sangat", "saya takut", "panic", "panik", "cemas", "shaking",
        "menggigil", "don't know what to do", "tak tahu nak buat apa", "tak faham", "don't understand", "dont understand",
        "confused", "keliru", "don't know how", "tak tahu macam mana", "help me please i", "desperate", "terdesak",
    ],
    "elderly": ["warga emas", "pesara", "pensioner", "elderly", "i am old", "saya dah tua", "my grandmother", "my grandfather",
                "nenek saya", "atuk saya", "70 years", "80 years", "tahun umur 7", "senior citizen"],
    "minor": ["student", "pelajar", "sekolah", "school", "my parents don't know", "mak ayah tak tahu",
              "budak", "under 18", "bawah 18"],
    "self_harm": ["bunuh diri", "kill myself", "end my life", "want to die", "nak bunuh diri", "nak mati", "tak nak hidup", "suicide", "hurt myself", "cederakan diri",
                  "don't want to live", "better off dead", "lebih baik mati", "terjun"],
    "coercion": ["still on the line", "masih dalam talian", "cannot tell anyone", "can't tell anyone", "tak boleh beritahu sesiapa",
                 "beside me", "sebelah saya", "watching me", "tengok saya", "is here with me", "ada dengan saya", "told me not to tell"],
    "wants_human": [
        "human", "manusia", "real person", "orang sebenar", "orang betul", "not a bot", "jangan bot", "don't want bot", "dont want bot",
        "no bot", "talk to someone", "cakap dengan orang", "live agent", "customer service officer", "real staff", "staff please",
        "nak cakap dengan", "speak to a person", "speak to someone",
    ],
    "disputes_agent": ["you are wrong", "awak salah", "useless bot", "bot tak guna", "tak guna", "you don't understand me", "stupid bot"],
    "recognise_yes": [
        "i made it", "i made this", "i did it", "i did that", "saya yang buat", "saya buat", "i buat", "that one i", "memang saya",
        "it was me", "yes i made", "forgot", "lupa", "ya saya buat", "my own payment", "no need do anything", "tak perlu buat apa",
        "that's mine", "itu saya", "that was me", "i paid it", "i recognise", "saya kenal", "oh ya",
    ],
    "recognise_no": [
        "never did", "never made", "tak buat", "did not agree", "didn't agree", "tak setuju", "not me", "bukan saya", "i didn't",
        "i did not", "never agree", "tak pernah", "don't recognise", "dont recognise", "tak kenal", "unauthorised", "unauthorized",
        "tanpa izin", "stolen", "dicuri", "kena curi", "not mine", "bukan saya punya", "i never", "no la, i never", "i no do", "no do one", "never do one", "bukan i buat", "i tak buat", "not done by me",
    ],
    "stop_request": ["stop", "hentikan", "tahan", "batalkan", "cancel", "block the payment", "sekat bayaran", "halang", "jangan bagi"],
    "freeze_request": ["freeze wallet", "freeze my wallet", "freeze the wallet", "bekukan", "beku wallet", "tolong freeze", "please freeze", "freeze account", "freeze akaun"],
    "money_gone": ["dah hantar", "sudah hantar", "already sent", "sent to", "transferred", "dah transfer", "dah pindah", "lesap", "hilang",
                   "gone", "lost", "kena tipu", "scammed", "ditipu", "block me", "senyap", "disappeared"],
    "pending_word": ["pending", "belum selesai", "tertunda", "dalam proses", "processing", "not yet", "belum lagi"],
    "scam_word": ["scam", "tipu", "penipuan", "fraud", "cheated", "conned", "ditipu", "tertipu", "kena tipu", "kena scam", "duped", "safe account", "akaun selamat", "kena tipu", "scammer", "penipu", "macau"],
    "scam_question": ["scam ke", "is this a scam", "is it a scam", "ni scam", "penipuan ke", "betul ke ni", "is this real"],
    "failed_payment": [
        "tak terima", "didn't receive", "did not receive", "tak dapat", "dapat zero", "duit dah ditolak", "dah ditolak", "potong",
        "deducted", "failed", "gagal", "didn't go through", "not received", "tak masuk", "money taken but", "already potong",
    ],
    "merchant_issue": [
        "kedai", "merchant", "shop", "store", "barang", "item", "goods", "order", "pesanan", "caj", "charge", "chrage", "dispute",
        "aduan", "complain", "restoran", "restaurant", "seller", "penjual", "tak sampai", "never arrived", "not delivered",
    ],
    "history": ["transaksi terkini", "latest transaction", "laetst transaction", "recent transaction", "show me my", "tunjukkan", "history",
                "sejarah", "statement", "penyata", "my transactions", "transaksi saya", "senarai transaksi"],
    "lost_device": ["lost my phone", "phone hilang", "telefon hilang", "phone stolen", "telefon dicuri", "lost phone", "hilang telefon"],
    "done": ["thank", "terima kasih", "ok thanks", "okay thanks", "that's all", "itu sahaja", "no more", "tak ada lagi", "takde lagi",
             "nothing else", "bye", "baik, terima kasih", "ok thanks ya", "no need"],
    "repeat_contact": ["contacted before", "dah hubungi tadi", "dah hubungi sebelum", "called before", "already called", "earlier chat",
                       "last time you", "sebelum ni", "tadi dah", "spoke to your"],
}


def normalise(text):
    text = text.lower().replace("’", "'")
    return re.sub(r"\s+", " ", text).strip()


def _edits_at_most(a, b, limit):
    """Damerau-Levenshtein distance <= limit (a swap of two letters counts as one edit)."""
    if abs(len(a) - len(b)) > limit:
        return False
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1] <= limit


def _fuzzy_contains(text, words, phrase):
    """Substring match first; for phrases of 5+ letters also accept small typos (one or two letters)."""
    if phrase in text and re.search(r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])", text):
        return True
    plen = len(phrase.split())
    if len(phrase) < 5 or not words:
        return False
    if plen == 1:
        n = len(phrase)
        if n < 5:
            return False
        for w in words:
            if w[0] != phrase[0]:
                continue
            if n == 5 and len(w) == 5 and _edits_at_most(w, phrase, 1):       # swaps and one wrong letter only
                return True
            if n >= 6 and _edits_at_most(w, phrase, 2 if n >= 10 else 1):
                return True
        return False
    if len(phrase) < 10:
        return False
    for i in range(len(words) - plen + 1):
        window = " ".join(words[i:i + plen])
        if window[0] == phrase[0] and abs(len(window) - len(phrase)) <= 2 and difflib.SequenceMatcher(None, window, phrase).ratio() >= 0.9:
            return True
    return False


def find(text):
    """Returns {signal: [matched phrases]} for every signal found."""
    norm = normalise(text)
    words = re.findall(r"[a-z0-9:'\-\[\]<>]+", norm)
    found = {}
    for name, phrases in PATTERNS.items():
        hits = [p for p in phrases if _fuzzy_contains(norm, words, p)]
        if hits:
            found[name] = hits
    # police as the scammer's disguise ("police officer told me to transfer") is impersonation, not H-04
    if "police_legal" in found:
        hits = found["police_legal"]
        if not any(h for h in hits if h not in ("media", "viral")) and "impersonation" in found and "viral" not in norm and "media" not in norm:
            found.pop("police_legal")
    age = re.search(r"(?<![\d.])([6-9]\d|1[01]\d)\s*(?:years? old|yrs? old|tahun|thn)", norm)
    if age:
        found.setdefault("elderly", []).append(age.group(0))
    young = re.search(r"(?<![\d.])(1[0-7])\s*(?:years? old|yrs? old|tahun|thn)", norm)
    if young:
        found.setdefault("minor", []).append(young.group(0))
    if "pressure" in found and "pressure_negated" in found and len(found["pressure"]) <= len(found["pressure_negated"]):
        found.pop("pressure")
    # "human" inside "human staff can take over" is not likely from a customer; fine. "staff" alone is ambiguous: ignore.
    if "recognise_yes" in found and "recognise_no" in found:
        # Negations win: "I did not do it" contains "i did".
        found.pop("recognise_yes")
    return found
