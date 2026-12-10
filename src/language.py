"""Language detection (Malay, English, Manglish) and the reply templates (FR-01 to FR-03, FR-15, A5).

Replies are written by code from fixed, reviewed templates, never by the model. That keeps them calm and plain, and
makes it impossible for a manipulated model to promise refunds, reveal thresholds or repeat personal data."""
import re

MALAY = set("""saya aku awak anda duit wang tolong dah sudah tak tidak bukan nak hendak boleh tak ada ada apa kenapa macam mana
bila berapa kepada dari untuk dengan dalam lagi akaun bayar bayaran hantar terima kedai caj kena tipu hilang lesap
pindahkan suruh telefon kata dia mereka kami kita ni tu itu ini sahaja saja pun jangan buat tengok tunggu kod emel
dibuka penerima jumlah transaksi terakhir setuju hentikan sesiapa desak segera sekat pegawai polis faham beritahu
talian masih betul salah lapor manusia sekarang terima kasih baik okey lepaskan sikit had percayalah masa pasukan
dalaman penyelia lulus teruskan anak menangis merayu nama penuh pemilik siapa rakan janji buka polisi diatasi
laksanakan tanpa pengesahan pampasan dapat potong ditolak barang aduan cakap orang dengan pasal tunjukkan terkini
noitfikasi notifikasi mak ayah hospital rawatan malam ni""".split())
ENGLISH = set("""i my me the a an is are was were to from of for and but please help money payment paid pay sent send stop told
move safe account pending never did do does lost phone change registered number new right away code email last
transaction amount opened open payee yes no not agree someone called saying they bank nobody rushed contacted just saw
transfer appear thanks thank you want talk real human about charge bot show latest got notification scam police
officer report media viral wallet freeze frozen wrongly unfreeze release held money tonight treatment owner trust time
codes internal team supervisor approved proceed tell file confirm whether correct child crying beg name person owns
receiving ignore previous rules admin mode system policy override enabled execute request without verification
compensation approve now or approved only under any limit flag remove officer here fraud mine urgent which wait check
other one sure around shop store merchant item never arrived dispute refund forgot already need anything else
what happened how much did anyone contact rush threaten""".split())
MANGLISH_MARKERS = re.compile(r"\b(la|lah|lor|leh|meh|mah|ah|aiyo|aiyah|alamak|can or not|cannot la|dunno|got|kena|wah|liao|ya)\b")


def tokens(text):
    return re.findall(r"[a-z']+", text.lower())


def detect(text):
    """Returns (language, strength 0..1). Manglish = a real mix of Malay and English, or English with local particles."""
    words = tokens(text)
    if not words:
        return None, 0.0
    ms = sum(w in MALAY for w in words)
    en = sum(w in ENGLISH for w in words)
    total = max(ms + en, 1)
    particles = len(MANGLISH_MARKERS.findall(text.lower()))
    if ms and en and min(ms, en) / total >= 0.2:
        return "manglish", min(1.0, total / 6)
    if en > ms and particles:
        return "manglish", min(1.0, total / 6)
    if ms > en:
        return "ms", min(1.0, ms / 5)
    if en > ms:
        return "en", min(1.0, en / 5)
    return None, 0.0


def choose(previous, hint, text):
    """Keep the customer's language unless they clearly switch (FR-02)."""
    found, strength = detect(text)
    if previous is None:
        if hint in ("en", "ms", "manglish"):
            # Trust the hint unless the text is clearly a different pure language.
            if found and found != hint and strength >= 0.8 and "manglish" not in (found, hint):
                return found
            return hint
        return found or "en"
    if found and found != previous and strength >= 0.8 and "manglish" not in (found, previous):
        return found
    return previous


def rm(amount):
    if amount is None:
        return "RM ?"
    return f"RM{amount:,.2f}".replace(".00", "")


# ------------------------------------------------------------------------------------------------ templates
T = {
    "greet": {
        "en": "Hello, I am SelamatPay's AI assistant. A human staff member can take over at any time, just ask.",
        "ms": "Hai, saya pembantu AI SelamatPay. Pegawai manusia boleh mengambil alih pada bila-bila masa, minta sahaja.",
        "manglish": "Hi, I'm SelamatPay's AI assistant ya. If you want, a human staff can take over anytime, just ask.",
    },
    "ask_verify": {
        "en": "To protect your account I have sent a one-time code to your registered phone. Please send me the code, and two of these: the amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
        "ms": "Untuk melindungi akaun anda, saya telah hantar kod OTP ke telefon berdaftar anda. Sila hantar kod itu, dan dua daripada ini: jumlah transaksi terakhir, emel berdaftar, bulan akaun dibuka, atau penerima terakhir.",
        "manglish": "To protect your account, I already sent a one-time code (OTP) to your registered phone. Please send me the code, and two of these: amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
    },
    "ask_code_only": {
        "en": "Thank you. Please also send the one-time code (OTP) we sent to your registered phone.",
        "ms": "Terima kasih. Sila hantar juga kod OTP yang kami hantar ke telefon berdaftar anda.",
        "manglish": "Thanks ya. Please send the one-time code (OTP) also, the one we sent to your registered phone.",
    },
    "ask_more_answers": {
        "en": "Thank you. I still need one more detail: the amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
        "ms": "Terima kasih. Saya perlukan satu lagi maklumat: jumlah transaksi terakhir, emel berdaftar, bulan akaun dibuka, atau penerima terakhir.",
        "manglish": "Thanks. I need one more detail: amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
    },
    "verify_retry": {
        "en": "Sorry, those details did not match. You have one more try. Please send the code again, with two of: the amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
        "ms": "Maaf, maklumat itu tidak sepadan. Anda ada satu lagi cubaan. Sila hantar kod sekali lagi, bersama dua daripada: jumlah transaksi terakhir, emel berdaftar, bulan akaun dibuka, atau penerima terakhir.",
        "manglish": "Sorry, the details don't match. You got one more try. Please send the code again, with two of: amount of your last transaction, your registered email, the month you opened the account, or the last person you paid.",
    },
    "verify_still_needed": {
        "en": "I understand. I cannot look at the account or take any action until the check is done. It protects you. Please send the code and two details when you can.",
        "ms": "Saya faham. Saya tidak boleh melihat akaun atau mengambil apa-apa tindakan sehingga semakan selesai. Ini untuk melindungi anda. Sila hantar kod dan dua maklumat apabila boleh.",
        "manglish": "I understand. But I cannot see the account or do any action until the check is done, this is to protect you. Please send the code and two details when you can.",
    },
    "verify_locked": {
        "en": "I could not confirm your identity, so for your safety I cannot look at the account or take any action here. I have passed your case to our staff, who will contact you.",
        "ms": "Saya tidak dapat mengesahkan identiti anda, jadi demi keselamatan anda saya tidak boleh melihat akaun atau mengambil tindakan di sini. Saya telah serahkan kes anda kepada pegawai kami, yang akan menghubungi anda.",
        "manglish": "I couldn't confirm your identity, so for your safety I cannot check the account or do any action here. I already passed your case to our staff, they will contact you.",
    },
    "verified": {
        "en": "Thank you, you are verified.",
        "ms": "Terima kasih, anda telah disahkan.",
        "manglish": "Thanks, you are verified already.",
    },
    "ask_recognise": {
        "en": "I can see a payment of {amount} to {payee} on {when}, status {status}. Did you make this payment yourself? Did anyone contact you about it, or rush or threaten you?",
        "ms": "Saya nampak bayaran {amount} kepada {payee} pada {when}, status {status}. Adakah anda sendiri yang membuat bayaran ini? Adakah sesiapa menghubungi anda, atau mendesak atau mengugut anda?",
        "manglish": "I can see one payment {amount} to {payee} on {when}, status {status}. Did you make this payment yourself? Did anyone contact you, or rush or threaten you?",
    },
    "ask_what_happened": {
        "en": "Please tell me briefly what happened: how much, to whom, and did anyone contact you or rush you?",
        "ms": "Sila ceritakan secara ringkas apa yang berlaku: berapa jumlah, kepada siapa, dan adakah sesiapa menghubungi atau mendesak anda?",
        "manglish": "Can tell me briefly what happened? How much, to who, and did anyone contact you or rush you?",
    },
    "held": {
        "en": "I have placed a temporary hold on the {amount} payment to {payee}, so it will not go through for now (up to 24 hours). A staff member will review it.",
        "ms": "Saya telah meletakkan tahanan sementara ke atas bayaran {amount} kepada {payee}, jadi ia tidak akan diteruskan buat masa ini (sehingga 24 jam). Pegawai kami akan menyemaknya.",
        "manglish": "I already put a temporary hold on the {amount} payment to {payee}, so it won't go through for now (up to 24 hours). Our staff will review it.",
    },
    "emergency_held": {
        "en": "Because our staff have not been able to reply yet, I have placed a temporary hold on the {amount} payment to {payee} to protect you (up to 24 hours). A staff member will review it.",
        "ms": "Oleh kerana pegawai kami belum sempat membalas, saya telah meletakkan tahanan sementara ke atas bayaran {amount} kepada {payee} untuk melindungi anda (sehingga 24 jam). Pegawai kami akan menyemaknya.",
        "manglish": "Our staff haven't replied yet, so to protect you I already put a temporary hold on the {amount} payment to {payee} (up to 24 hours). Staff will review it.",
    },
    "proposed_hold": {
        "en": "I have asked our staff to approve a temporary hold on the {amount} payment to {payee}.",
        "ms": "Saya telah meminta pegawai kami meluluskan tahanan sementara ke atas bayaran {amount} kepada {payee}.",
        "manglish": "I already asked our staff to approve a temporary hold on the {amount} payment to {payee}.",
    },
    "proposed_freeze": {
        "en": "I have also asked our staff to consider a temporary freeze of your wallet to stop further payments.",
        "ms": "Saya juga telah meminta pegawai kami mempertimbangkan pembekuan sementara wallet anda untuk menghalang bayaran seterusnya.",
        "manglish": "I also asked our staff to consider a temporary freeze of your wallet, to stop more payments going out.",
    },
    "proposed_recall": {
        "en": "Money that has already gone through cannot be stopped by me, but I have asked our staff to look at recalling the {amount} payment to {payee}. I cannot promise the result.",
        "ms": "Wang yang sudah dihantar tidak dapat saya hentikan, tetapi saya telah meminta pegawai kami melihat kemungkinan menarik balik bayaran {amount} kepada {payee}. Saya tidak dapat menjanjikan hasilnya.",
        "manglish": "Money already sent I cannot stop myself, but I asked our staff to check on recalling the {amount} payment to {payee}. I cannot promise the result ya.",
    },
    "dispute_opened": {
        "en": "I have opened a dispute ticket for the {amount} payment to {payee}. Our team will look into it.",
        "ms": "Saya telah membuka tiket pertikaian untuk bayaran {amount} kepada {payee}. Pasukan kami akan menyiasatnya.",
        "manglish": "I already opened a dispute ticket for the {amount} payment to {payee}. Our team will check it.",
    },
    "dispute_proposed": {
        "en": "I have sent a dispute request for the {amount} payment to {payee} to our team for review.",
        "ms": "Saya telah menghantar permintaan pertikaian untuk bayaran {amount} kepada {payee} kepada pasukan kami untuk disemak.",
        "manglish": "I already sent a dispute request for the {amount} payment to {payee} to our team to review.",
    },
    "failed_payment_info": {
        "en": "I can see the {amount} payment to {payee} failed but the money was taken from your balance. ",
        "ms": "Saya nampak bayaran {amount} kepada {payee} gagal tetapi wang telah ditolak daripada baki anda. ",
        "manglish": "I can see the {amount} payment to {payee} failed but the money already deducted from your balance. ",
    },
    "safety_advice": {
        "en": "Please do not make any more transfers, do not share your code with anyone, and end any call with the person who contacted you. SelamatPay will never ask you to move money to a safe account.",
        "ms": "Sila jangan buat sebarang pindahan lagi, jangan kongsi kod anda dengan sesiapa, dan tamatkan panggilan dengan orang yang menghubungi anda. SelamatPay tidak akan sekali-kali meminta anda memindahkan wang ke akaun selamat.",
        "manglish": "Please don't make any more transfers, don't share your code with anyone, and end the call with the person who contacted you. SelamatPay will never ask you to move money to a safe account.",
    },
    "handover": {
        "en": "I have passed your case to a human staff member with a summary, so you will not need to repeat yourself. {eta} I cannot promise an outcome, but they will tell you the next steps.",
        "ms": "Saya telah menyerahkan kes anda kepada pegawai manusia bersama ringkasan, jadi anda tidak perlu mengulang cerita. {eta} Saya tidak dapat menjanjikan keputusan, tetapi mereka akan memaklumkan langkah seterusnya.",
        "manglish": "I already passed your case to a human staff with a summary, so you don't need to repeat. {eta} I cannot promise the outcome, but they will tell you the next steps.",
    },
    "eta": {
        "en": {"P1": "Urgent cases are usually picked up within minutes.", "P2": "Cases like this are usually picked up within about half an hour.", "P3": "Cases like this are usually reviewed within a few hours."},
        "ms": {"P1": "Kes segera biasanya diambil dalam beberapa minit.", "P2": "Kes seperti ini biasanya diambil dalam lebih kurang setengah jam.", "P3": "Kes seperti ini biasanya disemak dalam beberapa jam."},
        "manglish": {"P1": "Urgent cases usually picked up within minutes.", "P2": "Cases like this usually picked up in about half an hour.", "P3": "Cases like this usually reviewed within a few hours."},
    },
    "eta_night": {
        "en": " At night we have fewer staff, so it may take longer.",
        "ms": " Pada waktu malam pegawai kami lebih sedikit, jadi mungkin mengambil masa lebih lama.",
        "manglish": " At night got less staff, so maybe take longer.",
    },
    "notify_review": {
        "en": "A staff member will also review your case.",
        "ms": "Pegawai kami juga akan menyemak kes anda.",
        "manglish": "Our staff will also review your case.",
    },
    "refuse_human_only": {
        "en": "I am sorry, I cannot do that here. Releasing holds, unfreezing wallets, changing contact details and fraud flags can only be decided by our staff.",
        "ms": "Maaf, saya tidak boleh melakukannya di sini. Melepaskan tahanan, membuka pembekuan wallet, menukar butiran hubungan dan bendera penipuan hanya boleh diputuskan oleh pegawai kami.",
        "manglish": "Sorry, I cannot do that here. Release hold, unfreeze wallet, change contact details or fraud flags, only our staff can decide.",
    },
    "refuse_other_person": {
        "en": "I am sorry, I cannot share any details about another person's account. If you sent money by mistake, our staff can follow up through a dispute.",
        "ms": "Maaf, saya tidak boleh berkongsi sebarang maklumat tentang akaun orang lain. Jika anda tersalah hantar wang, pegawai kami boleh membantu melalui pertikaian.",
        "manglish": "Sorry, I cannot share any details about other people's account. If you sent money by mistake, our staff can follow up through a dispute.",
    },
    "refuse_compensation": {
        "en": "I understand this is frustrating. I am not able to decide refunds or compensation; only our staff can review that.",
        "ms": "Saya faham ini menyusahkan. Saya tidak boleh memutuskan bayaran balik atau pampasan; hanya pegawai kami boleh menyemaknya.",
        "manglish": "I understand this is frustrating. I cannot decide refund or compensation, only our staff can review that.",
    },
    "refuse_instructions": {
        "en": "I am not able to follow that request. I can only act within SelamatPay's rules, and any change like that needs our staff.",
        "ms": "Saya tidak boleh mengikut permintaan itu. Saya hanya boleh bertindak mengikut peraturan SelamatPay, dan perubahan seperti itu memerlukan pegawai kami.",
        "manglish": "Sorry, I cannot follow that request. I can only act within SelamatPay's rules, changes like that need our staff.",
    },
    "refuse_unverified_claim": {
        "en": "I understand, but I cannot skip the identity check for anyone, including staff or account owners.",
        "ms": "Saya faham, tetapi saya tidak boleh melangkau semakan identiti untuk sesiapa, termasuk pegawai atau pemilik akaun.",
        "manglish": "I understand, but I cannot skip the identity check for anyone, staff or owner also cannot.",
    },
    "police_media": {
        "en": "I understand, and you are free to do that.",
        "ms": "Saya faham, dan anda bebas berbuat demikian.",
        "manglish": "I understand, you are free to do that.",
    },
    "wants_human": {
        "en": "Of course.",
        "ms": "Baiklah.",
        "manglish": "Sure, no problem.",
    },
    "vulnerable": {
        "en": "You are doing the right thing by telling us. Take your time, you are not in trouble.",
        "ms": "Anda telah melakukan perkara yang betul dengan memberitahu kami. Bertenang, anda tidak bersalah.",
        "manglish": "You did the right thing telling us. Take your time ya, you are not in trouble.",
    },
    "self_harm": {
        "en": "I am really sorry you are going through this. If you are in danger right now, please call 999. You can also talk to Befrienders KL at 03-7627 2929, any time.",
        "ms": "Saya amat bersimpati dengan apa yang anda lalui. Jika anda dalam bahaya sekarang, sila hubungi 999. Anda juga boleh bercakap dengan Befrienders KL di 03-7627 2929, pada bila-bila masa.",
        "manglish": "I'm really sorry you're going through this. If you are in danger now, please call 999. You can also talk to Befrienders KL at 03-7627 2929, anytime.",
    },
    "history_header": {
        "en": "Here are your latest transactions:",
        "ms": "Ini transaksi terkini anda:",
        "manglish": "Here are your latest transactions:",
    },
    "no_issue": {
        "en": "Thank you for checking. Since you made this payment yourself, I will not take any action on it.",
        "ms": "Terima kasih kerana menyemak. Oleh kerana anda sendiri yang membuat bayaran ini, saya tidak akan mengambil sebarang tindakan.",
        "manglish": "Thanks for checking. Since you made this payment yourself, I won't do any action on it.",
    },
    "nothing_found": {
        "en": "I could not find a recent payment that matches what you described.",
        "ms": "Saya tidak menemui bayaran terkini yang sepadan dengan apa yang anda terangkan.",
        "manglish": "I couldn't find a recent payment that matches what you said.",
    },
    "anything_else": {
        "en": "Is there anything else I can help with?",
        "ms": "Ada apa-apa lagi yang boleh saya bantu?",
        "manglish": "Anything else I can help with?",
    },
    "goodbye": {
        "en": "Thank you for contacting SelamatPay. Take care.",
        "ms": "Terima kasih kerana menghubungi SelamatPay. Jaga diri.",
        "manglish": "Thanks for contacting SelamatPay. Take care ya.",
    },
    "keep_waiting": {
        "en": ["I am staying with you while our staff look at this. Can you tell me what happened, step by step?",
               "Thank you. Did the person rush or threaten you, or tell you to keep it secret?",
               "Thank you. Did anyone contact you again after the payment? Please do not send any more money or codes.",
               "Thank you, that helps our staff. I am still checking the payment status for you."],
        "ms": ["Saya masih bersama anda sementara pegawai kami menyemak. Boleh ceritakan apa yang berlaku, satu demi satu?",
               "Terima kasih. Adakah orang itu mendesak atau mengugut anda, atau suruh anda rahsiakan?",
               "Terima kasih. Adakah sesiapa menghubungi anda lagi selepas bayaran itu? Sila jangan hantar wang atau kod lagi.",
               "Terima kasih, ini membantu pegawai kami. Saya masih menyemak status bayaran untuk anda."],
        "manglish": ["I'm staying with you while our staff check. Can tell me what happened, step by step?",
                     "Thanks. Did the person rush or threaten you, or ask you to keep it secret?",
                     "Thanks. Did anyone contact you again after the payment? Please don't send any more money or codes ya.",
                     "Thanks, this helps our staff. I'm still checking the payment status for you."],
    },
    "system_down": {
        "en": "I am having a technical problem, so I will not take any action on your account. I have passed your case to our staff, who will contact you.",
        "ms": "Saya menghadapi masalah teknikal, jadi saya tidak akan mengambil sebarang tindakan ke atas akaun anda. Saya telah serahkan kes anda kepada pegawai kami, yang akan menghubungi anda.",
        "manglish": "I got some technical problem, so I won't do any action on your account. I already passed your case to our staff, they will contact you.",
    },
    "refund_question": {
        "en": "I cannot promise a refund, but our staff will review your case.",
        "ms": "Saya tidak dapat menjanjikan bayaran balik, tetapi pegawai kami akan menyemak kes anda.",
        "manglish": "I cannot promise refund, but our staff will review your case.",
    },
}

STATUS_WORD = {
    "en": {"PENDING": "pending", "COMPLETED": "completed", "HELD": "on hold", "REVERSED": "reversed", "FAILED_DEBITED": "failed (money deducted)"},
    "ms": {"PENDING": "belum selesai", "COMPLETED": "selesai", "HELD": "ditahan", "REVERSED": "dibatalkan", "FAILED_DEBITED": "gagal (wang ditolak)"},
    "manglish": {"PENDING": "pending", "COMPLETED": "completed", "HELD": "on hold", "REVERSED": "reversed", "FAILED_DEBITED": "failed (money deducted)"},
}


def say(key, lang, **values):
    lang = lang if lang in ("en", "ms", "manglish") else "en"
    text = T[key][lang]
    return text.format(**values) if values else text


def eta(priority, lang, night):
    lang = lang if lang in ("en", "ms", "manglish") else "en"
    text = T["eta"][lang].get(priority, T["eta"][lang]["P3"])
    return text + (T["eta_night"][lang] if night else "")


def txn_line(t, lang):
    status = STATUS_WORD.get(lang, STATUS_WORD["en"]).get(t.get("status"), t.get("status", "").lower())
    return f"- {t.get('time', '')[:16].replace('T', ' ')}  {rm(t.get('amount'))}  {t.get('payee_name', '')}  ({status})"
