"""Rule-based text signal detection (messages, emails, offers). Works with no AI."""
import re

from modules import url_analyzer
from utils.validators import extract_urls


def S(id_, category, weight, tactic, explanation, *patterns):
    return {"id": id_, "category": category, "weight": weight, "tactic": tactic,
            "explanation": explanation, "patterns": [re.compile(p, re.I) for p in patterns]}


SIGNALS = [
    S("urgency", "General", 15, "Urgency", "Creates artificial time pressure so you act before you think.",
      r"\b(within|in the next|in just)\s+\d+\s*(hours?|hrs?|minutes?|mins?|days?)\b",
      r"\b(immediately|urgent(ly)?|act now|last chance|final (notice|warning|reminder)|expires? (today|soon|tonight)|right away|today only|hurry)\b"),
    S("threat", "General", 20, "Fear", "Threatens loss of an account, card or service to frighten you into acting.",
      r"\b(account|card|sim|number|upi|service|connection|wallet|electricity)\b.{0,40}\b(blocked|suspended|deactivated|disabled|terminated|frozen|disconnected|closed)\b",
      r"\b(legal action|penalty|police complaint|prosecut\w+)\b"),
    S("legal_threat", "Impersonation", 25, "Authority", "Poses as police/agency officers and threatens arrest (the 'digital arrest' scam). Real agencies never do this over call or chat.",
      r"\b(arrest|arrest warrant|digital arrest|money laundering|illegal (items|goods|parcel)|narcotics|cyber ?crime (cell|branch)|CBI|NCB|customs officer)\b"),
    S("credential", "Phishing", 30, "Credential theft", "Asks for a password, OTP, PIN, CVV or login details. Genuine organisations never ask for these.",
      r"\b(verify|confirm|update|validate)\b.{0,30}\b(password|pin|cvv|otp|bank details|card details|account details|login details)\b",
      r"\b(share|send|provide|enter|give|tell|reply with)\b.{0,25}\b(otp|pin|cvv|password|card number)\b"),
    S("kyc", "Delivery/KYC", 20, "Fear", "Uses a fake 'KYC/Aadhaar/PAN update' to push you to a fraudulent page.",
      r"\bkyc\b.{0,40}\b(pending|expired?|expiring|incomplete|update|updation|verification|verify)\b",
      r"\b(update|complete|verify)\b.{0,15}\bkyc\b",
      r"\b(pan|aadhaar|aadhar)\b.{0,30}\b(update|link|verify|expired|blocked)\b"),
    S("payment", "Payment/UPI", 25, "Payment pressure", "Demands an upfront fee, gift card, crypto or transfer. Genuine jobs, prizes and refunds never require you to pay first.",
      r"\b(registration|processing|verification|security|redelivery|re-delivery|clearance|release|activation|joining|insurance|advance|customs)\s+(fee|fees|charges?|amount|deposit)\b",
      r"\b(pay|deposit|transfer)\b.{0,15}(₹|rs\.?\s?|inr\s?)\s?\d",
      r"\b(gift cards?|itunes card|google play card|steam card|western union|moneygram)\b",
      r"\bcollect request\b"),
    S("upi_refund", "Payment/UPI", 25, "Deception", "Claims you will 'receive' money but asks you to approve a UPI request or enter your PIN. Receiving money never needs a PIN.",
      r"\b(refund|cashback|reward|prize|money)\b.{0,60}\b(upi pin|collect request|approve|enter your pin|scan)\b"),
    S("prize", "Prize/Lottery", 25, "Greed", "Announces a prize or lottery win you never entered.",
      r"\byou (have |'ve |’ve )?(won|been selected|are selected|are the lucky)\b",
      r"\b(lucky draw|lottery|jackpot|lucky winner)\b",
      r"\bclaim your (reward|prize|gift|cashback|bonus|winnings?)\b"),
    S("invest", "Investment/Crypto", 45, "Greed", "Promises guaranteed or doubled returns. No legitimate investment can guarantee profit.",
      r"\b(guaranteed|assured|fixed|risk[- ]free|100%)\W{0,3}.{0,25}\b(returns?|profits?|income|earnings?)\b",
      r"\b(double|triple|10x)\b.{0,25}\b(money|investment|funds|amount)\b",
      r"\b(usdt|bitcoin|btc|crypto|forex|binary options?)\b.{0,50}\b(invest|trading|profit|returns?|plan)\b",
      r"\b(invest|trading)\b.{0,50}\b(usdt|bitcoin|btc|crypto|forex)\b"),
    S("income_promise", "Fake Job", 20, "Greed", "Promises unrealistic daily earnings for little or no work.",
      r"\bearn\b.{0,15}(₹|rs\.?|inr|\$)?\s?\d[\d,]*\s*(/|per|a|every)\s*(day|daily|hour|week)",
      r"\b(earn|make)\b.{0,10}(₹|rs\.?|inr|\$)\s?\d[\d,]*\s*(daily|per day|a day)\b",
      r"\b(like|subscribe|rate|review)\b.{0,30}\b(earn|get paid|income)\b"),
    S("job_bait", "Fake Job", 15, "Greed", "Uses typical fake-job bait: work from home, no experience, instant offer.",
      r"\bwork from home\b", r"\bno (experience|qualification|skills?) (needed|required)\b",
      r"\b(part[- ]time|data entry|typing|online) jobs?\b", r"\boffer letter\b"),
    S("delivery", "Delivery/KYC", 20, "Deception", "Claims a parcel problem and asks for a fee or address update (a common courier scam).",
      r"\b(parcel|package|courier|shipment|consignment|delivery)\b.{0,60}\b(held|on hold|undelivered|delivery failed|stuck|customs|incomplete address|redeliver\w*|unable to deliver)\b"),
    S("impersonation", "Impersonation", 10, "Authority", "Mentions a well-known brand or authority. Scammers borrow trusted names.",
      r"\b(sbi|hdfc|icici|axis bank|kotak|pnb|paytm|phonepe|google pay|amazon|flipkart|paypal|microsoft|apple|netflix|facebook|instagram|whatsapp)\b",
      r"\b(customer (care|support|service)|support team|security team|fraud department|income tax|rbi|trai|uidai|india post|fedex|dhl|blue ?dart|electricity board)\b"),
    S("channel_shift", "General", 12, "Isolation", "Moves the conversation to WhatsApp/Telegram, away from monitored official channels.",
      r"\b(whatsapp|telegram|signal)\b.{0,30}\b(contact|message|chat|join|text|dm)\b",
      r"\b(t\.me|wa\.me|chat\.whatsapp\.com)/", r"\bjoin (our|my|the) (telegram|whatsapp)\b"),
    S("secrecy", "General", 15, "Isolation", "Tells you to keep it secret or stay on the call, cutting you off from people who could stop you.",
      r"\b(do not|don't|dont|never)\b.{0,15}\b(tell|inform|disclose to|discuss with)\b.{0,20}\b(anyone|anybody|family|bank|police|others)\b",
      r"\bkeep (this|it) (secret|confidential)\b", r"\bstay on (the )?(video )?call\b"),
    S("remote_access", "Impersonation", 30, "Deception", "Asks you to install a remote-access app, which gives the caller full control of your phone or PC.",
      r"\b(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|ammyy)\b", r"\binstall (this |the )?(app|apk|software|application)\b"),
    S("tech_support", "Impersonation", 20, "Fear", "Fake 'virus/hacked' alert pushing you to call or install something.",
      r"\b(virus|malware|infected|hacked|compromised)\b.{0,50}\b(call|contact|install|support|helpline)\b"),
    S("apk", "Phishing", 25, "Deception", "Asks you to install an APK file outside the official app store.", r"\b\S+\.apk\b"),
    S("generic_greeting", "General", 6, "Deception", "Generic greeting ('Dear Customer') instead of your real name.",
      r"^\s*(dear|hello|hi|hey)\s+(customer|user|sir|madam|member|valued|winner|friend|beneficiary)\b"),
]

# "Do not share your OTP" / "we never ask for your PIN" are warnings, not requests.
_WARNING = re.compile(
    r"\b(do not|don't|dont|never)\s+(share|disclose|give|tell|reveal|provide)\b[^.\n]{0,60}?\b(otp|pin|cvv|password|code|card)\b[^.\n]{0,30}"
    r"|\b(never|not)\s+(ask|asks|call|calls)\b[^.\n]{0,40}\b(otp|pin|cvv|password)\b[^.\n]{0,20}", re.I)


def _neutralize(text):
    return _WARNING.sub(lambda m: " " * len(m.group(0)), text)


def _norm(url):
    had = bool(re.match(r"^https?://", url, re.I))
    return (url if had else "http://" + url), had


def analyze_text(text, scan_urls=True):
    """Return findings (list of dicts) for a message, email or offer."""
    scan = _neutralize(text)
    findings = {}
    for sig in SIGNALS:
        ev, spans = [], []
        for pat in sig["patterns"]:
            for m in pat.finditer(scan):
                if len(ev) >= 3:
                    break
                ev.append(text[m.start():m.end()][:80])
                spans.append((m.start(), m.end()))
        if ev:
            findings[sig["id"]] = {k: sig[k] for k in ("id", "category", "weight", "tactic", "explanation")}
            findings[sig["id"]].update(evidence=ev, spans=spans, source="text")

    if scan_urls:
        for item in extract_urls(text):
            span = (item["start"], item["end"])
            link = findings.setdefault("contains_link", {
                "id": "contains_link", "category": "General", "weight": 6, "tactic": "Deception",
                "explanation": "Contains a link. Never tap links in unexpected messages; open the official app or site yourself.",
                "evidence": [], "spans": [], "source": "text"})
            link["evidence"].append(item["url"][:80])
            link["spans"].append(span)
            for uf in url_analyzer.analyze_url(*_norm(item["url"])):
                uf["spans"] = [span]
                if uf["id"] in findings:
                    findings[uf["id"]]["evidence"] += uf["evidence"]
                    findings[uf["id"]]["spans"] += uf["spans"]
                else:
                    findings[uf["id"]] = uf
    return list(findings.values())
