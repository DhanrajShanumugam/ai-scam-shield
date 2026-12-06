"""Static URL analysis. The URL is NEVER opened or fetched."""
import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

from utils.validators import normalize_url

# suffix_list_urls=() -> use the bundled snapshot, no network calls (safe on Streamlit Cloud)
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

BRANDS = {
    "paypal": {"paypal.com"}, "amazon": {"amazon.com", "amazon.in", "amzn.in", "amzn.to"},
    "flipkart": {"flipkart.com"}, "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"}, "google": {"google.com", "google.co.in", "goo.gl"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"}, "icloud": {"icloud.com", "apple.com"},
    "netflix": {"netflix.com"}, "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"}, "whatsapp": {"whatsapp.com", "wa.me"},
    "linkedin": {"linkedin.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "sbilife.co.in"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfclife.com"}, "hdfcbank": {"hdfcbank.com"},
    "icici": {"icicibank.com", "icicilombard.com", "iciciprulife.com"}, "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"}, "kotak": {"kotak.com"}, "pnb": {"pnbindia.in"},
    "uidai": {"uidai.gov.in"}, "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "irctc": {"irctc.co.in"}, "fedex": {"fedex.com"}, "dhl": {"dhl.com"},
    "indiapost": {"indiapost.gov.in"}, "bluedart": {"bluedart.com"},
}
RISKY_TLDS = {"top", "xyz", "click", "icu", "cyou", "buzz", "rest", "fun", "tk", "ml", "ga", "cf", "gq",
              "work", "support", "vip", "live", "link", "club", "ws", "cc", "online", "site", "shop", "store"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
              "ow.ly", "tiny.cc", "rebrand.ly", "bl.ink", "s.id", "t.ly"}
LURE_WORDS = {"login", "signin", "verify", "secure", "update", "account", "kyc", "wallet", "confirm",
              "bank", "bonus", "reward", "free", "claim", "gift", "refund", "unlock", "suspend"}
BAD_EXT = (".apk", ".exe", ".scr", ".bat", ".msi", ".zip", ".rar", ".jar")


def _f(id_, weight, explanation, evidence, category="Phishing", tactic="Deception"):
    return {"id": id_, "category": category, "weight": weight, "tactic": tactic,
            "explanation": explanation, "evidence": [evidence], "spans": [], "source": "url"}


def _leet(s):
    for a, b in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")):
        s = s.replace(a, b)
    return s


def _edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def analyze_url(url, had_scheme=True):
    """Return a list of findings for one URL (pure string analysis)."""
    out = []
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return [_f("malformed_url", 20, "The link is malformed, which is unusual for genuine links.", url)]
    scheme = parts.scheme.lower()
    path = (parts.path or "") + ("?" + parts.query if parts.query else "")

    if scheme not in ("http", "https"):
        return [_f("odd_scheme", 35, f"The link uses the unusual '{scheme}:' scheme instead of a normal web address.", url[:60])]
    if not host:
        return [_f("malformed_url", 20, "No valid website address could be found in this link.", url[:60])]

    if scheme == "http" and had_scheme:
        out.append(_f("no_https", 8, "The link is not encrypted (HTTP, not HTTPS). Many scam pages skip HTTPS.", url[:60]))
    if "@" in (parts.netloc or ""):
        out.append(_f("at_symbol", 25, "The '@' trick hides the real destination: everything before it is ignored by the browser.", url[:60]))
    try:
        ipaddress.ip_address(host)
        out.append(_f("ip_host", 40, "The link points to a raw IP address instead of a named website. Genuine services rarely do this.", host))
        lures = sorted(set(re.split(r"[^a-z0-9]+", path.lower()[:200])) & LURE_WORDS)
        if len(lures) >= 2:
            out.append(_f("lure_words", 10, "The address uses login/bank words (" + ", ".join(lures) + ") typical of credential-stealing pages.", ", ".join(lures)))
        return out
    except ValueError:
        pass
    if "xn--" in host:
        out.append(_f("punycode", 25, "The domain uses punycode (xn--), often used for lookalike characters that imitate real brands.", host))

    ext = _EXTRACT(host)
    reg, label, suffix = ext.registered_domain, ext.domain.lower(), ext.suffix.lower()
    sub_parts = [p for p in ext.subdomain.split(".") if p]

    if reg in SHORTENERS:
        out.append(_f("shortener", 15, "A link shortener hides the real destination, so you cannot judge it before clicking.", reg, "General"))
    if suffix.split(".")[-1] in RISKY_TLDS:
        out.append(_f("risky_tld", 15, f"The '.{suffix}' ending is cheap and heavily abused in scam campaigns.", host, "General"))
    if len(sub_parts) >= 3:
        out.append(_f("many_subdomains", 12, "An unusually long chain of subdomains is a common way to bury the real domain.", host))
    if label.count("-") >= 2:
        out.append(_f("hyphens", 12, "Several hyphens in the domain name are typical of made-up scam domains.", host))
    if sum(c.isdigit() for c in label) >= 4:
        out.append(_f("digits", 8, "The domain contains many digits, which genuine brands rarely use.", host))
    if len(url) > 100:
        out.append(_f("long_url", 8, "The link is very long, which can hide the suspicious part.", url[:60] + "..."))
    if path.lower().split("?")[0].endswith(BAD_EXT):
        out.append(_f("risky_download", 30, "The link downloads an installable file (such as an APK). Install apps only from official stores.", path[:60]))

    # --- brand impersonation ---
    flagged = None
    norm = _leet(label)
    if norm in BRANDS and norm != label and reg not in BRANDS[norm]:
        flagged = norm
        out.append(_f("lookalike", 35, f"The domain '{label}' imitates '{norm}' using look-alike characters.", reg, "Impersonation"))
    else:
        for b, legit in BRANDS.items():
            if len(b) >= 5 and reg not in legit and 0 < _edit_distance(label, b) <= 1:
                flagged = b
                out.append(_f("typosquat", 30, f"The domain '{label}' is one character away from '{b}', a typical typo-squat.", reg, "Impersonation"))
                break
    if not flagged:
        host_tokens = set(re.split(r"[^a-z0-9]+", host))
        for tok in host_tokens:
            if tok != _leet(tok) and _leet(tok) in BRANDS and reg not in BRANDS[_leet(tok)]:
                flagged = _leet(tok)
                out.append(_f("lookalike", 35, f"'{tok}' imitates '{flagged}' using look-alike characters.", host, "Impersonation"))
                break
        for b, legit in ([] if flagged else BRANDS.items()):
            if b in host_tokens and reg not in legit:
                flagged = b
                out.append(_f("brand_misuse", 30, f"The name '{b}' appears in the address, but the real domain is '{reg}', which does not belong to it.", host, "Impersonation"))
                break
    if not flagged:
        path_tokens = set(re.split(r"[^a-z0-9]+", path.lower()[:100]))
        for b, legit in BRANDS.items():
            if b in path_tokens and reg not in legit:
                out.append(_f("brand_in_path", 8, f"'{b}' appears in the path of an unrelated website ({reg}).", path[:60], "Impersonation"))
                break

    tokens = set(re.split(r"[^a-z0-9]+", (host + " " + path.lower())[:200]))
    lures = sorted(tokens & LURE_WORDS)
    if len(lures) >= 2:
        out.append(_f("lure_words", 10, "The address uses urgency/login words (" + ", ".join(lures) + ") typical of credential-stealing pages.", ", ".join(lures)))
    return out


def analyze_url_input(raw):
    """Entry point for the URL tab. Raises ValueError on bad input."""
    url, had = normalize_url(raw)
    return analyze_url(url, had)
