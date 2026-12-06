"""Input cleaning, URL extraction and privacy redaction."""
import re

MAX_LEN = 5000

_TLDS = ("com|net|org|in|co|io|xyz|top|click|info|biz|live|online|site|shop|link|app|me|ly|gl|cc|"
         "tk|ml|ga|cf|gq|support|vip|work|club|icu|cyou|buzz|ru|cn|ws|rest|fun|store|tech")
URL_RE = re.compile(
    r"""(?<![@\w.-])((?:https?://|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:%s)\b(?:/[^\s<>"']*)?)""" % _TLDS,
    re.I,
)
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def clean_text(text):
    """Trim, strip control chars, cap length. Returns (text, was_truncated)."""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text or "").strip()
    return text[:MAX_LEN], len(text) > MAX_LEN


def extract_urls(text, limit=5):
    """Return [{'url','start','end'}] for links found in text."""
    found = []
    for m in URL_RE.finditer(text):
        url = m.group(1).rstrip(".,;:!?)]}'\"")
        found.append({"url": url, "start": m.start(1), "end": m.start(1) + len(url)})
        if len(found) >= limit:
            break
    return found


def normalize_url(raw):
    """Return (url_with_scheme, had_scheme). Never fetches anything."""
    raw = (raw or "").strip().strip("<>\"'")
    if not raw:
        raise ValueError("Please enter a URL.")
    if re.search(r"\s", raw):
        raise ValueError("A URL cannot contain spaces.")
    if raw.lower().startswith(("javascript:", "data:")):
        return raw, True
    if _SCHEME_RE.match(raw):
        return raw, True
    return "http://" + raw, False


_REDACTIONS = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    (re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), "[CARD]"),
    (re.compile(r"(?<!\d)\d{4}[ -]\d{4}[ -]\d{4}(?!\d)"), "[ID-NUMBER]"),
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE]"),
    (re.compile(r"(?<!\w)\+\d{1,3}[\s-]?\d[\d\s-]{6,13}\d"), "[PHONE]"),
    (re.compile(r"(?i)(otp|code|pin)([^0-9\n]{0,15})\d{4,8}"), r"\1\2[CODE]"),
]


def redact(text):
    """Mask personal data before anything is sent to an external AI service."""
    for pat, repl in _REDACTIONS:
        text = pat.sub(repl, text)
    return text
