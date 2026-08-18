"""
heuristics.py
Lightweight, dependency-free heuristics for spotting phishing-style URLs.
None of these checks are proof of malice on their own -- they contribute
points to a risk score which is combined with the other check modules.
"""

import re
from urllib.parse import urlparse

# Common shortener domains -- not malicious by themselves, but they hide
# the real destination, so we flag them as a mild risk signal.
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorte.st",
}

# TLDs that are disproportionately used in phishing/spam campaigns.
# This is a heuristic signal, not a blocklist -- plenty of legitimate
# sites use these TLDs too.
SUSPICIOUS_TLDS = {
    "zip", "review", "country", "kim", "cricket", "science", "work",
    "party", "gq", "men", "loan", "download", "xin", "top", "click",
}

# Keywords commonly used in phishing subdomains/paths to impersonate
# well-known brands or create urgency.
BRAND_BAIT_WORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "signin", "banking", "webscr", "password", "billing", "suspended",
]

IP_ADDRESS_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-fA-F:]+\]?$"
)


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    host = host.strip("[]")
    return bool(IP_ADDRESS_RE.match(host))


def analyze(url: str) -> dict:
    """
    Run heuristic checks on a URL.
    Returns a dict: {"score": int (points to deduct), "flags": [str, ...]}
    """
    flags = []
    score = 0

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()

    # 1. IP address instead of a domain name
    if _is_ip_host(host):
        flags.append("URL uses a raw IP address instead of a domain name")
        score += 25

    # 2. '@' symbol in the URL (classic redirect-trick)
    if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
        flags.append("URL contains an '@' symbol, which can hide the real destination")
        score += 30

    # 3. Excessive subdomains (e.g. paypal.com.verify.security-check.ru)
    if host:
        label_count = host.count(".")
        if label_count >= 4:
            flags.append(f"Unusually deep subdomain chain ({host})")
            score += 15

    # 4. Suspicious TLD
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"Top-level domain '.{tld}' is frequently abused for spam/phishing")
        score += 10

    # 5. URL shortener
    if host in SHORTENER_DOMAINS:
        flags.append("URL uses a link shortener, which hides the real destination")
        score += 10

    # 6. Very long URL (often used to obfuscate/pad phishing links)
    if len(url) > 120:
        flags.append("URL is unusually long")
        score += 8

    # 7. Brand-bait keywords combined with a non-standard domain
    hits = [w for w in BRAND_BAIT_WORDS if w in full]
    if hits:
        flags.append(
            "URL contains sensitive/urgency keywords (" + ", ".join(sorted(set(hits))) + ")"
        )
        score += 8 * min(len(hits), 3)

    # 8. Punycode / homoglyph domains (xn--)
    if "xn--" in host:
        flags.append("Domain uses punycode encoding (possible lookalike/homoglyph domain)")
        score += 20

    # 9. No HTTPS scheme
    if parsed.scheme != "https":
        flags.append("URL does not use HTTPS")
        score += 15

    # 10. Multiple hyphens in domain (common in spoofed brand domains)
    if host.count("-") >= 3:
        flags.append("Domain contains an unusually high number of hyphens")
        score += 8

    return {"score": min(score, 100), "flags": flags}
