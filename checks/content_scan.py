"""
content_scan.py
Fetches the target page (server-side, on behalf of the user) and looks for
patterns commonly associated with phishing / credential harvesting / malware
delivery. This is a lightweight static scan -- it does not execute
JavaScript, so it cannot catch everything, but it catches a useful subset
of low-effort attacks.
"""

import re
import requests
from urllib.parse import urlparse

USER_AGENT = "URLSafetyScanner/1.0 (+content-safety-check)"
MAX_BYTES = 500_000  # cap how much of the page body we download/inspect

SUSPICIOUS_JS_PATTERNS = [
    (re.compile(r"document\.write\s*\(\s*unescape", re.I), "obfuscated document.write/unescape payload"),
    (re.compile(r"eval\s*\(\s*atob", re.I), "eval() of base64-decoded code"),
    (re.compile(r"fromCharCode\s*\(", re.I), "character-code obfuscated script"),
    (re.compile(r"<iframe[^>]+style=[\"']?[^\"'>]*display:\s*none", re.I), "hidden iframe"),
    (re.compile(r"<iframe[^>]+(width|height)=[\"']?0", re.I), "zero-sized iframe"),
    (re.compile(r"window\.location\.replace\(", re.I), "forced client-side redirect"),
    (re.compile(r"navigator\.clipboard\.writeText", re.I), "clipboard write (used in clipboard-hijack scams)"),
]


def _domain(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def analyze(url: str, timeout: float = 8.0) -> dict:
    """
    Returns:
    {
        "score": int, "flags": [str,...],
        "details": {"fetched": bool, "status_code": int|None, "final_url": str|None}
    }
    """
    flags = []
    score = 0
    details = {"fetched": False, "status_code": None, "final_url": None}

    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            stream=True,
            allow_redirects=True,
        )
        raw = resp.raw.read(MAX_BYTES, decode_content=True)
        body = raw.decode(resp.encoding or "utf-8", errors="ignore")
        details["fetched"] = True
        details["status_code"] = resp.status_code
        details["final_url"] = resp.url

        # Redirect chain crosses to a different domain than requested
        if _domain(resp.url) and _domain(resp.url) != _domain(url):
            flags.append(f"Page redirected to a different domain: {_domain(resp.url)}")
            score += 15

    except requests.exceptions.SSLError as e:
        flags.append(f"SSL error while fetching content: {e}")
        return {"score": 30, "flags": flags, "details": details}
    except requests.exceptions.RequestException as e:
        flags.append(f"Could not fetch page content: {e}")
        return {"score": 10, "flags": flags, "details": details}

    # Pattern-based script/behavior checks
    for pattern, description in SUSPICIOUS_JS_PATTERNS:
        if pattern.search(body):
            flags.append(f"Suspicious behavior detected: {description}")
            score += 15

    # Password field posting to a different domain than the page itself
    form_actions = re.findall(r"<form[^>]+action=[\"']([^\"']+)[\"']", body, re.I)
    has_password_field = re.search(r"<input[^>]+type=[\"']password[\"']", body, re.I)
    if has_password_field and form_actions:
        page_domain = _domain(details["final_url"] or url)
        for action in form_actions:
            action_domain = _domain(action)
            if action_domain and action_domain != page_domain:
                flags.append(f"Login form submits credentials to a third-party domain: {action_domain}")
                score += 30
                break

    # Excessive hidden inputs (sometimes used for fingerprinting/exfil)
    hidden_inputs = len(re.findall(r"<input[^>]+type=[\"']hidden[\"']", body, re.I))
    if hidden_inputs > 15:
        flags.append(f"Unusually high number of hidden form fields ({hidden_inputs})")
        score += 5

    # Favicon / branding mismatch is out of scope for a static scan --
    # noted here as a known limitation, not implemented.

    if not flags:
        flags.append("No suspicious page content patterns detected")

    return {"score": min(score, 100), "flags": flags, "details": details}
