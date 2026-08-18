"""
blacklist_check.py
Optional integration with Google Safe Browsing's Lookup API.
If GOOGLE_SAFE_BROWSING_API_KEY is not set, this check is skipped
gracefully and reports itself as "not configured" rather than failing.

Get a free key at: https://developers.google.com/safe-browsing/v4/get-started
"""

import os
import requests

API_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def analyze(url: str, timeout: float = 6.0) -> dict:
    flags = []
    score = 0
    details = {"configured": bool(API_KEY), "matches": []}

    if not API_KEY:
        flags.append("Google Safe Browsing check skipped (no API key configured)")
        return {"score": 0, "flags": flags, "details": details}

    payload = {
        "client": {"clientId": "url-safety-scanner", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        resp = requests.post(
            API_URL, params={"key": API_KEY}, json=payload, timeout=timeout
        )
        resp.raise_for_status()
        data = resp.json()
        matches = data.get("matches", [])
        details["matches"] = matches

        if matches:
            threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
            flags.append(
                "Google Safe Browsing flagged this URL for: " + ", ".join(threat_types)
            )
            score = 100  # a confirmed blacklist hit is treated as an instant-fail signal
        else:
            flags.append("Not found on Google Safe Browsing's threat lists")

    except requests.exceptions.RequestException as e:
        flags.append(f"Google Safe Browsing check failed: {e}")
        score = 0  # don't penalize the site for our own API failure

    return {"score": score, "flags": flags, "details": details}
