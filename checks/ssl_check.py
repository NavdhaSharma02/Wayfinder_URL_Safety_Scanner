"""
ssl_check.py
Connects to the target host on port 443, retrieves the live certificate,
and evaluates it for validity, expiry, and hostname match.
"""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"


def analyze(url: str, timeout: float = 6.0) -> dict:
    """
    Returns a dict:
    {
        "score": int (points to deduct),
        "flags": [str, ...],
        "details": {...}   # raw-ish info for display
    }
    """
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 443
    flags = []
    score = 0
    details = {"checked": False}

    if not host:
        return {"score": 20, "flags": ["Could not parse hostname from URL"], "details": details}

    if parsed.scheme != "https":
        flags.append("Site is not served over HTTPS -- no certificate to evaluate")
        return {"score": 20, "flags": flags, "details": details}

    context = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
    except ssl.SSLCertVerificationError as e:
        flags.append(f"Certificate verification failed: {e.verify_message}")
        score += 40
        details["checked"] = True
        details["error"] = str(e)
        return {"score": score, "flags": flags, "details": details}
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        flags.append(f"Could not establish a secure connection: {e}")
        score += 25
        details["checked"] = False
        details["error"] = str(e)
        return {"score": score, "flags": flags, "details": details}

    details["checked"] = True
    details["subject"] = dict(x[0] for x in cert.get("subject", []))
    details["issuer"] = dict(x[0] for x in cert.get("issuer", []))
    details["cipher"] = cipher[0] if cipher else "unknown"

    # Expiry check
    not_after_str = cert.get("notAfter")
    if not_after_str:
        try:
            not_after = datetime.strptime(not_after_str, CERT_DATE_FMT).replace(tzinfo=timezone.utc)
            days_left = (not_after - datetime.now(timezone.utc)).days
            details["expires"] = not_after.isoformat()
            details["days_until_expiry"] = days_left

            if days_left < 0:
                flags.append("Certificate is EXPIRED")
                score += 40
            elif days_left < 7:
                flags.append(f"Certificate expires very soon ({days_left} days)")
                score += 20
            elif days_left < 30:
                flags.append(f"Certificate expires soon ({days_left} days)")
                score += 8
        except ValueError:
            flags.append("Could not parse certificate expiry date")
            score += 5

    # Self-signed heuristic: issuer == subject
    if details.get("subject") and details.get("issuer"):
        if details["subject"].get("commonName") == details["issuer"].get("commonName"):
            flags.append("Certificate appears to be self-signed")
            score += 25

    # Weak/legacy cipher heuristic
    weak_markers = ("RC4", "3DES", "MD5", "NULL", "EXPORT")
    if details.get("cipher") and any(m in details["cipher"] for m in weak_markers):
        flags.append(f"Weak/legacy cipher suite in use: {details['cipher']}")
        score += 15

    if not flags:
        flags.append("Certificate is valid and properly configured")

    return {"score": min(score, 100), "flags": flags, "details": details}
