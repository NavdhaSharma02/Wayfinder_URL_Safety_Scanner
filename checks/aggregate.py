"""
aggregate.py
Runs all individual check modules and combines their scores into a single
0-100 risk score and a human-readable verdict: safe / suspicious / unsafe.
"""

from . import heuristics, ssl_check, content_scan, blacklist_check

# Weights determine how much each category contributes to the final score.
WEIGHTS = {
    "blacklist": 0.40,
    "heuristics": 0.20,
    "ssl": 0.20,
    "content": 0.20,
}

VERDICT_THRESHOLDS = (
    (70, "unsafe"),
    (35, "suspicious"),
)


def _verdict_from_score(score: float) -> str:
    for threshold, label in VERDICT_THRESHOLDS:
        if score >= threshold:
            return label
    return "safe"


def run_full_scan(url: str, do_content_scan: bool = True) -> dict:
    """
    Orchestrates all checks and returns a single result dict:
    {
        "url": str,
        "risk_score": float,      # 0-100, higher = riskier
        "verdict": "safe"|"suspicious"|"unsafe",
        "categories": {
            "blacklist": {...}, "heuristics": {...},
            "ssl": {...}, "content": {...} | None
        }
    }
    """
    results = {
        "blacklist": blacklist_check.analyze(url),
        "heuristics": heuristics.analyze(url),
        "ssl": ssl_check.analyze(url),
    }

    if do_content_scan:
        results["content"] = content_scan.analyze(url)
    else:
        results["content"] = None

    # An instant blacklist hit overrides everything -- no amount of
    # "good" signals elsewhere should downgrade a confirmed threat match.
    if results["blacklist"]["score"] >= 100:
        risk_score = 100.0
    else:
        weighted_total = 0.0
        weight_used = 0.0
        for key, weight in WEIGHTS.items():
            cat = results.get(key)
            if cat is None:
                continue
            # An unconfigured/skipped blacklist check has no signal either
            # way -- it must not count as "clean" and dilute a genuinely
            # risky score. Drop its weight instead of scoring it as 0.
            if key == "blacklist" and not cat.get("details", {}).get("configured", True):
                continue
            weighted_total += cat["score"] * weight
            weight_used += weight
        risk_score = weighted_total / weight_used if weight_used else 0.0

    verdict = _verdict_from_score(risk_score)

    return {
        "url": url,
        "risk_score": round(risk_score, 1),
        "verdict": verdict,
        "categories": results,
    }
