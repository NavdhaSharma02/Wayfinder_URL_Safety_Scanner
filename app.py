"""
URL Safety Scanner -- Flask backend.

Users submit a URL. The server fetches/inspects it on their behalf
(instead of proxying live browser traffic through the app -- see README
for why) and returns a safety verdict built from four checks:
blacklist lookup, URL heuristics, SSL/TLS certificate inspection,
and optional page content scanning.
"""

import re
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request

from checks import aggregate, storage

app = Flask(__name__)
storage.init_db()

URL_RE = re.compile(r"^https?://", re.I)


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("URL cannot be empty")
    if not URL_RE.match(raw):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ValueError("Could not parse a valid hostname from the URL")
    return raw


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/history")
def history_page():
    return render_template("history.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url", "")
    do_content_scan = bool(payload.get("content_scan", True))

    try:
        url = normalize_url(raw_url)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    result = aggregate.run_full_scan(url, do_content_scan=do_content_scan)

    try:
        storage.save_scan(result)
    except Exception as e:  # logging failure shouldn't break the scan response
        app.logger.warning("Failed to save scan log: %s", e)

    return jsonify(result)


@app.route("/api/history")
def api_history():
    limit = request.args.get("limit", default=50, type=int)
    return jsonify(storage.get_history(limit=limit))


@app.route("/api/history/<int:scan_id>")
def api_history_detail(scan_id):
    detail = storage.get_scan_detail(scan_id)
    if not detail:
        return jsonify({"error": "Not found"}), 404
    return jsonify(detail)


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050, debug=False)
