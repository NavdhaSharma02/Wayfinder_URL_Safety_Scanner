# Wayfinder_URL_Safety_Scanner

Wayfinder is a web app that checks whether a URL is safe to visit before you click through. Paste in a link and it runs four independent checks — threat-list lookup, SSL/TLS certificate inspection, URL structure heuristics, and optional page content scanning — then combines them into a single risk score and a plain-language verdict: Safe, Suspicious, or Unsafe.

Every scan is logged with a timestamp so you can review scan history later.

Why this isn't a traffic proxy

The original brief for this kind of project usually asks for a full HTTP(S) proxy that routes a user's live browsing traffic through the server. I deliberately scoped this down to a request-time URL/content scanner instead, for a few reasons worth stating explicitly (this is the kind of tradeoff worth knowing how to explain in an interview):

Security surface. A public service that will fetch any URL a user gives it is an SSRF (server-side request forgery) risk — someone could point it at internal/private IP ranges, cloud metadata endpoints, etc. A scanner that fetches a page once, server-side, for inspection is much easier to sandbox and rate-limit than a transparent proxy relaying a user's full browsing session.
TLS interception is its own project. A real MITM-style proxy needs to generate and install a trusted root certificate on the client, terminate and re-establish TLS for every request, and handle certificate pinning failures gracefully. That's a substantial, security-sensitive undertaking on its own — bolting it onto a scanning tool would make both halves worse.
The user value is the same either way. What actually matters to the end user is "is this link safe?", answered before they navigate. A scan-and-report model delivers that without the operational and abuse risks of running an open relay.
How it works
You submit a URL through the web UI (or POST /api/scan).
The backend normalizes and validates the URL, then runs four checks:
Threat list lookup — optional integration with the Google Safe Browsing API. If no API key is configured, this check is skipped and excluded from scoring (rather than silently counted as "clean").
SSL/TLS certificate check — connects to the host on port 443, pulls the live certificate, and flags expired, soon-to-expire, self-signed, or weak-cipher certificates.
URL structure heuristics — flags patterns common in phishing links: raw IP hosts, @ tricks, excessive subdomains, punycode domains, brand-bait keywords (login, verify, secure...), suspicious TLDs, and non-HTTPS links.
Page content scan (optional, on by default) — fetches the page server-side and statically inspects the HTML/JS for obfuscated scripts, hidden iframes, forced redirects, and login forms that submit credentials to a different domain than the page itself.
The four scores are combined into a single weighted risk score (0–100) and mapped to a verdict:
0–34 → Safe
35–69 → Suspicious
70–100 → Unsafe
A confirmed threat-list match always forces Unsafe (100), regardless of the other signals.
The scan (URL, verdict, score, and per-check detail) is saved to a local SQLite database and shown on the History page.
Tech stack
Backend: Python 3, Flask
HTTP client / SSL: requests, Python's built-in ssl and socket
Storage: SQLite (no external DB required)
Frontend: Server-rendered HTML + vanilla JS/CSS (no build step)
Optional integration: Google Safe Browsing API v4
Deployment: Gunicorn (WSGI server) — works on Render, Railway, Fly.io, Heroku, or any standard Python host
Project structure
url-safety-scanner/
├── app.py                  # Flask routes and request handling
├── checks/
│   ├── aggregate.py        # Combines all checks into one risk score/verdict
│   ├── blacklist_check.py  # Google Safe Browsing integration (optional)
│   ├── ssl_check.py        # SSL/TLS certificate inspection
│   ├── heuristics.py       # URL structure / phishing pattern checks
│   ├── content_scan.py     # Page content scanning
│   └── storage.py          # SQLite logging + history retrieval
├── templates/
│   ├── index.html          # Scan page
│   └── history.html        # Scan history / audit log page
├── static/
│   ├── style.css
│   ├── script.js            # Scan page logic
│   └── history.js           # History page logic
├── requirements.txt
├── Procfile                 # For Heroku/Render-style deployment
└── .env.example
Setup instructions
1. Clone and install
bash
git clone https://github.com/<your-username>/url-safety-scanner.git
cd url-safety-scanner
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
2. (Optional) configure Google Safe Browsing
bash
cp .env.example .env
# Add your key to .env:
# GOOGLE_SAFE_BROWSING_API_KEY=your_key_here

Get a free key at developers.google.com/safe-browsing/v4/get-started. Without a key, the app runs fine — that check is simply skipped and excluded from scoring.

3. Run locally
bash
python3 app.py

Visit http://localhost:5050.

4. Run in production
bash
gunicorn app:app
Deploying it publicly

Any host that runs a standard Python/WSGI app works. For example, on Render or Railway:

Push this repo to GitHub.
Create a new Web Service, point it at the repo.
Build command: pip install -r requirements.txt
Start command: gunicorn app:app
(Optional) add GOOGLE_SAFE_BROWSING_API_KEY as an environment variable.

SQLite is file-based, so on hosts with an ephemeral filesystem (e.g. most free tiers) the scan history will reset on redeploy. For persistent history in production, swap checks/storage.py for a hosted database (Postgres, etc.) — the storage module is small and isolated specifically so this is a contained change.

API reference
Method	Endpoint	Description
POST	/api/scan	Run a scan. Body: {"url": "...", "content_scan": true}
GET	/api/history?limit=50	List recent scans
GET	/api/history/<id>	Full detail for one scan
GET	/healthz	Health check
Known limitations
The content scanner is static (no JavaScript execution), so it can't catch threats that only appear after client-side rendering.
Heuristics are signals, not proof — a low score doesn't guarantee safety, and a flagged site isn't necessarily malicious. Treat the verdict as guidance, not a final judgment.
The Google Safe Browsing integration is optional and requires your own free API key; without it, threat-list coverage is limited to the heuristic and certificate checks.
Disclaimer

This tool is a decision-support aid, not a guarantee of safety. Always use your own judgment, especially before entering credentials or payment information on any site.