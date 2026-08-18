# Wayfinder — URL Safety Scanner

**Live demo:** [wayfinder-url-safety-scanner.onrender.com](https://wayfinder-url-safety-scanner.onrender.com/)

> Hosted on Render's free tier — the app spins down after 15 minutes of
> inactivity, so the first load after a quiet period can take up to a
> minute to wake back up. Subsequent requests are fast.

Wayfinder is a web app that checks whether a URL is safe to visit **before**
you click through. Paste in a link and it runs four independent checks —
threat-list lookup, SSL/TLS certificate inspection, URL structure heuristics,
and optional page content scanning — then combines them into a single
risk score and a plain-language verdict: **Safe**, **Suspicious**, or **Unsafe**.

Every scan is logged with a timestamp so you can review scan history later.

## Why this isn't a traffic proxy

The original brief for this kind of project usually asks for a full HTTP(S)
*proxy* that routes a user's live browsing traffic through the server. I
deliberately scoped this down to a **request-time URL/content scanner**
instead, for a few reasons worth stating explicitly (this is the kind of
tradeoff worth knowing how to explain in an interview):

- **Security surface.** A public service that will fetch *any* URL a user
  gives it is an SSRF (server-side request forgery) risk — someone could
  point it at internal/private IP ranges, cloud metadata endpoints, etc.
  A scanner that fetches a page once, server-side, for inspection is much
  easier to sandbox and rate-limit than a transparent proxy relaying a
  user's full browsing session.
- **TLS interception is its own project.** A real MITM-style proxy needs to
  generate and install a trusted root certificate on the client, terminate
  and re-establish TLS for every request, and handle certificate pinning
  failures gracefully. That's a substantial, security-sensitive undertaking
  on its own — bolting it onto a scanning tool would make both halves worse.
- **The user value is the same either way.** What actually matters to the
  end user is "is this link safe?", answered *before* they navigate. A
  scan-and-report model delivers that without the operational and abuse