"""Heuristic analysis of URLs for phishing indicators.

This is a triage aid, not a verdict: a clean score does not prove a
URL is safe, and a flagged one is not automatically malicious.
"""

import ipaddress
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
              "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}

BAIT_WORDS = ("login", "verify", "secure", "account", "update", "confirm",
              "banking", "wallet", "free", "bonus", "prize", "urgent",
              "suspended", "password", "signin", "authenticate")


def analyze_url(url):
    """Return score (higher = more suspicious), flags and parsed parts."""
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    flags = []
    score = 0

    def flag(points, message):
        nonlocal score
        score += points
        flags.append(message)

    if parsed.scheme == "http":
        flag(1, "Plain HTTP, no TLS.")
    if host in SHORTENERS:
        flag(2, "URL shortener hides the real destination.")
    try:
        ipaddress.ip_address(host)
        flag(3, "Host is a raw IP address instead of a domain.")
    except ValueError:
        pass
    if "xn--" in host:
        flag(3, "Punycode domain - possible homograph impersonation.")
    if "@" in parsed.netloc:
        flag(3, "Credentials in URL ('@') can mask the real host.")
    labels = host.split(".") if host else []
    if len(labels) > 4:
        flag(2, "Unusually many subdomains.")
    if host.count("-") >= 3:
        flag(1, "Many hyphens in the domain.")
    if re.search(r"\d{4,}", host):
        flag(1, "Long digit run in the domain.")
    path_and_query = (parsed.path + "?" + parsed.query).lower()
    bait = [w for w in BAIT_WORDS if w in host or w in path_and_query]
    if bait:
        flag(min(len(bait), 3), "Bait words present: %s." % ", ".join(bait[:5]))
    if len(candidate) > 120:
        flag(1, "Very long URL.")
    if parsed.port and parsed.port not in (80, 443):
        flag(1, "Non-standard port %d." % parsed.port)
    if score == 0:
        verdict = "no obvious red flags"
    elif score <= 2:
        verdict = "slightly suspicious"
    elif score <= 5:
        verdict = "suspicious"
    else:
        verdict = "highly suspicious"
    return {"url": url, "host": host, "score": score,
            "verdict": verdict, "flags": flags}
