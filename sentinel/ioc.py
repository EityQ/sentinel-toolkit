"""Extract indicators of compromise (IOCs) from free text.

Handles defanged indicators (hxxp, [.], (dot)) by refanging first, and
validates IP addresses instead of trusting the regex alone.
"""

import ipaddress
import re

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|biz|ru|cn|su|top|xyz|"
    r"online|site|club|live|pro|me|co|uk|de|ro|eu|gov|edu)\b", re.IGNORECASE)
_HASH = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|"
                   r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{128}\b")


def refang(text):
    """Turn defanged text back into live indicators."""
    text = re.sub(r"hxxps?", lambda m: m.group(0).replace("xx", "tt"),
                  text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".").replace("(.)", ".")
    text = re.sub(r"\[\s*dot\s*\]|\(\s*dot\s*\)", ".", text, flags=re.IGNORECASE)
    text = text.replace("[@]", "@").replace("(@)", "@")
    text = re.sub(r"\s+dot\s+", ".", text, flags=re.IGNORECASE)
    return text


def defang(text):
    """Make indicators safe to share in reports."""
    text = re.sub(r"https?", lambda m: m.group(0).replace("tt", "xx"),
                  text, flags=re.IGNORECASE)
    return text.replace(".", "[.]").replace("@", "[@]")


def _valid_ips(candidates):
    valid = []
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        valid.append(candidate)
    return valid


def extract_iocs(text):
    """Return dict of unique, sorted IOC lists found in text."""
    text = refang(text)
    urls = _URL.findall(text)
    emails = _EMAIL.findall(text)
    ips = _valid_ips(_IPV4.findall(text))
    # Domains inside URLs/emails are already covered; keep the rest too,
    # they are still useful indicators on their own.
    domains = [d.lower() for d in _DOMAIN.findall(text)]
    hashes = [h.lower() for h in _HASH.findall(text)]
    by_length = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
    grouped_hashes = {}
    for digest in sorted(set(hashes)):
        grouped_hashes.setdefault(by_length[len(digest)], []).append(digest)
    return {
        "ips": sorted(set(ips)),
        "domains": sorted(set(domains)),
        "urls": sorted(set(urls)),
        "emails": sorted(set(e.lower() for e in emails)),
        "hashes": grouped_hashes,
    }
