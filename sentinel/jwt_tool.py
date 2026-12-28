"""Decode JSON Web Tokens for inspection.

WARNING: this does NOT verify the signature. Anyone can forge the
payload of a token; never trust decoded claims for authorisation
decisions without proper verification against the issuer's key.
"""

import base64
import json
import time


def _b64url_decode(segment):
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt(token):
    """Split and decode a JWT. Raises ValueError on malformed input."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has three dot-separated parts, got %d" % len(parts))
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("could not decode JWT segments: %s" % exc) from exc
    warnings = ["Signature NOT verified - do not trust these claims."]
    if header.get("alg", "").lower() == "none":
        warnings.append("alg=none: token is unsigned, a classic forgery vector.")
    now = int(time.time())
    if isinstance(payload.get("exp"), (int, float)) and payload["exp"] < now:
        warnings.append("Token is expired.")
    if isinstance(payload.get("nbf"), (int, float)) and payload["nbf"] > now:
        warnings.append("Token is not valid yet (nbf in the future).")
    return {
        "header": header,
        "payload": payload,
        "signature_present": bool(parts[2]),
        "warnings": warnings,
    }
