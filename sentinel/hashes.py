"""Identify likely hash types from length, charset and known prefixes."""

import re

_HEX_LENGTHS = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b"],
}

_PREFIXES = [
    (r"^\$2[aby]\$\d{2}\$", "bcrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$6\$", "SHA-512 crypt (Unix)"),
    (r"^\$5\$", "SHA-256 crypt (Unix)"),
    (r"^\$1\$", "MD5 crypt (Unix)"),
    (r"^\$7\$", "scrypt (Unix)"),
    (r"^\$pbkdf2", "PBKDF2"),
    (r"^[a-f0-9]{32}:[a-f0-9]{32}$", "MD5 with salt (hash:salt)"),
    (r"^\{SSHA\}", "Salted SHA-1 (LDAP)"),
    (r"^\{SHA\}", "SHA-1 (LDAP)"),
]


def identify_hash(value):
    """Return a list of candidate hash type names, most likely first."""
    value = value.strip()
    if not value:
        return []
    for pattern, name in _PREFIXES:
        if re.search(pattern, value, re.IGNORECASE):
            return [name]
    if re.fullmatch(r"[a-fA-F0-9]+", value):
        candidates = list(_HEX_LENGTHS.get(len(value), []))
        if len(value) == 32 and value == value.upper():
            candidates.insert(0, "MD5 (uppercase hex)")
        return candidates
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) and len(value) % 4 == 0:
        # Base64 blobs of the right decoded size are often raw digests.
        decoded_len = len(value) // 4 * 3 - value.count("=")
        for hex_len, names in _HEX_LENGTHS.items():
            if decoded_len == hex_len // 2:
                return ["%s (base64)" % names[0]]
    return []
