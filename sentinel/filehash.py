"""Hash files and verify them against expected digests."""

import hashlib
import hmac
import os

SUPPORTED = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512",
             "sha3_256", "sha3_512", "blake2b", "blake2s")

_CHUNK = 1024 * 1024


def hash_bytes(data, algorithm="sha256"):
    if algorithm not in SUPPORTED:
        raise ValueError("unsupported algorithm: %s" % algorithm)
    return hashlib.new(algorithm, data).hexdigest()


def hash_file(path, algorithm="sha256"):
    """Stream a file through the hash so large files do not fill memory."""
    if algorithm not in SUPPORTED:
        raise ValueError("unsupported algorithm: %s" % algorithm)
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path, expected, algorithm="sha256"):
    """Constant-time comparison against an expected hex digest."""
    actual = hash_file(path, algorithm)
    return hmac.compare_digest(actual.lower(), expected.strip().lower())


def hash_directory(root, algorithm="sha256"):
    """Map every file under root (relative path) to its digest."""
    results = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            results[os.path.relpath(full, root)] = hash_file(full, algorithm)
    return results
