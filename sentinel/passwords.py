"""Password strength assessment.

Estimates entropy from the character pool actually used and penalises
patterns that make passwords predictable: dictionary words, sequences,
repeats, keyboard walks and years.
"""

import math
import re

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "admin", "welcome", "monkey", "dragon", "football", "iloveyou",
    "sunshine", "master", "shadow", "superman", "trustno1", "password1",
    "12345678", "12345", "123123", "654321", "charlie", "aa123456",
    "donald", "freedom", "whatever", "qazwsx", "princess", "solo",
}

KEYBOARD_WALKS = ("qwerty", "asdf", "zxcv", "qazwsx", "1qaz", "1234", "abcd")


def _pool_size(password):
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    return pool


def _penalties(password):
    lowered = password.lower()
    penalties = []
    if lowered in COMMON_PASSWORDS:
        penalties.append(("common password", 40))
    for walk in KEYBOARD_WALKS:
        if walk in lowered:
            penalties.append(("keyboard walk / sequence", 12))
            break
    if re.search(r"(.)\1{2,}", password):
        penalties.append(("repeated characters", 8))
    if re.search(r"(19|20)\d{2}", password):
        penalties.append(("contains a year", 6))
    if re.fullmatch(r"[a-z]+", password) or re.fullmatch(r"[0-9]+", password):
        penalties.append(("single character class", 10))
    return penalties


def assess_password(password):
    """Return a dict with entropy estimate, score 0-4, label and feedback."""
    if not password:
        return {"entropy_bits": 0.0, "score": 0, "label": "empty",
                "feedback": ["Password is empty."]}
    pool = _pool_size(password)
    entropy = len(password) * math.log2(pool) if pool else 0.0
    feedback = []
    for reason, cost in _penalties(password):
        entropy = max(0.0, entropy - cost)
        feedback.append("Weakness: %s." % reason)
    if len(password) < 12:
        feedback.append("Use at least 12 characters; length beats complexity.")
    if not re.search(r"[^A-Za-z0-9]", password):
        feedback.append("Adding a symbol widens the character pool.")
    if entropy < 28:
        score, label = 0, "very weak"
    elif entropy < 40:
        score, label = 1, "weak"
    elif entropy < 60:
        score, label = 2, "fair"
    elif entropy < 80:
        score, label = 3, "strong"
    else:
        score, label = 4, "very strong"
    if not feedback:
        feedback.append("No obvious weaknesses found.")
    return {"entropy_bits": round(entropy, 1), "score": score,
            "label": label, "feedback": feedback}
