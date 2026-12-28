"""Analyse authentication logs for failed logins and brute-force patterns.

Understands common sshd / PAM / generic "failed login" line shapes.
"""

import re
from collections import Counter

_PATTERNS = [
    # sshd: Failed password for invalid user admin from 1.2.3.4 port 22
    re.compile(r"Failed (?:password|publickey) for (?:invalid user )?"
               r"(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"),
    # PAM: authentication failure; ... rhost=1.2.3.4 user=admin
    re.compile(r"authentication failure.*rhost=(?P<ip>\S+).*user=(?P<user>\S+)"),
    # Generic: failed login user=admin ip=1.2.3.4 (either order)
    re.compile(r"failed login.*user=(?P<user>\S+).*ip=(?P<ip>\d+\.\d+\.\d+\.\d+)",
               re.IGNORECASE),
    re.compile(r"failed login.*ip=(?P<ip>\d+\.\d+\.\d+\.\d+).*user=(?P<user>\S+)",
               re.IGNORECASE),
]

_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)")


def parse_auth_log(lines):
    """Return (failures, successes); each is a list of (user, ip) tuples."""
    failures, successes = [], []
    for line in lines:
        accepted = _ACCEPTED.search(line)
        if accepted:
            successes.append((accepted.group("user"), accepted.group("ip")))
            continue
        for pattern in _PATTERNS:
            match = pattern.search(line)
            if match:
                failures.append((match.group("user"), match.group("ip")))
                break
    return failures, successes


def analyze_auth_log(lines, brute_force_threshold=5):
    """Summarise failures, top offenders and suspected brute-force sources."""
    failures, successes = parse_auth_log(lines)
    by_ip = Counter(ip for _user, ip in failures)
    by_user = Counter(user for user, _ip in failures)
    users_per_ip = {}
    for user, ip in failures:
        users_per_ip.setdefault(ip, set()).add(user)
    suspects = [
        {"ip": ip, "failures": count,
         "usernames_tried": sorted(users_per_ip[ip]),
         "password_spraying": len(users_per_ip[ip]) >= 3}
        for ip, count in by_ip.most_common()
        if count >= brute_force_threshold
    ]
    success_after_failures = [
        {"user": user, "ip": ip}
        for user, ip in successes
        if by_ip.get(ip, 0) >= brute_force_threshold
    ]
    return {
        "total_failures": len(failures),
        "total_successes": len(successes),
        "top_source_ips": by_ip.most_common(10),
        "top_targeted_users": by_user.most_common(10),
        "brute_force_suspects": suspects,
        "success_after_many_failures": success_after_failures,
    }
