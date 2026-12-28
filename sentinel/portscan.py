"""Simple TCP connect port scanner.

Only scan systems you own or have written permission to test.
Scanning third-party systems can be illegal and will get your IP
flagged by every IDS on the path.
"""

import socket
from concurrent.futures import ThreadPoolExecutor

SAFETY_WARNING = (
    "Only scan systems you own or have explicit permission to test.")

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}


def _check_port(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def scan_ports(host, ports=None, timeout=0.5, workers=50):
    """Return a sorted list of open ports on host.

    Resolves the hostname first so DNS failures raise immediately
    instead of looking like "all ports closed".
    """
    ip = socket.gethostbyname(host)
    targets = sorted(COMMON_PORTS) if ports is None else sorted(set(ports))
    for port in targets:
        if not 1 <= port <= 65535:
            raise ValueError("port out of range: %s" % port)
    open_ports = []
    with ThreadPoolExecutor(max_workers=min(workers, len(targets) or 1)) as pool:
        results = pool.map(lambda p: (p, _check_port(ip, p, timeout)), targets)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def describe_ports(open_ports):
    return [{"port": p, "service": COMMON_PORTS.get(p, "unknown")}
            for p in open_ports]
