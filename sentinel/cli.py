"""Command line interface tying the sentinel tools together.

Design rules: plain text that reads well in a terminal and pipes
cleanly, aligned labels, no colour codes, and --json on every
subcommand for structured output. User errors get one clear line on
stderr, never a traceback.
"""

import argparse
import hmac
import json
import socket
import sys

from . import __version__
from . import filehash, hashes, ioc, jwt_tool, logs, passwords, portscan, urlcheck

PROG = "sentinel"


class Parser(argparse.ArgumentParser):
    """ArgumentParser with a shorter, friendlier error footer."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "%s: error: %s\nTry '%s --help' for usage.\n"
                  % (self.prog, message, self.prog))


def _fields(pairs):
    """Print (label, value) pairs with aligned labels."""
    width = max(len(label) for label, _ in pairs)
    for label, value in pairs:
        print("%-*s  %s" % (width, label, value))


def _table(headers, rows, right_align=()):
    """Print a simple aligned table. right_align holds column indexes."""
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(cells):
        parts = []
        for index, cell in enumerate(cells):
            if index in right_align:
                parts.append(cell.rjust(widths[index]))
            else:
                parts.append(cell.ljust(widths[index]))
        return "  ".join(parts).rstrip()

    print(render(headers))
    print(render(["-" * width for width in widths]))
    for row in rows:
        print(render(row))


def _bullets(items, empty="(none)"):
    if not items:
        print("  " + empty)
    for item in items:
        print("  - " + str(item))


def _emit_json(data):
    print(json.dumps(data, indent=2, default=str))


def _read_text(path):
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _subcommand(sub, name, help_text, description, examples):
    parser = sub.add_parser(
        name, help=help_text, description=description,
        epilog="examples:\n" + "\n".join("  " + line for line in examples),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true",
                        help="print structured JSON instead of text")
    return parser


def build_parser():
    parser = Parser(
        prog=PROG,
        description="sentinel - defensive security toolkit. "
                    "Stdlib only, works offline.",
        epilog="Run '%s <command> --help' for per-command examples. "
               "Every command accepts --json." % PROG)
    parser.add_argument("--version", action="version",
                        version="%s %s" % (PROG, __version__))
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = _subcommand(
        sub, "password", "check password strength",
        "Estimate password strength from entropy, penalising common "
        "passwords, keyboard walks, repeats and years. The password "
        "itself is never printed back.",
        ['sentinel password "correct horse battery staple"',
         'sentinel password "hunter2" --json'])
    p.add_argument("password", help="the password to assess")

    p = _subcommand(
        sub, "hash-id", "identify a hash type",
        "Guess what kind of hash a value is, from its length, charset "
        "and known prefixes (bcrypt, Argon2, Unix crypt, ...).",
        ["sentinel hash-id 5d41402abc4b2a76b9719d911017c592"])
    p.add_argument("value", help="the hash value to identify")

    p = _subcommand(
        sub, "file-hash", "hash a file, optionally verify a digest",
        "Hash a file (streamed, so large files are fine). With "
        "--expect, exit status is 1 when the digest does not match. "
        "Use - as the path to hash standard input.",
        ["sentinel file-hash report.pdf",
         "sentinel file-hash report.pdf --expect <sha256>",
         "cat report.pdf | sentinel file-hash -"])
    p.add_argument("path", help="file to hash, or - for stdin")
    p.add_argument("-a", "--algorithm", default="sha256",
                   choices=filehash.SUPPORTED,
                   help="hash algorithm (default: sha256)")
    p.add_argument("--expect", metavar="DIGEST",
                   help="expected hex digest; exit 1 on mismatch")

    p = _subcommand(
        sub, "ioc", "extract indicators of compromise from text",
        "Pull IPs, domains, URLs, emails and hashes out of a text "
        "file, including defanged indicators such as "
        "hxxp://bad[.]example[.]com. Use - to read from stdin.",
        ["sentinel ioc notes.txt", "sentinel ioc - < report.txt"])
    p.add_argument("path", help="text file to scan, or - for stdin")

    p = _subcommand(
        sub, "logs", "analyse an auth log for brute-force patterns",
        "Parse sshd/PAM/generic auth log lines, count failed logins "
        "and flag sources that look like brute force or password "
        "spraying. Use - to read from stdin.",
        ["sentinel logs /var/log/auth.log",
         "sentinel logs auth.log --threshold 10 --json"])
    p.add_argument("path", help="auth log file, or - for stdin")
    p.add_argument("--threshold", type=int, default=5, metavar="N",
                   help="failures from one IP that count as brute force "
                        "(default: 5)")

    p = _subcommand(
        sub, "jwt", "decode a JWT (signature NOT verified)",
        "Decode a JWT header and payload for inspection. The "
        "signature is NOT verified, so the claims must not be "
        "trusted for authorisation decisions.",
        ["sentinel jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."])
    p.add_argument("token", help="the JWT to decode")

    p = _subcommand(
        sub, "url", "analyse a URL for phishing indicators",
        "Heuristic phishing triage: IP hosts, punycode, '@' masking, "
        "bait words, shorteners. A triage aid, not a verdict.",
        ['sentinel url "http://185.220.1.1/login/verify"'])
    p.add_argument("url", help="the URL to analyse")

    p = _subcommand(
        sub, "scan", "scan ports on a host you own",
        "TCP connect scan. Only for systems you own or have explicit "
        "permission to test; --i-own-this is required.",
        ["sentinel scan 127.0.0.1 --i-own-this",
         "sentinel scan 192.168.1.10 --ports 22,80,443 --i-own-this"])
    p.add_argument("host", help="hostname or IP address to scan")
    p.add_argument("--ports", metavar="LIST",
                   help="comma-separated ports (default: common ports)")
    p.add_argument("--i-own-this", action="store_true",
                   help="confirm you own or may test the target")
    return parser


# --- per-command handlers; each returns an exit code -----------------------

def _cmd_password(args):
    result = passwords.assess_password(args.password)
    if args.json:
        _emit_json(result)
        return 0
    bar = "#" * (result["score"] * 2) + "-" * (8 - result["score"] * 2)
    _fields([
        ("strength", "%s  [%s]  %d/4" % (result["label"], bar, result["score"])),
        ("entropy", "%.1f bits (estimate)" % result["entropy_bits"]),
        ("length", "%d characters" % len(args.password)),
    ])
    print("feedback:")
    _bullets(result["feedback"])
    return 0


def _cmd_hash_id(args):
    candidates = hashes.identify_hash(args.value)
    if args.json:
        _emit_json({"value": args.value, "candidates": candidates})
        return 0
    _fields([("value", args.value),
             ("length", "%d characters" % len(args.value.strip()))])
    print("candidates (most likely first):")
    if candidates:
        for rank, name in enumerate(candidates, 1):
            print("  %d. %s" % (rank, name))
    else:
        print("  (none - not a recognised hash format)")
    return 0


def _cmd_file_hash(args):
    if args.path == "-":
        digest = filehash.hash_bytes(sys.stdin.buffer.read(), args.algorithm)
        shown_path = "<stdin>"
    else:
        digest = filehash.hash_file(args.path, args.algorithm)
        shown_path = args.path
    matched = None
    if args.expect:
        matched = hmac.compare_digest(digest.lower(),
                                      args.expect.strip().lower())
    if args.json:
        data = {"path": shown_path, "algorithm": args.algorithm,
                "digest": digest}
        if matched is not None:
            data["expected"] = args.expect.strip().lower()
            data["match"] = matched
        _emit_json(data)
    else:
        pairs = [("file", shown_path),
                 ("algorithm", args.algorithm),
                 ("digest", digest)]
        if matched is not None:
            pairs.append(("expected", args.expect.strip().lower()))
            pairs.append(("result", "match" if matched else "MISMATCH"))
        _fields(pairs)
    if matched is False:
        print("%s: digest does not match the expected value" % PROG,
              file=sys.stderr)
        return 1
    return 0


def _cmd_ioc(args):
    result = ioc.extract_iocs(_read_text(args.path))
    if args.json:
        _emit_json(result)
        return 0
    sections = [("ip addresses", result["ips"]),
                ("domains", result["domains"]),
                ("urls", result["urls"]),
                ("emails", result["emails"])]
    total = sum(len(items) for _name, items in sections)
    total += sum(len(items) for items in result["hashes"].values())
    if total == 0:
        print("no indicators found")
        return 0
    for name, items in sections:
        print("%s (%d):" % (name, len(items)))
        _bullets(items)
    hash_count = sum(len(items) for items in result["hashes"].values())
    print("hashes (%d):" % hash_count)
    if not result["hashes"]:
        print("  (none)")
    for kind in sorted(result["hashes"]):
        for digest in result["hashes"][kind]:
            print("  - %s  %s" % (kind, digest))
    return 0


def _cmd_logs(args):
    if args.threshold < 1:
        print("%s: error: --threshold must be at least 1" % PROG,
              file=sys.stderr)
        return 2
    result = logs.analyze_auth_log(_read_text(args.path).splitlines(),
                                   args.threshold)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("failed logins", result["total_failures"]),
             ("successful logins", result["total_successes"]),
             ("brute-force threshold",
              "%d failures from one IP" % args.threshold)])
    if result["top_source_ips"]:
        print("\ntop source IPs:")
        _table(["ip", "failures"], result["top_source_ips"],
               right_align=(1,))
    if result["top_targeted_users"]:
        print("\ntop targeted users:")
        _table(["user", "failures"], result["top_targeted_users"],
               right_align=(1,))
    print("\nbrute-force suspects (%d):" % len(result["brute_force_suspects"]))
    if not result["brute_force_suspects"]:
        print("  (none)")
    for suspect in result["brute_force_suspects"]:
        note = "  [password spraying]" if suspect["password_spraying"] else ""
        print("  - %s: %d failures, users tried: %s%s"
              % (suspect["ip"], suspect["failures"],
                 ", ".join(suspect["usernames_tried"]), note))
    if result["success_after_many_failures"]:
        print("\nwarning: successful login after many failures:")
        for entry in result["success_after_many_failures"]:
            print("  - %s from %s" % (entry["user"], entry["ip"]))
    return 0


def _cmd_jwt(args):
    result = jwt_tool.decode_jwt(args.token)
    if args.json:
        _emit_json(result)
        return 0
    print("header:")
    print(json.dumps(result["header"], indent=2, sort_keys=True))
    print("\npayload:")
    print(json.dumps(result["payload"], indent=2, sort_keys=True))
    print("\nsignature present: %s"
          % ("yes" if result["signature_present"] else "no"))
    print("warnings:")
    _bullets(result["warnings"])
    return 0


def _cmd_url(args):
    result = urlcheck.analyze_url(args.url)
    if args.json:
        _emit_json(result)
        return 0
    _fields([("url", result["url"]),
             ("host", result["host"] or "(none)"),
             ("score", "%d" % result["score"]),
             ("verdict", result["verdict"])])
    print("flags:")
    _bullets(result["flags"], empty="(none)")
    return 0


def _cmd_scan(args):
    if not args.i_own_this:
        print("%s: error: %s" % (PROG, portscan.SAFETY_WARNING),
              file=sys.stderr)
        print("Re-run with --i-own-this to confirm you may test %s."
              % args.host, file=sys.stderr)
        return 2
    ports = None
    if args.ports:
        try:
            ports = [int(part) for part in args.ports.split(",")
                     if part.strip()]
        except ValueError:
            print("%s: error: --ports must be comma-separated numbers, "
                  "got: %s" % (PROG, args.ports), file=sys.stderr)
            return 2
        if not ports:
            print("%s: error: --ports did not contain any port" % PROG,
                  file=sys.stderr)
            return 2
    targets = sorted(set(ports)) if ports else sorted(portscan.COMMON_PORTS)
    open_ports = portscan.scan_ports(args.host, ports)
    described = portscan.describe_ports(open_ports)
    if args.json:
        _emit_json({"host": args.host, "ports_scanned": len(targets),
                    "open": described})
        return 0
    _fields([("host", args.host),
             ("ports scanned", len(targets)),
             ("open", len(described))])
    if described:
        print()
        _table(["port", "service"],
               [(entry["port"], entry["service"]) for entry in described],
               right_align=(0,))
    else:
        print("no open ports found")
    return 0


_HANDLERS = {
    "password": _cmd_password,
    "hash-id": _cmd_hash_id,
    "file-hash": _cmd_file_hash,
    "ioc": _cmd_ioc,
    "logs": _cmd_logs,
    "jwt": _cmd_jwt,
    "url": _cmd_url,
    "scan": _cmd_scan,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return _HANDLERS[args.command](args)
    except FileNotFoundError as exc:
        print("%s: error: no such file: %s" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except IsADirectoryError as exc:
        print("%s: error: %s is a directory" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except PermissionError as exc:
        print("%s: error: permission denied: %s" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except socket.gaierror:
        print("%s: error: could not resolve host: %s"
              % (PROG, getattr(args, "host", "")), file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print("%s: error: %s" % (PROG, exc), file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
