<div align="center">

# sentinel-toolkit

**Defensive security tools for the terminal. No dependencies, works offline.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-36%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

Small defensive security tools I keep reaching for, in one place.
Pure Python standard library, nothing to install.
One clean terminal interface: aligned plain-text output by default,
`--json` on every command when you want to pipe it somewhere.

## Quick start

```bash
git clone https://github.com/EityQ/sentinel-toolkit
cd sentinel-toolkit
python -m sentinel --help
```

## Tools

| Command | What it does |
| --- | --- |
| `password` | Strength check with entropy estimate and pattern penalties (common passwords, keyboard walks, repeats, years) |
| `hash-id` | Guess a hash type from length, charset and known prefixes (MD5 through SHA-512, bcrypt, Argon2, Unix crypt) |
| `file-hash` | Hash a file (streamed, big files fine) and verify against an expected digest; exit 1 on mismatch |
| `ioc` | Pull indicators out of text: IPs, domains, URLs, emails, hashes, including defanged ones like `hxxp://bad[.]example[.]com` |
| `logs` | Parse auth logs, count failed logins, flag brute-force and password-spraying sources |
| `jwt` | Decode a JWT header/payload for inspection. Does **not** verify the signature |
| `url` | Heuristic phishing triage for a URL (IP hosts, punycode, `@` masking, bait words, shorteners) |
| `scan` | TCP connect scan of common ports, only for systems you own; gated behind `--i-own-this` |

## Usage

```console
$ python -m sentinel password "hunter2"
strength  weak  [##------]  1/4
entropy   36.2 bits (estimate)
length    7 characters
feedback:
  - Use at least 12 characters; length beats complexity.
  - Adding a symbol widens the character pool.

$ python -m sentinel hash-id 5d41402abc4b2a76b9719d911017c592
value   5d41402abc4b2a76b9719d911017c592
length  32 characters
candidates (most likely first):
  1. MD5
  2. NTLM
  3. MD4

$ python -m sentinel url "http://185.220.1.1/login/verify"
url      http://185.220.1.1/login/verify
host     185.220.1.1
score    6
verdict  highly suspicious
flags:
  - Plain HTTP, no TLS.
  - Host is a raw IP address instead of a domain.
  - Bait words present: login, verify.

$ python -m sentinel logs /var/log/auth.log
failed logins          6
successful logins      1
brute-force threshold  5 failures from one IP

top source IPs:
ip           failures
-----------  --------
185.220.1.1         6

top targeted users:
user    failures
------  --------
admin          4
root           1
ubuntu         1

brute-force suspects (1):
  - 185.220.1.1: 6 failures, users tried: admin, root, ubuntu  [password spraying]
```

More commands:

```bash
python -m sentinel file-hash report.pdf --expect <sha256>
python -m sentinel ioc notes.txt          # or: sentinel ioc - < report.txt
python -m sentinel jwt eyJhbGciOi...
python -m sentinel scan 127.0.0.1 --i-own-this
```

Every command accepts `--json` for structured output:

```console
$ python -m sentinel password "hunter2" --json
{
  "entropy_bits": 36.2,
  "score": 1,
  "label": "weak",
  "feedback": [
    "Use at least 12 characters; length beats complexity.",
    "Adding a symbol widens the character pool."
  ]
}
```

Run `python -m sentinel <command> --help` for per-command examples.
Exit codes: `0` success, `1` runtime error or digest mismatch,
`2` usage error. Errors are one line on stderr, never a traceback.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python -m unittest discover -s tests
```

## Notes

This is defensive tooling: checking your own passwords, files, logs
and systems. The port scanner is the only network-touching piece and
it is gated behind an explicit ownership confirmation.

## Project layout

```
sentinel/
  passwords.py   hashes.py    filehash.py   ioc.py
  logs.py        jwt_tool.py  urlcheck.py   portscan.py
  cli.py         __main__.py
tests/           one test file per tool group, plus CLI tests
```

## Roadmap

Planned work lives in the [issues](https://github.com/EityQ/sentinel-toolkit/issues):
passphrase generator, JSON auth-log support, hash lookup helper.

---

Built by [EityQ](https://github.com/EityQ). Discord: `80qo`
