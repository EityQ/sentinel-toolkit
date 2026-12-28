"""CLI-level tests: help, formatting, --json, exit codes, errors."""

import contextlib
import io
import json
import os
import tempfile
import unittest

from sentinel import cli


def run(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestHelpAndVersion(unittest.TestCase):
    def test_no_args_prints_help_and_exits_zero(self):
        code, out, _err = run([])
        self.assertEqual(code, 0)
        self.assertIn("password", out)
        self.assertIn("--json", out)

    def test_subcommand_help_has_examples(self):
        for command in ("password", "hash-id", "file-hash", "ioc",
                        "logs", "jwt", "url", "scan"):
            with self.assertRaises(SystemExit) as ctx:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    cli.main([command, "--help"])
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("examples:", out.getvalue())

    def test_unknown_command_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                cli.main(["nope"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("sentinel: error:", err.getvalue())


class TestPasswordCommand(unittest.TestCase):
    def test_human_output_is_aligned_and_hides_password(self):
        code, out, _err = run(["password", "hunter2"])
        self.assertEqual(code, 0)
        self.assertIn("strength", out)
        self.assertIn("entropy", out)
        self.assertNotIn("hunter2", out)

    def test_json_output(self):
        code, out, _err = run(["password", "hunter2", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["label"], "weak")
        self.assertIn("entropy_bits", data)


class TestFileHashCommand(unittest.TestCase):
    def setUp(self):
        handle, self.path = tempfile.mkstemp()
        with os.fdopen(handle, "wb") as file:
            file.write(b"hello\n")
        self.addCleanup(os.unlink, self.path)

    def test_match_exits_zero(self):
        digest = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        code, out, _err = run(["file-hash", self.path, "--expect", digest])
        self.assertEqual(code, 0)
        self.assertIn("match", out)

    def test_mismatch_exits_one(self):
        code, out, err = run(["file-hash", self.path, "--expect", "0" * 64])
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH", out)
        self.assertIn("does not match", err)

    def test_missing_file_is_friendly_error(self):
        code, _out, err = run(["file-hash", "/definitely/not/here.bin"])
        self.assertEqual(code, 1)
        self.assertIn("no such file", err)
        self.assertNotIn("Traceback", err)


class TestOtherCommands(unittest.TestCase):
    def test_hash_id_json(self):
        code, out, _err = run(
            ["hash-id", "5d41402abc4b2a76b9719d911017c592", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["candidates"][0], "MD5")

    def test_url_flags(self):
        code, out, _err = run(["url", "http://185.220.1.1/login/verify"])
        self.assertEqual(code, 0)
        self.assertIn("highly suspicious", out)
        self.assertIn("raw IP", out)

    def test_bad_jwt_is_friendly_error(self):
        code, _out, err = run(["jwt", "notatoken"])
        self.assertEqual(code, 1)
        self.assertIn("three dot-separated parts", err)
        self.assertNotIn("Traceback", err)

    def test_scan_requires_ownership_confirmation(self):
        code, _out, err = run(["scan", "127.0.0.1"])
        self.assertEqual(code, 2)
        self.assertIn("--i-own-this", err)

    def test_scan_rejects_bad_ports(self):
        code, _out, err = run(
            ["scan", "127.0.0.1", "--ports", "ssh,http", "--i-own-this"])
        self.assertEqual(code, 2)
        self.assertIn("--ports", err)

    def test_logs_threshold_validation(self):
        code, _out, err = run(["logs", "-", "--threshold", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--threshold", err)


if __name__ == "__main__":
    unittest.main()
