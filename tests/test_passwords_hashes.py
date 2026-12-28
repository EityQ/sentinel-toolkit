import hashlib
import os
import tempfile
import unittest

from sentinel import filehash, hashes, passwords


class PasswordTests(unittest.TestCase):
    def test_common_password_scores_low(self):
        result = passwords.assess_password("password")
        self.assertLessEqual(result["score"], 1)

    def test_long_random_password_scores_high(self):
        result = passwords.assess_password("Xk9#mQ2$vL8!pR4&zW7")
        self.assertGreaterEqual(result["score"], 3)

    def test_empty_password(self):
        self.assertEqual(passwords.assess_password("")["score"], 0)

    def test_keyboard_walk_penalised(self):
        plain = passwords.assess_password("qwertyuiop")
        self.assertTrue(any("keyboard" in f for f in plain["feedback"]))


class HashIdTests(unittest.TestCase):
    def test_md5_length(self):
        digest = hashlib.md5(b"hello").hexdigest()
        self.assertIn("MD5", hashes.identify_hash(digest))

    def test_sha256_length(self):
        digest = hashlib.sha256(b"hello").hexdigest()
        self.assertEqual(hashes.identify_hash(digest)[0], "SHA-256")

    def test_bcrypt_prefix(self):
        value = "$2b$12$" + "a" * 53
        self.assertEqual(hashes.identify_hash(value), ["bcrypt"])

    def test_garbage_returns_empty(self):
        self.assertEqual(hashes.identify_hash("not a hash!!"), [])


class FileHashTests(unittest.TestCase):
    def test_hash_and_verify(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"sentinel test data")
            path = handle.name
        try:
            expected = hashlib.sha256(b"sentinel test data").hexdigest()
            self.assertEqual(filehash.hash_file(path), expected)
            self.assertTrue(filehash.verify_file(path, expected.upper()))
            self.assertFalse(filehash.verify_file(path, "0" * 64))
        finally:
            os.unlink(path)

    def test_bad_algorithm(self):
        with self.assertRaises(ValueError):
            filehash.hash_bytes(b"x", "crc32")


if __name__ == "__main__":
    unittest.main()
