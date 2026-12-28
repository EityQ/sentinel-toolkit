import unittest

from sentinel import ioc, logs


class IocTests(unittest.TestCase):
    def test_extracts_and_validates(self):
        text = ("C2 at 185.220.101.4 and bad 999.1.1.1, domain evil-example.com, "
                "url https://evil-example.com/payload, mail a@evil-example.com, "
                "md5 d41d8cd98f00b204e9800998ecf8427e")
        result = ioc.extract_iocs(text)
        self.assertEqual(result["ips"], ["185.220.101.4"])
        self.assertIn("evil-example.com", result["domains"])
        self.assertEqual(len(result["urls"]), 1)
        self.assertEqual(result["emails"], ["a@evil-example.com"])
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", result["hashes"]["md5"])

    def test_defanged_indicators_are_refanged(self):
        result = ioc.extract_iocs("visit hxxp://bad[.]example[.]com now")
        self.assertEqual(result["urls"], ["http://bad.example.com"])

    def test_defang_round_trip(self):
        self.assertEqual(ioc.defang("https://a.com"), "hxxps://a[.]com")


class LogTests(unittest.TestCase):
    def _lines(self):
        lines = []
        for i in range(6):
            lines.append(
                "Jan 1 00:00:0%d srv sshd[1]: Failed password for invalid "
                "user admin from 203.0.113.9 port 22 ssh2" % i)
        lines.append("Jan 1 00:01:00 srv sshd[1]: Accepted password for "
                     "david from 192.168.1.5 port 22 ssh2")
        lines.append("random unrelated line")
        return lines

    def test_brute_force_detected(self):
        report = logs.analyze_auth_log(self._lines(), brute_force_threshold=5)
        self.assertEqual(report["total_failures"], 6)
        self.assertEqual(report["total_successes"], 1)
        self.assertEqual(report["brute_force_suspects"][0]["ip"], "203.0.113.9")

    def test_password_spraying_flag(self):
        lines = [
            "Failed password for %s from 198.51.100.7 port 22" % user
            for user in ("root", "admin", "ubuntu", "test", "oracle")
        ]
        report = logs.analyze_auth_log(lines, brute_force_threshold=5)
        self.assertTrue(report["brute_force_suspects"][0]["password_spraying"])


if __name__ == "__main__":
    unittest.main()
