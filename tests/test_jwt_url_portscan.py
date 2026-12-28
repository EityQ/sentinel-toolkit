import base64
import json
import socket
import unittest

from sentinel import jwt_tool, portscan, urlcheck


def _make_jwt(header, payload, signature="sig"):
    def encode(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return "%s.%s.%s" % (encode(header), encode(payload), signature)


class JwtTests(unittest.TestCase):
    def test_decode_round_trip(self):
        token = _make_jwt({"alg": "HS256", "typ": "JWT"},
                          {"sub": "123", "exp": 4102444800})
        result = jwt_tool.decode_jwt(token)
        self.assertEqual(result["payload"]["sub"], "123")
        self.assertTrue(result["signature_present"])
        self.assertTrue(any("NOT verified" in w for w in result["warnings"]))

    def test_alg_none_and_expired_warned(self):
        token = _make_jwt({"alg": "none"}, {"exp": 1000000000}, signature="")
        result = jwt_tool.decode_jwt(token)
        self.assertFalse(result["signature_present"])
        self.assertTrue(any("alg=none" in w for w in result["warnings"]))
        self.assertTrue(any("expired" in w for w in result["warnings"]))

    def test_malformed_token(self):
        with self.assertRaises(ValueError):
            jwt_tool.decode_jwt("only.two")


class UrlTests(unittest.TestCase):
    def test_clean_url_low_score(self):
        result = urlcheck.analyze_url("https://github.com/EityQ")
        self.assertEqual(result["score"], 0)

    def test_phishing_url_flagged(self):
        result = urlcheck.analyze_url(
            "http://paypal.secure-login-verify.example.com@185.220.101.4/login")
        self.assertGreaterEqual(result["score"], 5)
        self.assertTrue(result["flags"])


class PortscanTests(unittest.TestCase):
    def test_open_and_closed_ports_on_localhost(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]
        try:
            result = portscan.scan_ports("127.0.0.1", [open_port, 1],
                                         timeout=0.3)
            self.assertIn(open_port, result)
            self.assertNotIn(1, result)
        finally:
            server.close()

    def test_bad_port_rejected(self):
        with self.assertRaises(ValueError):
            portscan.scan_ports("127.0.0.1", [70000])


if __name__ == "__main__":
    unittest.main()
