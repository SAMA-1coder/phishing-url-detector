import unittest

from phishing_url_detector import analyze, defang, main


class AnalyzeTests(unittest.TestCase):
    def test_normal_site_is_ok(self):
        score, _, verdict = analyze("https://www.python.org/downloads/")
        self.assertEqual(verdict, "looks ok")
        self.assertLess(score, 3)

    def test_ip_address_host_is_flagged(self):
        _, reasons, _ = analyze("http://192.168.0.10/login")
        self.assertTrue(any("IP address" in r for r in reasons))

    def test_at_sign_is_flagged(self):
        _, reasons, _ = analyze("https://google.com@evil.example/")
        self.assertTrue(any("'@'" in r for r in reasons))

    def test_lookalike_brand_is_flagged(self):
        score, reasons, _ = analyze("http://paypa1-secure-login.example.top/verify")
        self.assertGreaterEqual(score, 6)
        self.assertTrue(any("imitate" in r or "not the" in r for r in reasons))

    def test_real_brand_domain_is_not_called_an_imitation(self):
        _, reasons, _ = analyze("https://www.paypal.com/")
        self.assertFalse(any("imitate" in r or "not the" in r for r in reasons))

    def test_shortener_and_port(self):
        _, reasons, _ = analyze("http://bit.ly:8080/abc")
        self.assertTrue(any("shortener" in r for r in reasons))
        self.assertTrue(any("port" in r for r in reasons))

    def test_scheme_is_optional(self):
        self.assertEqual(analyze("example.com")[2], "looks ok")

    def test_bad_input_is_handled(self):
        self.assertEqual(analyze("")[2], "invalid")
        self.assertEqual(analyze("   ")[2], "invalid")
        self.assertEqual(analyze("http://[bad")[2], "invalid")


class OutputTests(unittest.TestCase):
    def test_defang(self):
        self.assertEqual(defang("http://a.com"), "hxxp://a[.]com")

    def test_exit_code(self):
        self.assertEqual(main(["https://www.python.org"]), 0)
        self.assertEqual(main(["http://paypa1-login.example.top"]), 1)


if __name__ == "__main__":
    unittest.main()
