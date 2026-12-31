"""Tests for headerscan. Run: python3 -m pytest tests/  (or unittest)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from headerscan import audit, parse_headers_file  # noqa: E402

STRONG = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Server": "cloudflare",
}


def finding(report, header):
    return next(f for f in report.findings if f.header.startswith(header))


class TestGrades(unittest.TestCase):
    def test_strong_headers_grade_a(self):
        report = audit(STRONG, url="https://example.com")
        self.assertEqual(report.grade, "A")
        self.assertEqual(report.score, report.max_score)

    def test_no_headers_grade_f(self):
        report = audit({}, url="https://example.com")
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.score, 10)  # only "no disclosure" passes

    def test_header_names_are_case_insensitive(self):
        lowered = {k.lower(): v for k, v in STRONG.items()}
        self.assertEqual(audit(lowered, url="https://x.test").grade, "A")

    def test_max_score_is_100(self):
        self.assertEqual(audit({}, url="https://x.test").max_score, 100)


class TestCsp(unittest.TestCase):
    def test_missing_csp_fails_with_fix(self):
        f = finding(audit({}, url="https://x.test"), "Content-Security-Policy")
        self.assertEqual(f.status, "fail")
        self.assertIn("default-src", f.fix)

    def test_unsafe_inline_warns(self):
        headers = {"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}
        f = finding(audit(headers, url="https://x.test"), "Content-Security-Policy")
        self.assertEqual(f.status, "warn")


class TestHsts(unittest.TestCase):
    def test_http_site_cannot_pass_hsts(self):
        f = finding(audit(STRONG, url="http://x.test"), "Strict-Transport-Security")
        self.assertEqual(f.status, "fail")

    def test_short_max_age_warns(self):
        headers = {"Strict-Transport-Security": "max-age=86400; includeSubDomains"}
        f = finding(audit(headers, url="https://x.test"), "Strict-Transport-Security")
        self.assertEqual(f.status, "warn")

    def test_missing_include_subdomains_warns(self):
        headers = {"Strict-Transport-Security": "max-age=31536000"}
        f = finding(audit(headers, url="https://x.test"), "Strict-Transport-Security")
        self.assertEqual(f.status, "warn")
        self.assertGreater(f.points, 10)


class TestFramingAndDisclosure(unittest.TestCase):
    def test_frame_ancestors_counts_as_framing_protection(self):
        headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
        f = finding(audit(headers, url="https://x.test"), "X-Frame-Options")
        self.assertEqual(f.status, "pass")

    def test_server_version_is_flagged(self):
        f = finding(audit({"Server": "Apache/2.4.58"}, url="https://x.test"),
                    "Information disclosure")
        self.assertEqual(f.status, "warn")
        self.assertIn("Apache/2.4.58", f.message)

    def test_x_powered_by_is_flagged(self):
        f = finding(audit({"X-Powered-By": "PHP/8.2"}, url="https://x.test"),
                    "Information disclosure")
        self.assertEqual(f.status, "warn")


class TestParsing(unittest.TestCase):
    def test_parse_curl_style_headers(self):
        text = "HTTP/2 200\ncontent-type: text/html\nx-frame-options: DENY\n"
        headers = parse_headers_file(text)
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertNotIn("HTTP/2 200", headers)

    def test_report_dict_is_json_ready(self):
        data = audit(STRONG, url="https://x.test", status_code=200).to_dict()
        self.assertEqual(data["grade"], "A")
        self.assertEqual(len(data["findings"]), 7)


if __name__ == "__main__":
    unittest.main()
