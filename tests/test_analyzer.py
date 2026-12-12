"""Offline tests for analyzer.py (no network, no API keys). Run: python -m pytest  (or python -m unittest)."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = Path(__file__).resolve().parent / "samples"
sys.path.insert(0, str(ROOT))
import analyzer as a  # noqa: E402


def load(name):
    msg = a.read_email_file(SAMPLES / name)
    headers = a.extract_headers(msg)
    return msg, headers


class Parsing(unittest.TestCase):
    def test_html_href_urls_are_found(self):
        msg, _ = load("phish_html.eml")
        body = a.get_email_body(msg)
        urls = a.extract_urls(body, a.get_email_parts(msg)[1])
        # The real target is only in the href, behind "click here"; &amp; must be decoded.
        self.assertIn("https://login.paypa1-alert.example/verify?id=1&u=victim", urls)

    def test_sender_ip_from_bracketed_x_originating_ip(self):
        msg, headers = load("phish_html.eml")
        ip, domain = a.extract_ip_from_headers(headers, a._header(msg, "Received"))
        self.assertEqual(ip, "45.133.1.25")
        self.assertEqual(domain, "paypa1-alert.example")  # from smtp.mailfrom=user@domain

    def test_sender_ip_from_received_skips_private(self):
        msg, headers = load("clean.eml")
        ip, domain = a.extract_ip_from_headers(headers, a._header(msg, "Received"))
        self.assertEqual(ip, "93.184.216.34")
        self.assertEqual(domain, "example.org")

    def test_received_spf_fallback(self):
        _, headers = load("received_spf_only.eml")
        auth = a.parse_authentication_results(headers["Authentication-Results"], headers["Received-SPF"])
        self.assertEqual(auth["SPF"], "fail")

    def test_html_only_body_is_readable_text(self):
        msg, _ = load("received_spf_only.eml")
        body = a.get_email_body(msg)
        self.assertIn("Pay & confirm", body)
        self.assertNotIn("<p>", body)

    def test_attachment_hashes_and_double_extension(self):
        msg, _ = load("phish_html.eml")
        atts = a.extract_attachments(msg)
        self.assertEqual([x["filename"] for x in atts], ["invoice.pdf.exe"])
        self.assertEqual(len(atts[0]["sha256"]), 64)
        risky, why = a.attachment_risk("invoice.pdf.exe")
        self.assertTrue(risky)
        self.assertIn("double extension", why)
        self.assertEqual(a.attachment_risk("report.pdf"), (False, ""))


class Anomalies(unittest.TestCase):
    def test_brand_in_local_part_is_still_impersonation(self):
        _, headers = load("phish_html.eml")
        issues = a.check_header_anomalies(headers)
        self.assertTrue(any("impersonates" in i for i in issues), issues)
        self.assertTrue(any("Reply-To domain" in i for i in issues), issues)
        self.assertTrue(any("Missing Message-ID" in i for i in issues), issues)

    def test_real_brand_domain_is_not_flagged(self):
        headers = {"From": "PayPal <service@paypal.com>", "Reply-To": "Not Present", "Message-ID": "<1@paypal.com>"}
        self.assertEqual(a.check_header_anomalies(headers), [])

    def test_clean_mail_has_no_anomalies(self):
        _, headers = load("clean.eml")
        self.assertEqual(a.check_header_anomalies(headers), [])


class Scoring(unittest.TestCase):
    def analyze(self, name):
        msg, headers = load(name)
        auth = a.parse_authentication_results(headers["Authentication-Results"], headers["Received-SPF"])
        body = a.get_email_body(msg)
        kws = a.analyze_keywords(body, headers["Subject"])
        return a.calculate_risk(auth, a.check_header_anomalies(headers), None, [], kws, a.extract_attachments(msg))

    def test_phish_is_high_risk_offline(self):
        risk = self.analyze("phish_html.eml")
        self.assertGreaterEqual(risk["score"], 70, risk)
        self.assertTrue(any("Attachment invoice.pdf.exe" in r for _, r in risk["breakdown"]))

    def test_clean_mail_is_clean(self):
        risk = self.analyze("clean.eml")
        self.assertLess(risk["score"], 15, risk)

    def test_subject_keywords_count(self):
        kws = a.analyze_keywords("nothing here", "URGENT: account suspended")
        self.assertIn("urgent_action", kws)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        env = dict(os.environ, HOME=str(SAMPLES.parent / ".home"), NO_COLOR="1",
                   VT_API_KEY="", ABUSEIPDB_API_KEY="")
        return subprocess.run([sys.executable, str(ROOT / "analyzer.py"), *args], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, env=env, timeout=60)

    def test_offline_json_and_txt_reports_without_prompts(self):
        out_dir = SAMPLES
        before = set(out_dir.glob("*_report_*"))
        p = self.run_cli(str(SAMPLES / "phish_html.eml"), "--offline", "-o", "both", "--quiet")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        new = set(out_dir.glob("*_report_*")) - before
        try:
            self.assertEqual(sorted(x.suffix for x in new), [".json", ".txt"])
            report = json.loads(next(x for x in new if x.suffix == ".json").read_text(encoding="utf-8"))
            self.assertEqual(report["authentication"]["sender_ip"], "45.133.1.25")
            text = next(x for x in new if x.suffix == ".txt").read_text(encoding="utf-8")
            self.assertIn("RISK SCORE", text)
            self.assertNotIn("\x1b[", text)
        finally:
            for x in new:
                x.unlink()

    def test_missing_file_argument_does_not_hang(self):
        p = self.run_cli("--quiet")
        self.assertEqual(p.returncode, 2)

    def test_version(self):
        p = self.run_cli("--version")
        self.assertIn(a.VERSION, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
