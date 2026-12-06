"""Offline unit tests for agentic-aws-outside-in (zero network or cloud calls)."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "agentic-aws-outside-in" / "scripts"))

import probe_aws_outside_in as mod  # noqa: E402


class TestAwsOutsideIn(unittest.TestCase):
    def test_sanitize_domain(self) -> None:
        self.assertEqual(mod.sanitize_domain("https://Example.COM/path?x=1"), "example.com")
        self.assertEqual(mod.sanitize_domain("not a domain"), "")

    def test_parse_ct_and_web_s3(self) -> None:
        crt_json = json.dumps([
            {"name_value": "*.example.com\nassets.example.com"},
            {"name_value": "staging.example.com"},
        ])
        self.assertEqual(mod.parse_crt_sh_hosts(crt_json, "example.com"),
                         ["assets.example.com", "example.com", "staging.example.com"])

        cs_json = json.dumps([{"dns_names": ["api.example.com", "*.dev.example.com"]}])
        self.assertEqual(mod.parse_certspotter_hosts(cs_json, "example.com"),
                         ["api.example.com", "dev.example.com"])

        html = '<script src="https://acme-static-assets.s3.us-east-1.amazonaws.com/app.js"></script><p>s3://acme-data-lake/x</p>'
        self.assertEqual(mod.extract_web_s3_buckets(html), ["acme-static-assets", "acme-data-lake"])

    def test_osint_end_to_end_correlation_and_takeover(self) -> None:
        def fake_fetch(url: str, timeout: float = 4.5, max_bytes: int = 65536, accept: str = "*/*") -> tuple[int, str]:
            if "crt.sh" in url:
                return 503, ""
            if "api.certspotter.com" in url:
                return 200, json.dumps([{"dns_names": ["assets.example.com", "legacy.example.com"]}])
            if "cloudflare-dns.com" in url and "name=assets.example.com" in url:
                return 200, json.dumps({"Answer": [{"data": "example-public-assets.s3.amazonaws.com."}]})
            if "cloudflare-dns.com" in url and "name=legacy.example.com" in url:
                return 200, json.dumps({"Answer": [{"data": "example-dangling-old.s3.amazonaws.com."}]})
            if "cloudflare-dns.com" in url and "type=TXT" in url:
                return 200, json.dumps({"Answer": [{"data": '"v=spf1 include:_spf.example.com ~all"'}]})
            if url == "https://example.com":
                return 200, '<img src="https://example-public-assets.s3.amazonaws.com/logo.png"/>'
            if "example-public-assets.s3.amazonaws.com" in url:
                return 200, "<ListBucketResult><Contents><Key>backups/prod.sql</Key></Contents><Contents><Key>logo.png</Key></Contents></ListBucketResult>"
            if "example-dangling-old.s3.amazonaws.com" in url:
                return 404, "<Error><Code>NoSuchBucket</Code></Error>"
            return 404, ""

        report = mod.run_probe(domain="example.com", org_prefix="example", osint_only=True, fetch=fake_fetch)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("AWS_S3_PUBLIC_LISTABLE", codes)
        self.assertIn("AWS_DANGLING_S3_CNAME_TAKEOVER", codes)
        self.assertEqual(report["epistemicPolicy"], "UNKNOWN_IS_NOT_GREEN")
        self.assertGreaterEqual(report["counts"]["fail"], 1)
        md = mod.render_markdown(report)
        self.assertIn("backups/prod.sql", md)
        self.assertIn("Dangling S3 CNAME Subdomain Takeover", md)


if __name__ == "__main__":
    unittest.main()
