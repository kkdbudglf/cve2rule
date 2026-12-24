import tempfile
import unittest
from pathlib import Path

from cve2rule.rules import lint

# A rule that violates every lint check at once: a lab hostname and a session token (the token is hidden
# inside a |hex| content block so the decoder has to reassemble it), a msg without the project prefix,
# a duplicate sid, and a missing CVE reference. All values here are synthetic.
BAD = (
    'alert tcp any any -> any any (msg:"C2R_test_Bad_Attempt"; flow:to_server; '
    'content:"Host: app-7f3a-vuln"; content:"|53 45 53 53 49 44 3d 73 33 73 73 61 62 63|"; '
    'classtype:web-application-attack; sid:9100001; rev:1;)\n'
    'alert tcp any any -> any any (msg:"OTHER_no_prefix"; flow:to_client; pcre:"/x\\;y/"; sid:9100001; rev:1;)\n'
)


class LintTest(unittest.TestCase):
    def test_lab_incidentals_and_identity_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.rules"
            path.write_text(BAD, encoding="utf-8")
            msgs = [i["msg"] for i in lint.lint(path, "C2R", ["app-7f3a-vuln", "s3ssabc"])]
        self.assertIn("content contains lab incidental 'app-7f3a-vuln'", msgs)
        self.assertIn("content contains lab incidental 's3ssabc'", msgs)  # found through |hex| decoding
        self.assertTrue(any("msg must start with 'C2R_'" in m for m in msgs))
        self.assertTrue(any("duplicate sid" in m for m in msgs))
        self.assertIn("missing reference:cve,...", msgs)

    def test_option_parser_keeps_escaped_semicolons(self):
        opts = lint.options('alert tcp any any -> any any (pcre:"/a\\;b/i"; content:"x\\"y"; sid:1;)')
        self.assertEqual(opts, [("pcre", '"/a\\;b/i"'), ("content", '"x\\"y"'), ("sid", "1")])
        self.assertEqual(lint.decode_content('"a|0d 0a|b\\""'), 'a\r\nb"')


if __name__ == "__main__":
    unittest.main()
