import tempfile
import unittest
from pathlib import Path

from cve2rule.collect import nvd, pick_score
from cve2rule.state import NO_POC, State

NVD_RECORD = {
    "id": "CVE-2099-0001",
    "published": "2099-01-01T00:00:00.000",
    "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Example RCE"}],
    "references": [{"url": "https://example.org/advisory"}],
    "metrics": {
        "cvssMetricV40": [{"source": "vendor", "cvssData": {"version": "4.0", "baseScore": 9.2, "vectorString": "CVSS:4.0/AV:N"}}],
        "cvssMetricV31": [{"source": "nvd@nist.gov", "cvssData": {"version": "3.1", "baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N"}}],
    },
}


class CollectTest(unittest.TestCase):
    def test_nvd_parse(self):
        rec = nvd.parse(NVD_RECORD)
        self.assertEqual(rec["summary"], "Example RCE")
        self.assertEqual({s["version"] for s in rec["scores"]}, {"4.0", "3.1"})

    def test_score_policy(self):
        scores = nvd.parse(NVD_RECORD)["scores"]
        self.assertEqual(pick_score(scores, "max")["score"], 9.2)  # v4 vendor score passes the >= 9 gate
        self.assertEqual(pick_score(scores, "v3")["score"], 8.1)   # v3-only policy would drop it
        self.assertIsNone(pick_score([{"version": "2.0", "score": 10.0}]))


class StateTest(unittest.TestCase):
    def test_dedup_and_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = State(Path(tmp) / "s.sqlite3")
            rec = {"cve": "CVE-2099-0001", "cvss": 9.2, "cvss_version": "4.0"}
            self.assertEqual(st.upsert_collected([rec]), ["CVE-2099-0001"])
            self.assertEqual(st.upsert_collected([rec]), [])  # second tick: no re-alert
            st.set_status("CVE-2099-0001", NO_POC)
            st.set_status("CVE-2099-0001", NO_POC)  # re-check without change: no new event
            st.set_status("CVE-2099-0001", "poc_found", data={"poc": {"hits": [1]}})
            self.assertEqual([e["dst"] for e in st.events("CVE-2099-0001")], ["collected", NO_POC, "poc_found"])
            self.assertEqual(st.get("CVE-2099-0001")["data"]["poc"], {"hits": [1]})
            st.db.close()


if __name__ == "__main__":
    unittest.main()
