"""Known-bad fixtures and issue-creation tests.

The scanners (Trivy, Checkov) are not run here: no network and no scanner
binaries. Instead tests/fixtures/recorded holds scanner output recorded for
tests/fixtures/known-bad (one misconfiguration, one vulnerable dependency, one
FAKE secret), and these tests push it through the repo's own parsing, grouping,
exception and issue code. Gap: a scanner bump that stops finding things is NOT
caught here, only changes to how report.py handles the output.
"""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import report  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
BAD = os.path.join(FIX, "known-bad")
REC = os.path.join(FIX, "recorded")
TRIVY = os.path.join(REC, "trivy.json")
CHECKOV = os.path.join(REC, "checkov.json")
FAKE_SECRET = "FAKE-TEST-ONLY-NOT-A-REAL-KEY-0000"


def all_findings():
    return report.parse_trivy(TRIVY) + report.parse_checkov(CHECKOV)


class KnownBadFixtures(unittest.TestCase):
    def test_fixture_files_exist_and_secret_is_fake(self):
        for name in ("main.tf", "requirements.txt", "config.txt"):
            self.assertTrue(os.path.exists(os.path.join(BAD, name)), name)
        with open(os.path.join(BAD, "config.txt")) as fh:
            self.assertIn("FAKE", fh.read())

    def test_every_class_of_finding_is_reported(self):
        findings = all_findings()
        kinds = {f.kind for f in findings}
        self.assertEqual(kinds, {"dependency", "misconfig", "secret"})
        tools = {(f.tool, f.kind) for f in findings}
        self.assertIn(("trivy", "dependency"), tools)
        self.assertIn(("trivy", "misconfig"), tools)
        self.assertIn(("checkov", "misconfig"), tools)
        self.assertIn(("trivy", "secret"), tools)

    def test_findings_point_at_real_fixture_files(self):
        for f in all_findings():
            self.assertTrue(os.path.exists(os.path.join(BAD, f.scope)), f.scope)

    def test_dependency_grouped_with_cve(self):
        grouped = report.group_dependencies(all_findings())
        dep = [g for g in grouped if g.kind == "dependency"]
        self.assertEqual(len(dep), 1)
        self.assertEqual(dep[0].group, "pyyaml")
        self.assertEqual(dep[0].severity, "CRITICAL")
        self.assertIn("CVE-2020-14343", dep[0].detail)

    def test_secret_value_never_reaches_issue_text(self):
        for f in all_findings():
            text = report.issue_title(f) + report.issue_body(f)
            self.assertNotIn(FAKE_SECRET, text)
            self.assertNotIn("api_key", text)

    def run_main(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = report.main(["--trivy", TRIVY, "--checkov", CHECKOV, "--repo", "o/r",
                                "--exceptions", os.path.join(REC, "none.yml"), *extra])
        return code, out.getvalue()

    def test_report_mode_fails_on_findings_and_lists_each_class(self):
        code, out = self.run_main("--fail-severity", "HIGH")
        self.assertEqual(code, 1)
        for needle in ("pkg:pyyaml", "AVD-AWS-0086", "CKV_AWS_20", "generic-api-key"):
            self.assertIn(needle, out)
        self.assertNotIn(FAKE_SECRET, out)

    def test_report_mode_passes_without_fail_severity(self):
        code, _ = self.run_main()
        self.assertEqual(code, 0)


class IssueCreation(unittest.TestCase):
    """sync_issues against a recorded `gh issue list` response. gh is mocked."""

    def run_sync(self, max_new=20):
        with open(os.path.join(REC, "issue-list.json")) as fh:
            recorded = fh.read()
        calls = []

        def fake_gh(*args):
            calls.append(args)
            return recorded if args[:2] == ("issue", "list") else ""

        findings = report.group_dependencies(all_findings())
        findings.sort(key=lambda f: (report.SEVERITIES.index(f.severity), f.tool, f.id))
        with mock.patch.object(report, "gh", fake_gh), \
                mock.patch.object(report.subprocess, "run"), \
                contextlib.redirect_stdout(io.StringIO()):
            report.sync_issues("o/r", findings, {"trivy", "checkov"}, max_new)
        return calls

    def test_creates_reopens_and_closes_but_does_not_duplicate(self):
        calls = self.run_sync()
        created = [c for c in calls if c[:2] == ("issue", "create")]
        titles = sorted(c[c.index("--title") + 1] for c in created)
        self.assertEqual(len(created), 2)  # secret and checkov misconfig are new
        self.assertTrue(any("generic-api-key" in t for t in titles))
        self.assertTrue(any("CKV_AWS_20" in t for t in titles))
        self.assertFalse(any("pyyaml" in t for t in titles))  # #1 is open already
        reopened = [c for c in calls if c[:2] == ("issue", "reopen")]
        self.assertEqual([c[4] for c in reopened], ["2"])
        closed = [c for c in calls if c[:2] == ("issue", "close")]
        self.assertEqual([c[4] for c in closed], ["3"])

    def test_created_issue_has_marker_labels_and_no_secret(self):
        calls = self.run_sync()
        for c in (c for c in calls if c[:2] == ("issue", "create")):
            body = c[c.index("--body") + 1]
            self.assertIn("<!-- security-scan:", body)
            self.assertNotIn(FAKE_SECRET, body)
            labels = c[c.index("--label") + 1]
            self.assertIn("security-scan", labels)
            self.assertIn("severity:", labels)

    def test_max_new_issues_cap(self):
        calls = self.run_sync(max_new=1)
        self.assertEqual(len([c for c in calls if c[:2] == ("issue", "create")]), 1)


if __name__ == "__main__":
    unittest.main()
