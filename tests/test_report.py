import datetime as dt
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import report  # noqa: E402

TODAY = dt.date(2026, 12, 14)


def write(text):
    fh = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
    fh.write(text)
    fh.close()
    return fh.name


GOOD = """
- tool: checkov
  id: CKV_AWS_144
  scope: terraform/receipts.tf
  reason: not needed
  approver: graham
  expires: 2027-03-01
"""


class Exceptions(unittest.TestCase):
    def test_missing_file_is_empty(self):
        self.assertEqual(report.load_exceptions("/nope.yml", TODAY), ([], []))

    def test_valid(self):
        active, problems = report.load_exceptions(write(GOOD), TODAY)
        self.assertEqual(problems, [])
        self.assertEqual(len(active), 1)

    def test_missing_fields_rejected(self):
        _, problems = report.load_exceptions(write("- tool: trivy\n  id: X\n"), TODAY)
        self.assertTrue(problems)

    def test_whole_repo_scope_rejected(self):
        for scope in ("*", "**", "**/*", "/"):
            text = GOOD.replace("terraform/receipts.tf", f'"{scope}"')
            _, problems = report.load_exceptions(write(text), TODAY)
            self.assertTrue(problems, scope)

    def test_expired_no_longer_suppresses(self):
        text = GOOD.replace("2027-03-01", "2026-12-01")
        active, problems = report.load_exceptions(write(text), TODAY)
        self.assertEqual((active, problems), ([], []))

    def test_bad_date_rejected(self):
        _, problems = report.load_exceptions(write(GOOD.replace("2027-03-01", "soon")), TODAY)
        self.assertTrue(problems)

    def test_matching(self):
        active, _ = report.load_exceptions(write(GOOD), TODAY)
        hit = report.Finding("checkov", "misconfig", "CKV_AWS_144", "terraform/receipts.tf", "MEDIUM", "t")
        other_file = report.Finding("checkov", "misconfig", "CKV_AWS_144", "terraform/other.tf", "MEDIUM", "t")
        other_tool = report.Finding("trivy", "misconfig", "CKV_AWS_144", "terraform/receipts.tf", "MEDIUM", "t")
        self.assertTrue(report.is_excepted(hit, active))
        self.assertFalse(report.is_excepted(other_file, active))
        self.assertFalse(report.is_excepted(other_tool, active))

    def test_directory_scope(self):
        text = GOOD.replace("terraform/receipts.tf", "terraform/legacy")
        active, _ = report.load_exceptions(write(text), TODAY)
        f = report.Finding("checkov", "misconfig", "CKV_AWS_144", "terraform/legacy/a.tf", "LOW", "t")
        self.assertTrue(report.is_excepted(f, active))


class Parsing(unittest.TestCase):
    def test_trivy_secret_omits_match(self):
        data = {"Results": [{"Target": "a.env", "Secrets": [
            {"RuleID": "aws-key", "Title": "AWS key", "Severity": "CRITICAL", "StartLine": 3, "Match": "AKIAREALKEY"}]}]}
        fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(data, fh)
        fh.close()
        f = report.parse_trivy(fh.name)[0]
        self.assertNotIn("AKIA", f.detail + f.title)
        self.assertEqual(f.kind, "secret")

    def test_dependencies_grouped_by_package(self):
        findings = [
            report.Finding("trivy", "dependency", "CVE-1", "package-lock.json", "HIGH", "a", "pkg 1", group="pkg"),
            report.Finding("trivy", "dependency", "CVE-2", "package-lock.json", "CRITICAL", "b", "pkg 1", group="pkg"),
            report.Finding("trivy", "dependency", "CVE-3", "package-lock.json", "LOW", "c", "other 1", group="other"),
        ]
        grouped = report.group_dependencies(findings)
        self.assertEqual(len(grouped), 2)
        pkg = next(g for g in grouped if g.group == "pkg")
        self.assertEqual(pkg.severity, "CRITICAL")
        self.assertIn("CVE-1", pkg.detail)

    def test_checkov_list_and_dict_shapes(self):
        one = {"results": {"failed_checks": [{"check_id": "CKV_X", "check_name": "n", "file_path": "/a.tf",
                                              "resource": "aws_s3_bucket.b", "file_line_range": [1, 5]}]}}
        for payload in (one, [one], []):
            fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
            json.dump(payload, fh)
            fh.close()
            found = report.parse_checkov(fh.name)
            self.assertEqual(len(found), 0 if payload == [] else 1)
        self.assertEqual(found == [] or found[0].scope, True)

    def test_fingerprint_stable_and_distinct(self):
        a = report.Finding("checkov", "misconfig", "X", "a.tf", "LOW", "t")
        b = report.Finding("checkov", "misconfig", "X", "b.tf", "LOW", "t")
        self.assertEqual(a.fingerprint, report.Finding("checkov", "misconfig", "X", "a.tf", "HIGH", "u").fingerprint)
        self.assertNotEqual(a.fingerprint, b.fingerprint)


if __name__ == "__main__":
    unittest.main()
