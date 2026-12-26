"""action.yml must install scanners from a tracked requirements file that exists."""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


class ActionRequirements(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as f:
            self.action = f.read()

    def test_install_uses_existing_requirements_file(self):
        m = re.search(r'-r "\$\{\{ github\.action_path \}\}/([^"]+)"', self.action)
        self.assertIsNotNone(m, "action.yml must install with -r from github.action_path")
        self.assertTrue(os.path.isfile(os.path.join(ROOT, m.group(1))), m.group(1))

    def test_checkov_pinned_in_requirements_not_inline(self):
        self.assertNotIn("checkov==", self.action)
        with open(os.path.join(ROOT, "requirements-scan.txt"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"(?m)^checkov==\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
