import re
import tempfile
import unittest
from pathlib import Path

from workflow_action_policy import scan_directory, scan_workflow


class WorkflowActionPolicyTests(unittest.TestCase):
    def workflow(self, content):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "workflow.yml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_full_commit_sha_is_accepted(self):
        path = self.workflow(
            "steps:\n  - uses: actions/checkout@" + "a" * 40 + "\n"
        )
        self.assertEqual(scan_workflow(path), [])

    def test_floating_tag_is_rejected(self):
        path = self.workflow("steps:\n  - uses: actions/checkout@v6\n")
        violations = scan_workflow(path)
        self.assertEqual(len(violations), 1)
        self.assertIn("full commit SHA", violations[0][3])

    def test_external_action_without_ref_is_rejected(self):
        path = self.workflow("steps:\n  - uses: actions/checkout\n")
        violations = scan_workflow(path)
        self.assertEqual(len(violations), 1)
        self.assertIn("no ref", violations[0][3])

    def test_local_action_is_allowed(self):
        path = self.workflow("steps:\n  - uses: ./.github/actions/local\n")
        self.assertEqual(scan_workflow(path), [])

    def test_repository_workflows_follow_policy(self):
        self.assertEqual(scan_directory(".github/workflows"), [])

    def test_codeql_action_updates_are_grouped(self):
        configuration = Path(".github/dependabot.yml").read_text(encoding="utf-8")
        for group, applies_to in (
            ("codeql-actions", "version-updates"),
            ("codeql-actions-security", "security-updates"),
        ):
            with self.subTest(group=group):
                pattern = (
                    rf"(?ms)^      {group}:\n"
                    rf"        applies-to: {applies_to}\n"
                    r"        patterns:\n"
                    r'          - "github/codeql-action/\*"$'
                )
                self.assertRegex(configuration, re.compile(pattern))


if __name__ == "__main__":
    unittest.main()
