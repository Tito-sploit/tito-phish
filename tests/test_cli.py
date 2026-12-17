import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "spoofed-bec.eml")


def run(*args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "titophish", *args],
        cwd=ROOT, capture_output=True, text=True, input=stdin,
    )


class CliTests(unittest.TestCase):
    def test_text_report_has_the_sections(self):
        result = run(FIXTURE, "--no-dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        for section in ("AUTHENTICATION", "IDENTITY", "LINKS", "ATTACHMENTS", "FINDINGS", "WHAT TO DO"):
            self.assertIn(section, result.stdout)
        self.assertIn("Verdict", result.stdout)

    def test_json_report_is_machine_readable(self):
        result = run(FIXTURE, "--no-dns", "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["assessment"]["verdict"], "critical")
        self.assertEqual(payload["message"]["from"]["domain"], "micros0ft-verify.com")
        self.assertEqual(payload["authentication"]["dmarc"]["result"], "none")
        self.assertFalse(payload["authentication"]["dns_enabled"])

    def test_markdown_report_renders_tables(self):
        result = run(FIXTURE, "--no-dns", "--format", "markdown")
        self.assertIn("# Phishing analysis report", result.stdout)
        self.assertIn("| SPF |", result.stdout)
        self.assertIn("## Recommendations", result.stdout)

    def test_fail_on_high_exits_one(self):
        self.assertEqual(run(FIXTURE, "--no-dns", "--fail-on", "high").returncode, 1)
        self.assertEqual(run(FIXTURE, "--no-dns", "--fail-on", "never").returncode, 0)

    def test_output_file(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "report.json")
            result = run(FIXTURE, "--no-dns", "--format", "json", "--output", target)
            self.assertEqual(result.returncode, 0)
            with open(target, encoding="utf-8") as handle:
                self.assertIn("assessment", json.load(handle))

    def test_stdin_input(self):
        with open(FIXTURE, "rb") as handle:
            raw = handle.read().decode("utf-8")
        result = run("-", "--no-dns", "--format", "json", stdin=raw)
        self.assertEqual(json.loads(result.stdout)["assessment"]["verdict"], "critical")

    def test_missing_file_is_an_error(self):
        self.assertEqual(run("does-not-exist.eml").returncode, 2)

    def test_empty_input_is_an_error(self):
        self.assertEqual(run("-", stdin="").returncode, 2)


if __name__ == "__main__":
    unittest.main()
