import tempfile
import unittest
from pathlib import Path
import guard


class TestRepoGuard(unittest.TestCase):
    def test_detects_missing_hygiene_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = guard.check_hygiene(Path(tmp))
            messages = [f["message"] for f in findings]
            self.assertTrue(any("README.md" in m for m in messages))
            self.assertTrue(any("LICENSE" in m for m in messages))
            self.assertTrue(any(".gitignore" in m for m in messages))

    def test_detects_openai_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.py"
            p.write_text('API_KEY = "sk-' + 'a' * 24 + '"\n', encoding="utf-8")
            findings = guard.scan_file_for_secrets(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()