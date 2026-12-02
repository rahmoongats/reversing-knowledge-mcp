"""Configuration/cookie-file tests."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import server


class CookieExampleTests(unittest.TestCase):
    def test_cookie_example_is_valid_json(self) -> None:
        path = Path(server.__file__).resolve().with_name("cookies.json.example")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertIsInstance(data, list)
        self.assertTrue(data)
        for cookie in data:
            self.assertIn("name", cookie)
            self.assertIn("value", cookie)

    def test_example_reports_valid_status(self) -> None:
        example = str(Path(server.__file__).resolve().with_name("cookies.json.example"))
        status = server._cookies_file_status(example)
        self.assertTrue(status["present"])
        self.assertTrue(status["valid"])
        self.assertGreater(status["count"], 0)

    def test_invalid_json_reports_invalid(self) -> None:
        status = server._cookies_file_status(
            str(Path(server.__file__).resolve().with_name("server.py"))
        )
        # server.py is not JSON, so present but invalid, count 0.
        self.assertTrue(status["present"])
        self.assertFalse(status["valid"])
        self.assertEqual(status["count"], 0)


if __name__ == "__main__":
    unittest.main()
