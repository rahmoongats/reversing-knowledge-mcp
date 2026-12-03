"""Offline guard tests for the allowlist, URL validation and tool surface.

Run with: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import unittest

import server


class HostAllowlistTests(unittest.TestCase):
    def test_exact_domain_allowed(self) -> None:
        self.assertTrue(server._host_allowed("github.com", "/owner/repo"))

    def test_subdomain_allowed(self) -> None:
        self.assertTrue(server._host_allowed("gist.github.com", "/x"))
        self.assertTrue(server._host_allowed("api.stackexchange.com", "/questions"))

    def test_substring_lookalike_rejected(self) -> None:
        for host in ("evil-github.com", "github.com.evil.com", "notgithub.com"):
            with self.subTest(host=host):
                self.assertFalse(server._host_allowed(host, "/"))

    def test_www_prefix_allowed(self) -> None:
        self.assertTrue(server._host_allowed("www.github.com", "/x"))

    def test_empty_and_unknown_hosts_rejected(self) -> None:
        for host in ("", "   ", "evil.com", "127.0.0.1", "localhost"):
            with self.subTest(host=host):
                self.assertFalse(server._host_allowed(host, "/"))

    def test_reddit_path_restriction(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/r/ReverseEngineering/x"))
        self.assertTrue(server._host_allowed("old.reddit.com", "/r/gamehacks/comments/1/t"))
        self.assertFalse(server._host_allowed("reddit.com", "/r/all"))
        self.assertFalse(server._host_allowed("reddit.com", "/"))

    def test_reddit_json_suffix_still_matched(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/r/regames/comments/1/t.json"))


class UrlValidationTests(unittest.TestCase):
    def assertRejected(self, url: str) -> None:
        with self.assertRaises(ValueError):
            server._validate_url(url)

    def test_non_http_schemes_rejected(self) -> None:
        for url in (
            "ftp://github.com/x",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "",
        ):
            with self.subTest(url=url):
                self.assertRejected(url)

    def test_offallowlist_rejected(self) -> None:
        self.assertRejected("https://evil.com/x")

    def test_userinfo_rejected(self) -> None:
        self.assertRejected("https://user:pass@github.com/x")

    def test_non_standard_port_rejected(self) -> None:
        self.assertRejected("https://github.com:8080/x")

    def test_private_and_loopback_literal_rejected(self) -> None:
        for url in ("http://127.0.0.1/x", "http://localhost/x", "http://[::1]/x"):
            with self.subTest(url=url):
                self.assertRejected(url)


class SourceListTests(unittest.TestCase):
    def test_categories_cover_allowlist(self) -> None:
        listed = {domain for domains in server.DOMAIN_CATEGORIES.values() for domain in domains}
        self.assertEqual(listed, set(server.ALLOWED_DOMAINS))

    def test_requires_cookies_subset_of_allowlist(self) -> None:
        self.assertTrue(server.REQUIRES_COOKIES <= server.ALLOWED_DOMAINS)

    def test_list_supported_sources_shape(self) -> None:
        payload = server.list_supported_sources()
        self.assertIn("domains", payload)
        self.assertIn("requires_cookies", payload)
        self.assertIsInstance(payload["cookies"], dict)
        self.assertIn("present", payload["cookies"])
        self.assertIn("valid", payload["cookies"])
        self.assertIn("count", payload["cookies"])
        self.assertEqual(set(payload["domains"]), set(server.DOMAIN_CATEGORIES))

    def test_list_supported_sources_never_leaks_paths(self) -> None:
        import json as _json

        payload = server.list_supported_sources()
        serialized = _json.dumps(payload)
        resolved = str(server.Path(server.MCP_COOKIES_PATH).expanduser().resolve())
        self.assertNotIn(resolved, serialized)
        self.assertNotIn("cookies_path", serialized)


class ToolSurfaceTests(unittest.TestCase):
    def test_exactly_three_tools(self) -> None:
        registered = sorted(server.mcp._tool_manager._tools)
        self.assertEqual(
            registered,
            [
                "list_supported_sources",
                "read_thread_or_article",
                "search_reversing_knowledge",
            ],
        )


if __name__ == "__main__":
    unittest.main()
