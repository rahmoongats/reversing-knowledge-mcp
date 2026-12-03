"""Spec-level P0 tests: MCP boundary errors, search coverage, blocking, deadline, pagination."""

from __future__ import annotations

import asyncio
import unittest

import _offline

import server


def setUpModule() -> None:
    _offline.install()


def tearDownModule() -> None:
    _offline.uninstall()


class ToolBoundaryTests(unittest.TestCase):
    def _run_boundary(self, name: str, arguments: dict) -> str:
        async def run() -> str:
            try:
                result = await asyncio.wait_for(server.mcp.call_tool(name, arguments), timeout=8)
            except Exception as exc:
                return str(exc)
            if isinstance(result, tuple):
                return " ".join(str(part) for part in result)
            is_error = getattr(result, "isError", None)
            if is_error is not None:
                self.assertTrue(is_error, f"expected isError for {name}")
            text = str(getattr(result, "content", "")) + str(
                getattr(result, "structuredContent", "")
            )
            return text or str(result)

        return asyncio.run(run())

    def test_offallowlist_read_is_tool_error(self) -> None:
        text = self._run_boundary("read_thread_or_article", {"url": "https://evil.com/x"})
        self.assertIn("url_not_allowed", text)
        self.assertIn("list_supported_sources", text)

    def test_nonstandard_port_read_is_tool_error(self) -> None:
        text = self._run_boundary("read_thread_or_article", {"url": "https://github.com:8080/x"})
        self.assertIn("url_not_allowed", text)

    def test_search_bad_domain_is_tool_error(self) -> None:
        text = self._run_boundary(
            "search_reversing_knowledge", {"query": "test", "domain": "evil.com"}
        )
        self.assertIn("domain_not_allowed", text)


class SearchCoverageTests(unittest.TestCase):
    def test_priority_domain_queried_first(self) -> None:
        queries: list[str] = []

        async def fake_ddg(search_query: str, max_results: int = 10):
            queries.append(search_query)
            if "unknowncheats.me" in search_query:
                return [
                    {
                        "title": "UC thread",
                        "href": "https://www.unknowncheats.me/forum/thread-1.html",
                        "body": "uc snippet",
                    }
                ]
            return []

        original = server._ddg_search
        server._ddg_search = fake_ddg
        try:
            payload = asyncio.run(server.search_reversing_knowledge("find me"))
        finally:
            server._ddg_search = original

        self.assertTrue(queries)
        self.assertTrue(
            queries[0].startswith("site:unknowncheats.me "),
            f"first query was {queries[0]!r}",
        )
        self.assertIsInstance(payload, dict)
        for key in ("results", "searched_domains", "skipped_domains", "warnings"):
            self.assertIn(key, payload)

    def test_all_backends_fail_raises_not_empty(self) -> None:
        async def fake_ddg(search_query: str, max_results: int = 10):
            raise RuntimeError("backend down")

        original = server._ddg_search
        server._ddg_search = fake_ddg
        try:
            with self.assertRaises(server.ToolError) as ctx:
                asyncio.run(server.search_reversing_knowledge("find me"))
            self.assertIn("search_backend_unavailable", str(ctx.exception))
        finally:
            server._ddg_search = original


class BlockDetectionTests(unittest.TestCase):
    def test_verifying_you_are_human_detected(self) -> None:
        html = "<html><head><title>Verifying you are human</title></head><body></body></html>"
        self.assertIsNotNone(server._detect_block(html, {}, "Verifying you are human"))

    def test_cloudflare_analytics_script_not_blocked(self) -> None:
        html = (
            "<html><head><title>Normal Article</title></head><body>"
            "<script src='https://static.cloudflareinsights.com/beacon.min.js'></script>"
            "<article>" + ("real content " * 50) + "</article></body></html>"
        )
        self.assertIsNone(server._detect_block(html, {}, "Normal Article"))

    def test_cf_mitigated_header_wins(self) -> None:
        html = "<html><body>normal</body></html>"
        self.assertEqual(
            server._detect_block(html, {"cf-mitigated": "challenge"}, "Normal"),
            "cloudflare_challenge",
        )


class ReadDeadlineTests(unittest.TestCase):
    def test_slow_fetch_times_out(self) -> None:
        async def slow_fetch(url, cookies, deadline=None):
            await asyncio.sleep(5)
            return (
                "<html><body><article>" + ("x " * 200) + "</article></body></html>",
                url,
                "httpx",
                {},
            )

        original_fetch = server._fetch_html
        original_deadline = server.MCP_READ_DEADLINE
        server._fetch_html = slow_fetch
        server.MCP_READ_DEADLINE = 1
        server._page_cache.clear()
        try:
            with self.assertRaises(server.ToolError) as ctx:
                asyncio.run(server.read_thread_or_article("https://github.com/slow"))
            self.assertIn("read_deadline_exceeded", str(ctx.exception))
        finally:
            server._fetch_html = original_fetch
            server.MCP_READ_DEADLINE = original_deadline


class PaginationTests(unittest.TestCase):
    def test_page_two_resolves_to_real_page_two(self) -> None:
        async def fake_fetch(url, cookies, deadline=None):
            if "page=2" in url:
                body = "this is page two content " * 40
            else:
                body = "this is page one content " * 40
            return (
                f"<html><body><article>{body}</article></body></html>",
                url,
                "httpx",
                {},
            )

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            result = asyncio.run(server.read_thread_or_article("https://github.com/thread", page=2))
            self.assertEqual(result["page_requested"], 2)
            self.assertEqual(result["page_returned"], 2)
            self.assertIn("page two content", result["content_markdown"])
        finally:
            server._fetch_html = original

    def test_unresolved_page_never_labels_page_one_as_two(self) -> None:
        async def fake_fetch(url, cookies, deadline=None):
            body = "identical content " * 40
            return (
                f"<html><body><article>{body}</article></body></html>",
                url,
                "httpx",
                {},
            )

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            with self.assertRaises(server.ToolError) as ctx:
                asyncio.run(server.read_thread_or_article("https://github.com/thread", page=2))
            self.assertIn("page_not_found", str(ctx.exception))
        finally:
            server._fetch_html = original

    def test_reddit_page_two_errors(self) -> None:
        async def fake_fetch(url, cookies, deadline=None):
            body = "reddit content " * 40
            return (
                f"<html><body><article>{body}</article></body></html>",
                url,
                "httpx",
                {},
            )

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            with self.assertRaises(server.ToolError) as ctx:
                asyncio.run(
                    server.read_thread_or_article(
                        "https://www.reddit.com/r/gamehacks/comments/1/t", page=2
                    )
                )
            self.assertIn("page_not_found", str(ctx.exception))
        finally:
            server._fetch_html = original


if __name__ == "__main__":
    unittest.main()
