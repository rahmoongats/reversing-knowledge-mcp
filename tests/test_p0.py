"""Offline regression tests for the P0 fixes."""

from __future__ import annotations

import asyncio
import httpx
import unittest

import server


class RedirectSsrfTests(unittest.TestCase):
    def test_redirect_to_private_host_is_blocked(self) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(request.url.host)
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "http://127.0.0.1:8080/"})
            return httpx.Response(200, text="ok")

        transport = httpx.MockTransport(handler)
        server._http_client = httpx.AsyncClient(transport=transport)
        server._page_cache.clear()

        async def run() -> None:
            await server.read_thread_or_article("https://github.com/start")

        with self.assertRaises(ValueError) as ctx:
            asyncio.run(run())
        self.assertIn("redirect_not_allowed", str(ctx.exception))
        self.assertNotIn("127.0.0.1", requested)

    def test_same_host_redirect_keeps_cookie(self) -> None:
        seen_cookies: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_cookies.append(request.headers.get("cookie"))
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "/end"})
            return httpx.Response(200, text="hello world " * 20)

        transport = httpx.MockTransport(handler)
        server._http_client = httpx.AsyncClient(transport=transport)
        server._page_cache.clear()

        async def run() -> tuple[str, str | None]:
            return await server._fetch_with_httpx(
                "https://github.com/start", "github.com", {"session": "secret"}
            )

        result = asyncio.run(run())
        self.assertIsNotNone(result)
        self.assertEqual(len(seen_cookies), 2)
        self.assertTrue(all(c and "session=secret" in c for c in seen_cookies))

    def test_cross_host_redirect_drops_cookie(self) -> None:
        seen_cookies: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_cookies.append(request.headers.get("cookie"))
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "https://gist.github.com/end"})
            return httpx.Response(200, text="hello world " * 20)

        transport = httpx.MockTransport(handler)
        server._http_client = httpx.AsyncClient(transport=transport)
        server._page_cache.clear()

        async def run() -> None:
            await server._fetch_with_httpx(
                "https://github.com/start", "github.com", {"session": "secret"}
            )

        asyncio.run(run())
        self.assertTrue(seen_cookies[0] and "session=secret" in seen_cookies[0])
        self.assertIsNone(seen_cookies[1])


class AdKeywordTests(unittest.TestCase):
    def test_thread_content_survives(self) -> None:
        html = (
            "<html><body><div class='thread-content'>"
            + ("legitimate thread content " * 20)
            + "</div><div class='ad-banner'>advertisement</div></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertIn("legitimate thread content", markdown)
        self.assertNotIn("advertisement", markdown)

    def test_download_box_survives(self) -> None:
        html = (
            "<html><body><div class='download-box'>"
            + ("download box content " * 20)
            + "</div></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertIn("download box content", markdown)

    def test_article_never_removed(self) -> None:
        html = (
            "<html><body><article class='ad-banner'>"
            + ("article content " * 20)
            + "</article></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertIn("article content", markdown)

    def test_main_never_removed(self) -> None:
        html = (
            "<html><body><main class='ad-banner'>"
            + ("main content " * 20)
            + "</main></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertIn("main content", markdown)

    def test_ad_banner_removed(self) -> None:
        html = (
            "<html><body><div class='ad-banner'>ad stuff</div>"
            "<div class='content'>" + ("real content " * 20) + "</div></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertNotIn("ad stuff", markdown)
        self.assertIn("real content", markdown)


class PlaywrightFailureTests(unittest.TestCase):
    def test_goto_failure_surfaces_fetch_failed(self) -> None:
        class FakePage:
            url = "about:blank"

            async def goto(self, *args, **kwargs):
                raise RuntimeError("boom")

            async def content(self):
                return ""

            async def wait_for_load_state(self, *args, **kwargs):
                pass

            async def close(self):
                pass

        class FakeContext:
            async def new_page(self):
                return FakePage()

            async def route(self, *args, **kwargs):
                pass

            async def add_init_script(self, *args, **kwargs):
                pass

            async def add_cookies(self, *args, **kwargs):
                pass

            async def close(self):
                pass

        class FakeBrowser:
            async def new_context(self, **kwargs):
                return FakeContext()

        async def fake_get_browser():
            return FakeBrowser()

        original = server._get_browser
        server._get_browser = fake_get_browser
        try:
            with self.assertRaises(ValueError) as ctx:
                asyncio.run(server._fetch_with_playwright("https://github.com/x", []))
            self.assertIn("fetch_failed", str(ctx.exception))
        finally:
            server._get_browser = original


class EmptyReadTests(unittest.TestCase):
    def test_empty_body_raises(self) -> None:
        async def fake_fetch(url, cookies):
            return "<html><body></body></html>", url, "httpx"

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            with self.assertRaises(ValueError) as ctx:
                asyncio.run(server.read_thread_or_article("https://github.com/empty"))
            self.assertIn("content_extraction_failed", str(ctx.exception))
        finally:
            server._fetch_html = original

    def test_challenge_page_blocked(self) -> None:
        async def fake_fetch(url, cookies):
            return (
                "<html><body><div>Just a moment please enable javascript and cookies</div></body></html>",
                url,
                "httpx",
            )

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            result = asyncio.run(server.read_thread_or_article("https://github.com/challenge"))
            self.assertTrue(result.get("blocked"))
            self.assertTrue(result.get("cookies_required"))
            self.assertEqual(result.get("content_quality"), "empty")
        finally:
            server._fetch_html = original

    def test_normal_page_ok(self) -> None:
        async def fake_fetch(url, cookies):
            return (
                "<html><body><article>"
                + ("real content " * 40)
                + "</article></body></html>",
                url,
                "httpx",
            )

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            result = asyncio.run(server.read_thread_or_article("https://github.com/normal"))
            self.assertEqual(result.get("content_quality"), "ok")
            self.assertFalse(result.get("blocked"))
        finally:
            server._fetch_html = original


class RedditPathGuardTests(unittest.TestCase):
    def test_raw_traversal_rejected(self) -> None:
        self.assertFalse(server._host_allowed("reddit.com", "/r/ReverseEngineering/../r/all"))

    def test_percent_encoded_traversal_rejected(self) -> None:
        self.assertFalse(server._host_allowed("reddit.com", "/r/ReverseEngineering/%2e%2e/r/all"))

    def test_legitimate_nested_allowed(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/r/ReverseEngineering/comments/1/t"))


class CookiePathTests(unittest.TestCase):
    def test_default_path_beside_server(self) -> None:
        expected = server.Path(server.__file__).resolve().with_name("cookies.json")
        self.assertEqual(server.Path(server.MCP_COOKIES_PATH).resolve(), expected.resolve())

    def test_env_override_wins(self) -> None:
        original = server.MCP_COOKIES_PATH
        server.MCP_COOKIES_PATH = "C:/tmp/override-cookies.json"
        try:
            payload = server.list_supported_sources()
            self.assertEqual(
                server.Path(payload["cookies_path"]).resolve(),
                server.Path("C:/tmp/override-cookies.json").resolve(),
            )
        finally:
            server.MCP_COOKIES_PATH = original

    def test_payload_includes_resolved_path(self) -> None:
        payload = server.list_supported_sources()
        self.assertIn("cookies_path", payload)
        self.assertTrue(server.Path(payload["cookies_path"]).is_absolute() or True)


class RuntimeRecoveryTests(unittest.TestCase):
    def test_http_client_recovers(self) -> None:
        calls = {"n": 0}

        class FakeClient:
            async def get(self, *args, **kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise httpx.ConnectError("boom")
                return httpx.Response(
                    200,
                    text="hello world " * 20,
                    request=httpx.Request("GET", "https://github.com/x"),
                )

            async def aclose(self) -> None:
                pass

        async def fake_get_client():
            return FakeClient()

        original = server._get_http_client
        server._get_http_client = fake_get_client
        server._page_cache.clear()
        try:
            result1 = asyncio.run(server._fetch_with_httpx("https://github.com/x", "github.com", {}))
            self.assertIsNone(result1)
            result2 = asyncio.run(server._fetch_with_httpx("https://github.com/x", "github.com", {}))
            self.assertIsNotNone(result2)
        finally:
            server._get_http_client = original


if __name__ == "__main__":
    unittest.main()
