"""Offline regression tests for the P0 fixes."""

from __future__ import annotations

import asyncio
import unittest

import _offline
import httpx

import server


def setUpModule() -> None:
    _offline.install()


def tearDownModule() -> None:
    _offline.uninstall()


def _ok(url: str, text: str = "hello world " * 20) -> httpx.Response:
    return httpx.Response(200, text=text, request=httpx.Request("GET", url))


class RedirectSsrfTests(unittest.TestCase):
    def test_redirect_to_private_host_is_blocked(self) -> None:
        requested: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested.append(request.url.host)
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "http://127.0.0.1/"})
            return _ok(str(request.url))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        server._http_client = client
        self.addCleanup(lambda: setattr(server, "_http_client", None))
        server._page_cache.clear()

        async def run() -> None:
            await server._fetch_with_httpx("https://github.com/start", "github.com", {})

        with self.assertRaises(ValueError) as ctx:
            asyncio.run(run())
        self.assertIn("redirect_not_allowed", str(ctx.exception))
        self.assertNotIn("127.0.0.1", requested)

    def test_same_host_redirect_keeps_cookie(self) -> None:
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("cookie"))
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "/end"})
            return _ok(str(request.url))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        server._http_client = client
        self.addCleanup(lambda: setattr(server, "_http_client", None))
        server._page_cache.clear()

        async def run():
            return await server._fetch_with_httpx(
                "https://github.com/start", "github.com", {"session": "secret"}
            )

        self.assertIsNotNone(asyncio.run(run()))
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(c and "session=secret" in c for c in seen))

    def test_cross_subdomain_redirect_keeps_cookie(self) -> None:
        """A .unknowncheats.me cookie must survive www -> apex."""
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("cookie"))
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "https://unknowncheats.me/end"})
            return _ok(str(request.url))

        server._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        server._page_cache.clear()
        cookies = [
            {
                "name": "session",
                "value": "secret",
                "domain": ".unknowncheats.me",
                "path": "/",
                "secure": True,
            }
        ]

        async def run():
            return await server._fetch_with_httpx(
                "https://www.unknowncheats.me/start", "www.unknowncheats.me", cookies
            )

        self.assertIsNotNone(asyncio.run(run()))
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(c and "session=secret" in c for c in seen))

    def test_cookie_not_sent_to_unrelated_host(self) -> None:
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("cookie"))
            if request.url.path == "/start":
                return httpx.Response(302, headers={"location": "https://stackoverflow.com/end"})
            return _ok(str(request.url))

        server._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        server._page_cache.clear()
        cookies = [{"name": "session", "value": "secret", "domain": "github.com", "path": "/"}]

        async def run():
            return await server._fetch_with_httpx("https://github.com/start", "github.com", cookies)

        asyncio.run(run())
        self.assertIsNotNone(seen[0])
        self.assertIsNone(seen[1])

    def test_secure_cookie_not_sent_over_http(self) -> None:
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers.get("cookie"))
            return _ok(str(request.url))

        server._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        server._page_cache.clear()
        cookies = [
            {
                "name": "session",
                "value": "secret",
                "domain": "github.com",
                "path": "/",
                "secure": True,
            }
        ]

        async def run():
            return await server._fetch_with_httpx("http://github.com/x", "github.com", cookies)

        asyncio.run(run())
        self.assertIsNone(seen[0])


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
        async def fake_fetch(url, cookies, deadline=None):
            return "<html><body></body></html>", url, "httpx", {}

        original = server._fetch_html
        server._fetch_html = fake_fetch
        server._page_cache.clear()
        try:
            with self.assertRaises(server.ToolError) as ctx:
                asyncio.run(server.read_thread_or_article("https://github.com/empty"))
            self.assertIn("content_extraction_failed", str(ctx.exception))
        finally:
            server._fetch_html = original

    def test_challenge_page_blocked_without_leaking_content(self) -> None:
        async def fake_fetch(url, cookies, deadline=None):
            return (
                "<html><head><title>Just a moment...</title></head><body>"
                "Just a moment please enable javascript and cookies</body></html>",
                url,
                "httpx",
                {"cf-mitigated": "challenge"},
            )

        async def fake_playwright(url, cookies, deadline=None):
            raise RuntimeError("playwright_not_installed: skipped in test")

        original = server._fetch_html
        original_pw = server._fetch_with_playwright
        server._fetch_html = fake_fetch
        server._fetch_with_playwright = fake_playwright
        server._page_cache.clear()
        try:
            result = asyncio.run(server.read_thread_or_article("https://github.com/challenge"))
            self.assertTrue(result.get("blocked"))
            self.assertEqual(result.get("content_markdown"), "")
            self.assertEqual(result.get("content_quality"), "empty")
            self.assertTrue(result.get("blocked_reason"))
        finally:
            server._fetch_html = original
            server._fetch_with_playwright = original_pw

    def test_normal_page_ok(self) -> None:
        async def fake_fetch(url, cookies, deadline=None):
            return (
                "<html><body><article>" + ("real content " * 40) + "</article></body></html>",
                url,
                "httpx",
                {},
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

    def test_double_encoded_traversal_rejected(self) -> None:
        self.assertFalse(server._host_allowed("reddit.com", "/r/gamehacks/%252e%252e/all"))

    def test_backslash_traversal_rejected(self) -> None:
        self.assertFalse(server._host_allowed("reddit.com", "/r/gamehacks/\\..\\all"))
        self.assertFalse(server._host_allowed("reddit.com", "/r/gamehacks/%5c..%5call"))

    def test_double_slash_rejected(self) -> None:
        self.assertFalse(server._host_allowed("reddit.com", "/r/gamehacks//all"))

    def test_uppercase_allowed(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/R/GameHacks/comments/1/t"))

    def test_json_suffix_allowed(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/r/regames/comments/1/t.json"))

    def test_legitimate_nested_allowed(self) -> None:
        self.assertTrue(server._host_allowed("reddit.com", "/r/ReverseEngineering/comments/1/t"))


class CookieStatusTests(unittest.TestCase):
    def test_default_path_in_config_dir(self) -> None:
        expected = server.Path(server._default_cookies_path())
        self.assertEqual(server.Path(server.MCP_COOKIES_PATH).resolve(), expected.resolve())

    def test_status_reports_validity_and_count(self) -> None:
        status = server._cookies_file_status()
        self.assertEqual(set(status), {"present", "valid", "count"})
        self.assertIsInstance(status["count"], int)

    def test_list_supported_sources_has_no_path_keys(self) -> None:
        payload = server.list_supported_sources()
        for key in payload:
            self.assertNotIn("path", key.lower())


class RuntimeRecoveryTests(unittest.TestCase):
    def test_http_client_recovers(self) -> None:
        calls = {"n": 0}

        class _FakeStreamResponse:
            status_code = 200
            headers = {"content-type": "text/html"}
            url = "https://github.com/x"
            encoding = "utf-8"

            async def aiter_bytes(self):
                yield (b"<html><body><article>" + (b"x " * 200) + b"</article></body></html>")

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class FakeClient:
            def stream(self, method, url, **kwargs):
                calls["n"] += 1
                if calls["n"] <= 2:
                    raise httpx.ConnectError("boom")
                return _FakeStreamResponse()

            async def aclose(self) -> None:
                pass

        async def fake_get_client():
            return FakeClient()

        original = server._get_http_client
        server._get_http_client = fake_get_client
        server._page_cache.clear()
        try:
            result1 = asyncio.run(
                server._fetch_with_httpx("https://github.com/x", "github.com", {})
            )
            self.assertIsNone(result1)
            result2 = asyncio.run(
                server._fetch_with_httpx("https://github.com/x", "github.com", {})
            )
            self.assertIsNotNone(result2)
        finally:
            server._get_http_client = original

    def test_transport_error_does_not_reset_shared_client(self) -> None:
        shared = {"client": None}

        class _FakeStreamResponse:
            def __init__(self, url):
                self.status_code = 200
                self.headers = {"content-type": "text/html"}
                self.url = url
                self.encoding = "utf-8"

            async def aiter_bytes(self):
                yield (
                    "<html><body><article>" + ("word " * 60) + "</article></body></html>"
                ).encode()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class FakeClient:
            def __init__(self):
                self.fail = True

            def stream(self, method, url, **kwargs):
                if "bad" in str(url):
                    raise httpx.ConnectError("boom")
                return _FakeStreamResponse(str(url))

            async def aclose(self) -> None:
                pass

        client = FakeClient()

        async def fake_get_client():
            shared["client"] = client
            return client

        async def run() -> tuple[object, object]:
            original = server._get_http_client
            server._get_http_client = fake_get_client
            try:
                good = asyncio.create_task(
                    server._fetch_with_httpx("https://github.com/good", "github.com", {})
                )
                bad = asyncio.create_task(
                    server._fetch_with_httpx("https://github.com/bad", "github.com", {})
                )
                return await good, await bad
            finally:
                server._get_http_client = original

        good, bad = asyncio.run(run())
        self.assertIsNotNone(good)
        self.assertIsNone(bad)
        self.assertIs(shared["client"], client)


class HttpsRequiredTests(unittest.TestCase):
    def test_http_cookie_host_rejected(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            server._validate_url("http://unknowncheats.me/x")
        self.assertIn("https_required", str(ctx.exception))

    def test_https_cookie_host_allowed(self) -> None:
        server._validate_url("https://unknowncheats.me/x")


class MarkdownExtractionTests(unittest.TestCase):
    def test_code_fence_blank_lines_preserved(self) -> None:
        html = (
            "<html><body><article><pre><code>x = 1\n\n\ny = 2</code></pre>"
            + ("word " * 60)
            + "</article></body></html>"
        )
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertIn("x = 1", markdown)
        self.assertIn("y = 2", markdown)
        self.assertIn("\n\n\n", markdown)

    def test_truncation_marks_and_closes_fence(self) -> None:
        original = server.MCP_MAX_CONTENT_CHARS
        server.MCP_MAX_CONTENT_CHARS = 1000
        try:
            html = (
                "<article><pre><code>" + ("long line of code\n" * 500) + "</code></pre></article>"
            )
            markdown, _title, _byline, truncated = server._clean_html_to_markdown(html)
            self.assertTrue(truncated)
            self.assertTrue(markdown.endswith("… [truncated]"))
            self.assertEqual(markdown.count("```") % 2, 0)
        finally:
            server.MCP_MAX_CONTENT_CHARS = original

    def test_javascript_link_stripped(self) -> None:
        html = '<article><a href="javascript:alert(1)">click</a>' + ("word " * 60) + "</article>"
        markdown, *_ = server._clean_html_to_markdown(html)
        self.assertNotIn("javascript:", markdown)
        self.assertIn("click", markdown)

    def test_relative_link_resolved(self) -> None:
        html = '<article><a href="/rel">link</a>' + ("word " * 60) + "</article>"
        markdown, *_ = server._clean_html_to_markdown(html, "https://example.com/page")
        self.assertIn("https://example.com/rel", markdown)

    def test_image_alt_and_url_kept(self) -> None:
        html = (
            '<article><img src="https://example.com/i.png" alt="diagram">'
            + ("word " * 60)
            + "</article>"
        )
        markdown, *_ = server._clean_html_to_markdown(html, "https://example.com/page")
        self.assertIn("diagram", markdown)
        self.assertIn("https://example.com/i.png", markdown)


if __name__ == "__main__":
    unittest.main()
