import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import subbgm as s

class Tests(unittest.TestCase):
    def test_domain_validation(self):
        self.assertEqual(s.domain_name(" EXAMPLE.COM. "), "example.com")
        for bad in ["https://example.com", "127.0.0.1", "*.example.com", "-bad.com", "com", "a..com"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.domain_name(bad)
    def test_scope(self):
        self.assertEqual(s.valid_children(["a.example.com", "A.EXAMPLE.COM.", "example.com",
            "evil-example.com", "a.example.com.evil.net", "*.example.com", "b.a.example.com", None], "example.com"),
            {"a.example.com", "b.a.example.com"})
    @patch("subbgm.fetch_json")
    def test_subdomaincenter(self, fetch):
        fetch.return_value = ["a.example.com", "b.example.com", "a.example.com", {}]
        self.assertEqual(s.subdomaincenter("example.com", 2, 1), ({"a.example.com", "b.example.com"}, None))
    @patch("subbgm.fetch_json")
    def test_certspotter(self, fetch):
        fetch.side_effect = [[{"id": "5", "dns_names": ["a.example.com"]}],
                             [{"id": "9", "dns_names": ["b.example.com"]}], []]
        self.assertEqual(s.certspotter("example.com", 2, 5), ({"a.example.com", "b.example.com"}, None))
        self.assertIn("after=5", fetch.call_args_list[1].args[0])
    @patch("subbgm.fetch_json")
    def test_rate_limit_partial(self, fetch):
        fetch.side_effect = [[{"id": "5", "dns_names": ["a.example.com"]}],
                             HTTPError("https://api.certspotter.com", 429, "rate limit", None, None)]
        names, warning = s.certspotter("example.com", 2, 5)
        self.assertEqual(names, {"a.example.com"})
        self.assertIn("429", warning)
    @patch.dict(s.SOURCES, {"subdomaincenter": lambda *_: ({"a.example.com"}, None),
                            "certspotter": lambda *_: ({"a.example.com", "b.example.com"}, None)})
    def test_aggregate(self):
        hits, warnings, count = s.discover("example.com", ("subdomaincenter", "certspotter"), 2, 5)
        self.assertEqual(hits["a.example.com"], {"subdomaincenter", "certspotter"})
        self.assertEqual(hits["b.example.com"], {"certspotter"})
        self.assertEqual((warnings, count), ([], 2))
    @patch.dict(s.SOURCES, {"subdomaincenter": lambda *_: (_ for _ in ()).throw(ValueError("bad JSON")),
                            "certspotter": lambda *_: ({"a.example.com"}, None)})
    def test_source_failure(self):
        hits, warnings, count = s.discover("example.com", ("subdomaincenter", "certspotter"), 2, 5)
        self.assertEqual((set(hits), count), ({"a.example.com"}, 1))
        self.assertIn("bad JSON", warnings[0])
    def test_json(self):
        import json
        row = next(s.format_records([("example.com", "a.example.com", {"subdomaincenter"})], True))
        self.assertEqual(json.loads(row)["host"], "a.example.com")

class SearchTests(unittest.TestCase):
    def test_extract_host_only(self):
        records = [{"link":"https://a.example.com/path"},
                   {"link":"https://external.test/a.example.com"},
                   {"link":"javascript:alert(1)"}, {"link":"bad"},
                   {"link":"https://a.example.com.evil.test/"}]
        self.assertEqual(s.valid_children(s.result_hosts(records,"link"), "example.com"),
                         {"a.example.com"})

    @patch.dict(s.os.environ, {"SERPAPI_KEY":"fake-test-key"})
    @patch("subbgm.fetch_json")
    def test_google_bing_duckduckgo(self, fetch):
        fetch.return_value = {"organic_results":[{"link":"https://a.example.com/page"}]}
        for engine in ("google","bing","duckduckgo"):
            with self.subTest(engine=engine):
                names, warning = s.SEARCH_ENGINES[engine]("example.com", 5, 1)
                self.assertEqual((names,warning), ({"a.example.com"},None))
                self.assertIn("engine="+engine, fetch.call_args.args[0])

    @patch.dict(s.os.environ, {"BRAVE_SEARCH_API_KEY":"fake-test-key"})
    @patch("subbgm.fetch_json")
    def test_brave(self, fetch):
        fetch.return_value = {"web":{"results":[{"url":"https://b.example.com"}]}}
        self.assertEqual(s.brave_search("example.com",5,1), ({"b.example.com"},None))
        self.assertEqual(fetch.call_args.kwargs["extra_headers"], {"X-Subscription-Token":"fake-test-key"})

    @patch.dict(s.os.environ, {}, clear=True)
    def test_missing_key(self):
        for engine in s.SEARCH_ENGINES:
            with self.subTest(engine=engine), self.assertRaises(ValueError):
                s.SEARCH_ENGINES[engine]("example.com",5,1)

    @patch("subbgm.discover")
    def test_cli_find_only(self, discover):
        discover.return_value=({"a.example.com":{"google"}}, [], 1)
        self.assertEqual(s.main(["-d","example.com","-f","google","--search-only","-silent"]),0)
        self.assertEqual(discover.call_args.args[1], ("google",))

    @patch.dict(s.os.environ, {}, clear=True)
    @patch("subbgm.discover")
    def test_cli_find_combines(self, discover):
        discover.return_value=({}, [], 6)
        self.assertEqual(s.main(["-d","example.com","-f","google,bing","-silent"]),0)
        self.assertEqual(discover.call_args.args[1], ("subdomaincenter", "certspotter", "urlscan", "hackertarget", "google", "bing"))

class CLISafetyTests(unittest.TestCase):
    @patch("subbgm.discover")
    def test_new_output_and_no_overwrite(self, discover):
        import tempfile
        from pathlib import Path
        discover.return_value = ({"a.example.com":{"subdomaincenter"}}, [], 1)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out.txt"
            self.assertEqual(s.main(["-d","example.com","-o",str(output),"-silent"]),0)
            self.assertEqual(output.read_text(), "a.example.com\n")
            with self.assertRaises(SystemExit):
                s.main(["-d","example.com","-o",str(output)])
            self.assertEqual(output.read_text(), "a.example.com\n")

    @patch("subbgm.discover")
    def test_all_failed_no_output(self, discover):
        import tempfile
        from pathlib import Path
        discover.return_value = ({}, ["provider failed"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out.txt"
            self.assertEqual(s.main(["-d","example.com","-o",str(output),"-silent"]),2)
            self.assertFalse(output.exists())

    @patch("subbgm.discover")
    def test_invalid_options(self, discover):
        for args in (["-d","ftp://example.com"], ["-d","example.com","-f","unsupported"],
                     ["-d","example.com","--search-only"], ["-d","example.com","--timeout","0"]):
            with self.subTest(args=args), self.assertRaises(SystemExit):
                s.main(args)
        discover.assert_not_called()

    def test_no_redirect(self):
        self.assertIsNone(s.NoRedirect().redirect_request(None,None,302,None,{}, "https://example.org"))

class FinalReviewTests(unittest.TestCase):
    @patch("subbgm.build_opener")
    def test_no_network_to_other_hosts(self, opener):
        for url in ("http://api.subdomain.center/", "https://example.com/", "https://api.subdomain.center.evil.test/",
                    "https://api.subdomain.center@example.com/", "https://api.subdomain.center:444/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                s.fetch_json(url, 1)
        opener.assert_not_called()

    @patch("subbgm.build_opener")
    def test_response_byte_limit(self, opener):
        with patch.object(s, "MAX_BYTES", 8):
            reader = opener.return_value.open.return_value.__enter__.return_value
            reader.read.return_value = b"x" * 9
            with self.assertRaisesRegex(ValueError, "response exceeded"):
                s.fetch_json("https://api.subdomain.center/", 1)
            reader.read.assert_called_once_with(9)

    def test_secret_safe_network_error(self):
        from urllib.error import URLError
        self.assertNotIn("example-test-secret", s.describe_error(URLError("example-test-secret")))

    @patch("subbgm.discover")
    def test_help_aliases_no_network(self, discover):
        import io
        from contextlib import redirect_stdout
        for flag in ("-h", "--help", "—help", "–help"):
            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(SystemExit) as ctx:
                s.main([flag])
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("Examples:", output.getvalue())
            self.assertIn("SERPAPI_KEY", output.getvalue())
        discover.assert_not_called()

    @patch("subbgm.discover")
    def test_oversize_list(self, discover):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "domains.txt"
            file.write_bytes(b"x" * 65537)
            with self.assertRaises(SystemExit):
                s.main(["-dL", str(file)])
        discover.assert_not_called()

if __name__ == "__main__":
    unittest.main()
