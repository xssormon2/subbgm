"""Deterministic regression tests; no real network or real credentials."""
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

import subbgm as s

ROOT = "example.com"
HOST = "a.example.com"
FAKE_KEY = "synthetic-test-token-not-a-real-key"


class OfflineTest(unittest.TestCase):
    def setUp(self):
        # Fail closed if a test unexpectedly attempts real provider access.
        guard = patch.object(s, "build_opener", side_effect=AssertionError("Unexpected network access"))
        guard.start()
        self.addCleanup(guard.stop)

    def cli(self, args, result=None):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(s, "discover", return_value=result if result is not None else ({HOST: {"subdomaincenter"}}, [], 1)) as discover:
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = s.main(args)
                except SystemExit as exc:
                    code = exc.code
        return code, out.getvalue(), err.getvalue(), discover


class DomainTests(OfflineTest):
    def test_idna(self):
        self.assertEqual(s.domain_name("bücher.example"), "xn--bcher-kva.example")

    def test_max_label(self):
        self.assertEqual(s.domain_name("a" * 63 + ".example"), "a" * 63 + ".example")

    def test_overlong_label(self):
        with self.assertRaises(ValueError):
            s.domain_name("a" * 64 + ".example")

    def test_max_domain(self):
        name = ".".join(["a" * 63] * 3 + ["b" * 61])
        self.assertEqual(len(name), 253)
        self.assertEqual(s.domain_name(name), name)

    def test_overlong_domain(self):
        with self.assertRaises(ValueError):
            s.domain_name(".".join(["a" * 63] * 3 + ["b" * 62]))

    def test_trailing_hyphen(self):
        with self.assertRaises(ValueError):
            s.domain_name("bad-.example")

    def test_underscore(self):
        with self.assertRaises(ValueError):
            s.domain_name("_bad.example")

    def test_ipv6(self):
        with self.assertRaises(ValueError):
            s.domain_name("2001:db8::1")

    def test_port(self):
        with self.assertRaises(ValueError):
            s.domain_name("example.com:443")

    def test_url_path(self):
        with self.assertRaises(ValueError):
            s.domain_name("example.com/path")

    def test_control_character(self):
        with self.assertRaises(ValueError):
            s.domain_name("a\n.example.com")

    def test_shell_punctuation(self):
        with self.assertRaises(ValueError):
            s.domain_name("example.com;echo")

    def test_empty(self):
        with self.assertRaises(ValueError):
            s.domain_name(" ")

    def test_invalid_unicode(self):
        with self.assertRaises(ValueError):
            s.domain_name("a\ud800.example")

    def test_scope_case_dedup(self):
        self.assertEqual(s.valid_children([HOST, " A.EXAMPLE.COM. "], ROOT), {HOST})

    def test_scope_prefix_trick(self):
        self.assertEqual(s.valid_children(["fakeexample.com", "a.example.com.invalid"], ROOT), set())

    def test_scope_nested(self):
        self.assertEqual(s.valid_children(["x.y.example.com"], ROOT), {"x.y.example.com"})

    def test_scope_non_strings(self):
        self.assertEqual(s.valid_children([None, 1, {}, [], True], ROOT), set())


class TransportTests(OfflineTest):
    def request(self, payload, **kwargs):
        with patch.object(s, "build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.read.return_value = payload
            result = s.fetch_json("https://api.subdomain.center/", 7, **kwargs)
            return result, opener, response

    def test_json_list(self):
        result, _, _ = self.request(b'[{"name":"a"}]')
        self.assertEqual(result, [{"name": "a"}])

    def test_json_dict(self):
        result, _, _ = self.request(b'{"ok":true}', expected=dict)
        self.assertEqual(result, {"ok": True})

    def test_wrong_json_type(self):
        with self.assertRaisesRegex(ValueError, "unexpected JSON"):
            self.request(b'{}')

    def test_bad_json(self):
        with self.assertRaises(json.JSONDecodeError):
            self.request(b'not json')

    def test_timeout_forwarded(self):
        _, opener, _ = self.request(b'[]')
        self.assertEqual(opener.return_value.open.call_args.kwargs["timeout"], 7)

    def test_bounded_read(self):
        _, _, response = self.request(b'[]')
        response.read.assert_called_once_with(s.MAX_BYTES + 1)

    def test_authorization_header(self):
        _, opener, _ = self.request(b'[]', token=FAKE_KEY)
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer " + FAKE_KEY)

    def test_default_headers(self):
        _, opener, _ = self.request(b'[]')
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header("Accept"), "application/json")
        self.assertEqual(request.get_header("User-agent"), "subbgm/" + s.VERSION)
        self.assertIsNone(request.get_header("Authorization"))

    def test_extra_header(self):
        _, opener, _ = self.request(b'[]', extra_headers={"X-Subscription-Token": FAKE_KEY})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header("X-subscription-token"), FAKE_KEY)

    def test_redirect_handler_installed(self):
        _, opener, _ = self.request(b'[]')
        self.assertIsInstance(opener.call_args.args[0], s.NoRedirect)

    def test_reject_embedded_credentials(self):
        with self.assertRaises(ValueError):
            s.fetch_json("https://user:password@api.subdomain.center/", 1)

    def test_reject_localhost(self):
        with self.assertRaises(ValueError):
            s.fetch_json("https://127.0.0.1/", 1)

    def test_reject_non_http_scheme(self):
        with self.assertRaises(ValueError):
            s.fetch_json("file:///etc/passwd", 1)

    def test_reject_alternate_port(self):
        with self.assertRaises(ValueError):
            s.fetch_json("https://api.subdomain.center:443/", 1)

    def test_rate_limit_redacts_url(self):
        exc = HTTPError("https://serpapi.com/?api_key=" + FAKE_KEY, 429, FAKE_KEY, None, None)
        self.assertEqual(s.describe_error(exc), "HTTP 429 (rate limited)")

    def test_io_error_redacts_secret(self):
        self.assertNotIn(FAKE_KEY, s.describe_error(OSError(FAKE_KEY)))


class ProviderTests(OfflineTest):
    def test_subdomaincenter_query(self):
        with patch.object(s, "fetch_json", return_value=[]) as fetch:
            self.assertEqual(s.subdomaincenter(ROOT, 4, 5), (set(), None))
            query = parse_qs(urlsplit(fetch.call_args.args[0]).query)
            self.assertEqual(query, {"domain": [ROOT]})

    def test_subdomaincenter_malformed_entries(self):
        with patch.object(s, "fetch_json", return_value=[None, 5, {"name_value": 3}, HOST]):
            self.assertEqual(s.subdomaincenter(ROOT, 1, 1), ({HOST}, None))

    def test_certspotter_empty(self):
        with patch.object(s, "fetch_json", return_value=[]) as fetch:
            self.assertEqual(s.certspotter(ROOT, 1, 5), (set(), None))
            self.assertEqual(fetch.call_count, 1)

    def test_certspotter_limit(self):
        with patch.object(s, "fetch_json", return_value=[{"id": "1", "dns_names": [HOST]}]) as fetch:
            names, warning = s.certspotter(ROOT, 1, 1)
            self.assertEqual(names, {HOST})
            self.assertIn("page limit", warning)
            self.assertEqual(fetch.call_count, 1)

    def test_certspotter_repeated_cursor(self):
        with patch.object(s, "fetch_json", return_value=[{"id": "1", "dns_names": [HOST]}]) as fetch:
            names, warning = s.certspotter(ROOT, 1, 5)
            self.assertEqual(names, {HOST})
            self.assertIn("repeated", warning)
            self.assertEqual(fetch.call_count, 2)

    def test_certspotter_missing_cursor(self):
        with patch.object(s, "fetch_json", return_value=[{"dns_names": [HOST]}]):
            names, warning = s.certspotter(ROOT, 1, 5)
            self.assertEqual(names, {HOST})
            self.assertIn("missing", warning)

    def test_certspotter_first_page_error(self):
        with patch.object(s, "fetch_json", side_effect=URLError("offline")):
            with self.assertRaises(URLError):
                s.certspotter(ROOT, 1, 5)

    def test_certspotter_token(self):
        with patch.dict(s.os.environ, {"CERTSPOTTER_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value=[]) as fetch:
                s.certspotter(ROOT, 1, 1)
                self.assertEqual(fetch.call_args.args[2], FAKE_KEY)
                self.assertNotIn(FAKE_KEY, fetch.call_args.args[0])

    def test_serpapi_query(self):
        with patch.dict(s.os.environ, {"SERPAPI_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={}) as fetch:
                self.assertEqual(s.serp_search("google", ROOT, 2, 1), (set(), None))
                self.assertEqual(parse_qs(urlsplit(fetch.call_args.args[0]).query),
                                 {"engine": ["google"], "q": ["site:" + ROOT], "api_key": [FAKE_KEY]})

    def test_serpapi_error_redacted(self):
        with patch.dict(s.os.environ, {"SERPAPI_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={"error": FAKE_KEY}):
                with self.assertRaises(ValueError) as err:
                    s.serp_search("bing", ROOT, 1, 1)
                self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_serpapi_network_error_redacted(self):
        with patch.dict(s.os.environ, {"SERPAPI_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", side_effect=URLError(FAKE_KEY)):
                with self.assertRaises(ValueError) as err:
                    s.serp_search("duckduckgo", ROOT, 1, 1)
                self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_brave_error_redacted(self):
        with patch.dict(s.os.environ, {"BRAVE_SEARCH_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={"error": FAKE_KEY}):
                with self.assertRaises(ValueError) as err:
                    s.brave_search(ROOT, 1, 1)
                self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_brave_bad_web_field(self):
        with patch.dict(s.os.environ, {"BRAVE_SEARCH_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={"web": []}):
                with self.assertRaisesRegex(ValueError, "unexpected Brave"):
                    s.brave_search(ROOT, 1, 1)

    def test_search_results_wrong_type(self):
        with self.assertRaises(ValueError):
            s.result_hosts({}, "link")

    def test_search_results_malformed_urls(self):
        entries = [None, 5, {"link": None}, {"link": "https://["}, {"link": "ftp://a.example.com"}]
        self.assertEqual(s.result_hosts(entries, "link"), set())

    def test_search_results_no_target_request(self):
        with patch.object(s, "fetch_json") as fetch:
            self.assertEqual(s.result_hosts([{"url": "https://a.example.com:443/page"}], "url"), {HOST})
            fetch.assert_not_called()


class DiscoveryTests(OfflineTest):
    def test_all_sources_fail(self):
        def failure(*_):
            raise URLError("offline")
        with patch.dict(s.SOURCES, {"subdomaincenter": failure, "certspotter": failure}):
            hits, warnings, succeeded = s.discover(ROOT, ("subdomaincenter", "certspotter"), 1, 1)
            self.assertEqual((dict(hits), succeeded), ({}, 0))
            self.assertEqual(len(warnings), 2)

    def test_partial_provider_warning(self):
        with patch.dict(s.SOURCES, {"subdomaincenter": lambda *_: ({HOST}, "incomplete")}):
            hits, warnings, succeeded = s.discover(ROOT, ("subdomaincenter",), 1, 1)
            self.assertEqual(hits[HOST], {"subdomaincenter"})
            self.assertEqual((warnings, succeeded), (["subdomaincenter: incomplete"], 1))

    def test_filters_provider_noise(self):
        with patch.dict(s.SOURCES, {"subdomaincenter": lambda *_: ({HOST, ROOT, "*.example.com", "evil.test"}, None)}):
            hits, _, _ = s.discover(ROOT, ("subdomaincenter",), 1, 1)
            self.assertEqual(set(hits), {HOST})

    def test_empty_success(self):
        with patch.dict(s.SOURCES, {"subdomaincenter": lambda *_: (set(), None)}):
            self.assertEqual(s.discover(ROOT, ("subdomaincenter",), 1, 1), ({}, [], 1))

    def test_mocked_end_to_end(self):
        # Exercise real CLI, source dispatch, provider parsing, scope and output together.
        def synthetic(url, *_args, **_kwargs):
            if urlsplit(url).hostname == "api.subdomain.center":
                return [HOST, "*.example.com", "external.test"]
            if urlsplit(url).hostname == "api.certspotter.com":
                if "after=" in url:
                    return []
                return [{"id": "1", "dns_names": [HOST, "b.example.com"]}]
            self.fail("Unexpected provider")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(s, "fetch_json", side_effect=synthetic):
            with redirect_stdout(out), redirect_stderr(err):
                code = s.main(["-d", ROOT, "-s", "subdomaincenter,certspotter", "-cs", "-silent"])
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), HOST + "\tcertspotter,subdomaincenter\nb.example.com\tcertspotter\n")


class CommandTests(OfflineTest):
    def test_missing_domain(self):
        code, _, _, discover = self.cli([])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_exclusive_domain_options(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-dL", "domains.txt"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_unknown_certificate_source(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-s", "invalid"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_upper_timeout(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--timeout", "121"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_upper_pages(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--pages", "21"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_zero_pages(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--pages", "0"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_valid_limits(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--timeout", "120", "--pages", "20"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[2:], (120, 20))

    def test_all_engines(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-f", "all", "--search-only"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], tuple(s.SEARCH_ENGINES))

    def test_engine_dedup_case(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-f", "Google,bing", "-f", "google", "--search-only"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], ("google", "bing"))

    def test_source_dedup(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-s", "subdomaincenter,subdomaincenter"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], ("subdomaincenter",))

    def test_list_sources(self):
        code, out, _, discover = self.cli(["-ls"])
        self.assertEqual(code, 0)
        for source in (*s.SOURCES, *s.SEARCH_ENGINES):
            self.assertIn(source, out)
        discover.assert_not_called()

    def test_version_subprocess(self):
        result = subprocess.run([sys.executable, str(Path(s.__file__)), "--version"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "subbgm " + s.VERSION)

    def test_help_subprocess(self):
        result = subprocess.run([sys.executable, str(Path(s.__file__)), "--help"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--search-only", result.stdout)
        self.assertIn("Exit codes:", result.stdout)

    def test_silent_no_status(self):
        code, out, err, _ = self.cli(["-d", ROOT, "-silent"])
        self.assertEqual((code, out, err), (0, HOST + "\n", ""))

    def test_partial_exit_and_warning(self):
        code, out, err, _ = self.cli(["-d", ROOT, "-silent"], ({HOST: {"subdomaincenter"}}, ["provider incomplete"], 1))
        self.assertEqual((code, out), (1, HOST + "\n"))
        self.assertIn("provider incomplete", err)


class FileOutputTests(OfflineTest):
    def test_domain_list_bom_comments_dedup(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "domains.txt"
            path.write_text("# test\nEXAMPLE.COM.\nexample.com\n\n", encoding="utf-8-sig")
            code, _, _, discover = self.cli(["-dL", str(path), "-silent"])
            self.assertEqual(code, 0)
            discover.assert_called_once()
            self.assertEqual(discover.call_args.args[0], ROOT)

    def test_domain_list_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "domains.txt"
            path.write_text("\n".join(f"d{i}.example" for i in range(21)), encoding="utf-8")
            code, _, _, discover = self.cli(["-dL", str(path)])
            self.assertEqual(code, 2)
            discover.assert_not_called()

    def test_domain_list_missing(self):
        with tempfile.TemporaryDirectory() as temp:
            code, _, _, discover = self.cli(["-dL", str(Path(temp) / "missing.txt")])
            self.assertEqual(code, 2)
            discover.assert_not_called()

    def test_domain_list_bad_encoding(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "domains.txt"
            path.write_bytes(b"\xff\xfe")
            code, _, _, discover = self.cli(["-dL", str(path)])
            self.assertEqual(code, 2)
            discover.assert_not_called()

    def test_jsonl_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "out.jsonl"
            code, out, _, _ = self.cli(["-d", ROOT, "-oJ", "-o", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(path.read_text(encoding="utf-8"), out)
            self.assertEqual(json.loads(out), {"domain": ROOT, "host": HOST, "sources": ["subdomaincenter"]})

    def test_sorted_source_output(self):
        result = ({"z.example.com": {"subdomaincenter"}, HOST: {"subdomaincenter", "certspotter"}}, [], 2)
        code, out, _, _ = self.cli(["-d", ROOT, "-cs"], result)
        self.assertEqual(code, 0)
        self.assertEqual(out, HOST + "\tcertspotter,subdomaincenter\nz.example.com\tsubdomaincenter\n")

    def test_missing_output_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing" / "out.txt"
            code, out, err, _ = self.cli(["-d", ROOT, "-o", str(path)])
            self.assertEqual((code, out), (2, ""))
            self.assertIn("Could not save output", err)
            self.assertFalse(path.exists())


class URLInputTests(OfflineTest):
    def test_bare_domain_unchanged(self):
        self.assertEqual(s.input_domain(" EXAMPLE.COM. "), ROOT)

    def test_http_url(self):
        self.assertEqual(s.input_domain("http://example.com"), ROOT)

    def test_https_url(self):
        self.assertEqual(s.input_domain("https://example.com/"), ROOT)

    def test_scheme_case(self):
        self.assertEqual(s.input_domain("HTTPS://EXAMPLE.COM/"), ROOT)

    def test_bare_domain_with_path(self):
        self.assertEqual(s.input_domain("example.com/page"), ROOT)

    def test_url_path_query_fragment_ignored(self):
        self.assertEqual(s.input_domain("https://example.com/a?token=synthetic#section"), ROOT)

    def test_bare_domain_with_url_in_query(self):
        self.assertEqual(s.input_domain("example.com/page?next=https://other.example/"), ROOT)

    def test_valid_port_ignored(self):
        self.assertEqual(s.input_domain("https://example.com:8443/page"), ROOT)

    def test_subdomain_not_rewritten(self):
        self.assertEqual(s.input_domain("https://a.example.com/page"), HOST)

    def test_unsupported_protocol(self):
        with self.assertRaises(ValueError):
            s.input_domain("ftp://example.com/page")

    def test_credentials_rejected_without_echo(self):
        with self.assertRaises(ValueError) as err:
            s.input_domain("https://user:" + FAKE_KEY + "@example.com/")
        self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_ip_url_rejected(self):
        with self.assertRaises(ValueError):
            s.input_domain("https://127.0.0.1/")

    def test_empty_host_rejected(self):
        with self.assertRaises(ValueError):
            s.input_domain("https:///page")

    def test_invalid_ports_rejected(self):
        for url in ("https://example.com:abc/", "https://example.com:65536/", "https://example.com:0/", "https://example.com:/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                s.input_domain(url)

    def test_control_and_backslash_rejected(self):
        for url in ("https://exa\nmple.com/", "https://example.com\\@other.example/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                s.input_domain(url)

    def test_cli_passes_only_hostname(self):
        code, out, err, discover = self.cli(["-d", "https://example.com/page?token=" + FAKE_KEY])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[0], ROOT)
        self.assertNotIn(FAKE_KEY, out + err)

    def test_cli_domain_list_mixed_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "domains.txt"
            path.write_text("http://example.com/path\nexample.com\nhttps://EXAMPLE.COM/\n", encoding="utf-8")
            code, _, _, discover = self.cli(["-dL", str(path)])
            self.assertEqual(code, 0)
            discover.assert_called_once()
            self.assertEqual(discover.call_args.args[0], ROOT)


class ErrorReportingTests(OfflineTest):
    def test_invalid_input_actionable_error(self):
        code, out, err, discover = self.cli(["-d", "https://bad..example/"])
        self.assertEqual((code, out), (2, ""))
        self.assertIn("invalid hostname", err)
        self.assertIn("example.com", err)
        discover.assert_not_called()

    def test_empty_result_explains_limit(self):
        code, out, err, _ = self.cli(["-d", ROOT], ({}, [], 2))
        self.assertEqual((code, out), (0, ""))
        self.assertIn("no subdomains found", err)
        self.assertIn("does not prove the domain does not exist", err)

    def test_empty_result_silent(self):
        code, out, err, _ = self.cli(["-d", ROOT, "-silent"], ({}, [], 2))
        self.assertEqual((code, out, err), (0, "", ""))

    def test_empty_partial_result(self):
        code, out, err, _ = self.cli(["-d", ROOT, "-silent"], ({}, ["HTTP 429"], 1))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("results may be incomplete", err)
        self.assertIn("HTTP 429", err)

    def test_all_providers_fail_actionable(self):
        code, out, err, _ = self.cli(["-d", ROOT, "-silent"], ({}, ["network error"], 0))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("all selected sources failed", err)
        self.assertIn("Check connectivity or provider credentials", err)


class DesertBannerTests(OfflineTest):
    class Terminal(io.StringIO):
        @property
        def encoding(self):
            return "utf-8"

        def isatty(self):
            return True

    class AsciiTerminal(Terminal):
        @property
        def encoding(self):
            return "ascii"

    def run_terminal(self, args):
        out, err = io.StringIO(), self.Terminal()
        with patch.object(s, "discover", return_value=({HOST: {"subdomaincenter"}}, [], 1)):
            with redirect_stdout(out), redirect_stderr(err):
                code = s.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_desert_icons_only(self):
        terminal = self.Terminal()
        s.show_desert_banner(terminal)
        self.assertEqual(terminal.getvalue(), "🌴  🐪  ☀️\n")

    def test_non_interactive_no_banner(self):
        capture = io.StringIO()
        s.show_desert_banner(capture)
        self.assertEqual(capture.getvalue(), "")

    def test_unsupported_encoding_no_banner(self):
        terminal = self.AsciiTerminal()
        s.show_desert_banner(terminal)
        self.assertEqual(terminal.getvalue(), "")

    def test_terminal_scan_decorated(self):
        code, out, err = self.run_terminal(["-d", ROOT])
        self.assertEqual((code, out), (0, HOST + "\n"))
        self.assertTrue(err.startswith("🌴  🐪  ☀️\n"))

    def test_silent_hides_banner(self):
        code, out, err = self.run_terminal(["-d", ROOT, "-silent"])
        self.assertEqual((code, out, err), (0, HOST + "\n", ""))

    def test_jsonl_and_file_not_decorated(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "results.jsonl"
            code, out, err = self.run_terminal(["-d", ROOT, "-oJ", "-o", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(err.startswith("🌴  🐪  ☀️\n"))
            self.assertEqual(path.read_text(encoding="utf-8"), out)
            self.assertEqual(json.loads(out)["host"], HOST)
            self.assertNotIn("🐪", out)

    def test_banner_once_for_multiple_domains(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "domains.txt"
            path.write_text("example.com\nexample.net\n", encoding="utf-8")
            code, _, err = self.run_terminal(["-dL", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(err.count("🌴  🐪  ☀️"), 1)

    def test_list_sources_not_decorated(self):
        code, out, err = self.run_terminal(["-ls"])
        self.assertEqual(code, 0)
        self.assertIn("subdomaincenter", out)
        self.assertEqual(err, "")


class BackupProviderTests(OfflineTest):
    def test_otx_extracts_hostnames(self):
        data = {"passive_dns": [{"hostname": HOST, "address": "192.0.2.1"}, {"hostname": "b.example.com"}]}
        with patch.object(s, "fetch_json", return_value=data):
            self.assertEqual(s.otx(ROOT, 5, 1), ({HOST, "b.example.com"}, None))

    def test_otx_ignores_malformed_entries(self):
        data = {"passive_dns": [None, {}, {"hostname": 1}, {"hostname": HOST}]}
        with patch.object(s, "fetch_json", return_value=data):
            self.assertEqual(s.otx(ROOT, 5, 1), ({HOST}, None))

    def test_otx_empty_response(self):
        with patch.object(s, "fetch_json", return_value={"passive_dns": [], "count": 0}):
            self.assertEqual(s.otx(ROOT, 2, 1), (set(), None))

    def test_otx_unexpected_response(self):
        with patch.object(s, "fetch_json", return_value={"error": FAKE_KEY}):
            with self.assertRaises(ValueError) as err:
                s.otx(ROOT, 2, 1)
            self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_otx_partial_count(self):
        with patch.object(s, "fetch_json", return_value={"passive_dns": [{"hostname": HOST}], "count": 200}):
            hits, warning = s.otx(ROOT, 2, 1)
            self.assertEqual(hits, {HOST})
            self.assertIn("incomplete", warning)

    def test_otx_optional_key_no_leak(self):
        with patch.dict(s.os.environ, {"OTX_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={"passive_dns": []}) as fetch:
                s.otx(ROOT, 4, 1)
                args, kwargs = fetch.call_args
                self.assertEqual(args, ("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns", 4))
                self.assertEqual(kwargs["extra_headers"], {"X-OTX-API-KEY": FAKE_KEY})
                self.assertNotIn(FAKE_KEY, args[0])

    def test_otx_anonymous(self):
        with patch.dict(s.os.environ, {}, clear=True):
            with patch.object(s, "fetch_json", return_value={"passive_dns": []}) as fetch:
                s.otx(ROOT, 2, 1)
                self.assertEqual(fetch.call_args.kwargs["extra_headers"], {})

    def test_urlscan_page_and_task_domains(self):
        data = {"results": [{"page": {"domain": HOST}, "task": {"domain": "b.example.com", "visibility": "public"}}], "total": 1}
        with patch.object(s, "fetch_json", return_value=data):
            self.assertEqual(s.urlscan(ROOT, 5, 1), ({HOST, "b.example.com"}, None))

    def test_urlscan_public_only(self):
        data = {"results": [{"task": {"domain": HOST, "visibility": "private"}},
                            {"task": {"domain": "b.example.com", "visibility": "unlisted"}},
                            {"page": {"domain": "c.example.com"}, "task": {"visibility": "public"}}]}
        with patch.object(s, "fetch_json", return_value=data):
            self.assertEqual(s.urlscan(ROOT, 5, 1), ({"c.example.com"}, None))

    def test_urlscan_request_is_read_only_and_bounded(self):
        with patch.dict(s.os.environ, {}, clear=True):
            with patch.object(s, "fetch_json", return_value={"results": [], "total": 0}) as fetch:
                self.assertEqual(s.urlscan(ROOT, 4, 5), (set(), None))
                fetch.assert_called_once()
                args, kwargs = fetch.call_args
                parsed = urlsplit(args[0])
                self.assertEqual((parsed.scheme, parsed.netloc, parsed.path), ("https", "urlscan.io", "/api/v1/search"))
                self.assertEqual(parse_qs(parsed.query), {"q": ["(page.domain:example.com OR task.domain:example.com) AND task.visibility:public"], "size": ["100"], "datasource": ["scans"]})
                self.assertEqual(kwargs["extra_headers"], {})

    def test_urlscan_optional_token(self):
        with patch.dict(s.os.environ, {"URLSCAN_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", return_value={"results": []}) as fetch:
                s.urlscan(ROOT, 2, 1)
                self.assertEqual(fetch.call_args.kwargs["extra_headers"], {"api-key": FAKE_KEY})
                self.assertNotIn(FAKE_KEY, fetch.call_args.args[0])

    def test_urlscan_malformed_entries(self):
        data = {"results": [None, {"page": 1, "task": []}, {"page": {"domain": 1}}, {"page": {"domain": HOST}}]}
        with patch.object(s, "fetch_json", return_value=data):
            self.assertEqual(s.urlscan(ROOT, 2, 1), ({HOST}, None))

    def test_urlscan_unexpected_response(self):
        with patch.object(s, "fetch_json", return_value={"error": FAKE_KEY}):
            with self.assertRaises(ValueError) as err:
                s.urlscan(ROOT, 2, 1)
            self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_urlscan_truncated(self):
        with patch.object(s, "fetch_json", return_value={"results": [{"page": {"domain": HOST}}], "total": 200}):
            hits, warning = s.urlscan(ROOT, 2, 1)
            self.assertEqual(hits, {HOST})
            self.assertIn("limit reached", warning)

    def test_invalid_key_redacted_before_request(self):
        with patch.dict(s.os.environ, {"OTX_API_KEY": FAKE_KEY + "\n"}, clear=True):
            with patch.object(s, "fetch_json") as fetch:
                with self.assertRaises(ValueError) as err:
                    s.otx(ROOT, 2, 1)
                self.assertNotIn(FAKE_KEY, str(err.exception))
                fetch.assert_not_called()

    def test_new_sources_in_default_set(self):
        with patch.dict(s.os.environ, {}, clear=True):
            code, _, _, discover = self.cli(["-d", ROOT])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], ("subdomaincenter", "certspotter", "urlscan", "hackertarget"))

    def test_otx_automatically_enabled_with_key(self):
        with patch.dict(s.os.environ, {"OTX_API_KEY": FAKE_KEY}, clear=True):
            code, _, _, discover = self.cli(["-d", ROOT])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], ("subdomaincenter", "certspotter", "otx", "urlscan", "hackertarget"))

    def test_otx_explicit_selection_without_key(self):
        with patch.dict(s.os.environ, {}, clear=True):
            code, _, _, discover = self.cli(["-d", ROOT, "-s", "otx"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], ("otx",))

    def test_transport_allowlist_new_endpoints(self):
        for url in ("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns", "https://urlscan.io/api/v1/search"):
            with self.subTest(url=url), patch.object(s, "build_opener") as opener:
                opener.return_value.open.return_value.__enter__.return_value.read.return_value = b"{}"
                self.assertEqual(s.fetch_json(url, 1, expected=dict), {})
                self.assertEqual(opener.return_value.open.call_args.args[0].get_method(), "GET")

    def test_fallback_end_to_end_with_scope_and_dedup(self):
        def response(url, *_args, **_kwargs):
            host = urlsplit(url).hostname
            if host == "api.subdomain.center":
                raise HTTPError(url, 502, "unavailable", None, None)
            if host == "api.certspotter.com":
                return []
            if host == "otx.alienvault.com":
                return {"passive_dns": [{"hostname": HOST}, {"hostname": "external.test"}]}
            if host == "urlscan.io":
                return {"results": [{"page": {"domain": HOST}}, {"page": {"domain": "b.example.com"}}, {"page": {"domain": "a.example.com.evil.test"}}]}
            self.fail("Unexpected provider")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(s, "fetch_json", side_effect=response):
            with redirect_stdout(out), redirect_stderr(err):
                code = s.main(["-d", ROOT, "-s", "subdomaincenter,certspotter,otx,urlscan", "-cs", "-silent"])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), HOST + "\totx,urlscan\nb.example.com\turlscan\n")
        self.assertIn("HTTP 502", err.getvalue())


class FreeProviderTests(OfflineTest):
    def test_subdomaincenter_result_cap(self):
        with patch.object(s, "fetch_json", return_value=[f"n{i}.example.com" for i in range(500)]):
            names, warning = s.subdomaincenter(ROOT, 1, 1)
            self.assertEqual(len(names), 500)
            self.assertIn("limit", warning)

    def test_hackertarget_csv_hostnames_only(self):
        data = b"a.example.com,192.0.2.1\nb.example.com,2001:db8::1\na.example.com,192.0.2.2"
        with patch.object(s, "fetch_bytes", return_value=data) as fetch:
            self.assertEqual(s.hackertarget(ROOT, 4, 1), ({HOST, "b.example.com"}, None))
            self.assertEqual(fetch.call_args.args, ("https://api.hackertarget.com/hostsearch/?q=example.com", 4))
            self.assertEqual(fetch.call_args.kwargs, {"accept": "text/plain"})

    def test_hackertarget_quota(self):
        with patch.object(s, "fetch_bytes", return_value=b"API count exceeded"):
            with self.assertRaisesRegex(ValueError, "quota exceeded"):
                s.hackertarget(ROOT, 1, 1)

    def test_hackertarget_malformed_redacted(self):
        with patch.object(s, "fetch_bytes", return_value=FAKE_KEY.encode()):
            with self.assertRaises(ValueError) as err:
                s.hackertarget(ROOT, 1, 1)
            self.assertNotIn(FAKE_KEY, str(err.exception))

    def test_hackertarget_empty(self):
        with patch.object(s, "fetch_bytes", return_value=b"No DNS A records found"):
            self.assertEqual(s.hackertarget(ROOT, 1, 1), (set(), None))

    def test_hackertarget_result_cap(self):
        data = "\n".join(f"n{i}.example.com,192.0.2.1" for i in range(50)).encode()
        with patch.object(s, "fetch_bytes", return_value=data):
            hits, warning = s.hackertarget(ROOT, 1, 1)
            self.assertEqual(len(hits), 50)
            self.assertIn("limit", warning)

    def test_hackertarget_ignores_bad_address(self):
        with patch.object(s, "fetch_bytes", return_value=b"a.example.com,192.0.2.1\nb.example.com,invalid"):
            self.assertEqual(s.hackertarget(ROOT, 1, 1), ({HOST}, None))

    def test_free_mode_excludes_authenticated_sources(self):
        with patch.dict(s.os.environ, {"OTX_API_KEY": FAKE_KEY}, clear=True):
            code, _, _, discover = self.cli(["-d", ROOT, "--free"])
        self.assertEqual(code, 0)
        self.assertEqual(discover.call_args.args[1], s.FREE_SOURCES)
        self.assertTrue(discover.call_args.kwargs["anonymous"])

    def test_free_mode_conflicts_with_keyed_search(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--free", "-f", "google"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_free_mode_conflicts_with_otx(self):
        code, _, _, discover = self.cli(["-d", ROOT, "--free", "-s", "otx"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_free_mode_never_sends_configured_keys(self):
        def response(url, *args, **kwargs):
            self.assertNotIn(FAKE_KEY, url)
            self.assertNotIn(FAKE_KEY, repr((args, kwargs)))
            if urlsplit(url).hostname == "api.certspotter.com":
                self.assertIsNone(args[1])
                return []
            if urlsplit(url).hostname == "urlscan.io":
                self.assertEqual(kwargs["extra_headers"], {})
                return {"results": []}
            self.fail("unexpected source")
        with patch.dict(s.os.environ, {"CERTSPOTTER_API_KEY": FAKE_KEY, "URLSCAN_API_KEY": FAKE_KEY}, clear=True):
            with patch.object(s, "fetch_json", side_effect=response):
                hits, warnings, count = s.discover(ROOT, ("certspotter", "urlscan"), 1, 1, anonymous=True)
        self.assertEqual((dict(hits), warnings, count), ({}, [], 2))

    def test_free_sources_scope_and_aggregation(self):
        with patch.object(s, "fetch_json", return_value=[HOST, "bad.example.com.evil.test", "*.example.com"]):
            with patch.object(s, "fetch_bytes", return_value=b"a.example.com,192.0.2.1\nb.example.com,192.0.2.2"):
                hits, warnings, count = s.discover(ROOT, ("subdomaincenter", "hackertarget"), 1, 1)
        self.assertEqual((warnings, count), ([], 2))
        self.assertEqual(dict(hits), {HOST: {"subdomaincenter", "hackertarget"}, "b.example.com": {"hackertarget"}})

    def test_import_other_tool_results(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tool.txt"
            path.write_text(HOST + "\nb.example.com\nforeign.test\n*.example.com\n", encoding="utf-8")
            code, out, _, _ = self.cli(["-d", ROOT, "-cs", "--import-results", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(out, HOST + "\timported,subdomaincenter\nb.example.com\timported\n")

    def test_import_results_oversize(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tool.txt"
            path.write_bytes(b"x" * (1024 * 1024 + 1))
            code, _, _, discover = self.cli(["-d", ROOT, "--import-results", str(path)])
            self.assertEqual(code, 2)
            discover.assert_not_called()

    def test_import_results_kept_when_sources_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tool.txt"
            path.write_text(HOST + "\n", encoding="utf-8")
            code, out, err, _ = self.cli(["-d", ROOT, "--import-results", str(path), "-silent"], ({}, ["provider failed"], 0))
            self.assertEqual((code, out), (1, HOST + "\n"))
            self.assertIn("provider failed", err)


class CorroborationTests(OfflineTest):
    def test_min_sources_filters_single_provider(self):
        result = ({HOST: {"subdomaincenter", "hackertarget"}, "b.example.com": {"subdomaincenter"}}, [], 4)
        code, out, _, _ = self.cli(["-d", ROOT, "-cs", "--min-sources", "2"], result)
        self.assertEqual(code, 0)
        self.assertEqual(out, HOST + "\thackertarget,subdomaincenter\n")

    def test_min_sources_impossible_rejected(self):
        code, _, _, discover = self.cli(["-d", ROOT, "-s", "hackertarget", "--min-sources", "2"])
        self.assertEqual(code, 2)
        discover.assert_not_called()

    def test_min_sources_empty_explained(self):
        code, out, err, _ = self.cli(["-d", ROOT, "--min-sources", "2"], ({HOST: {"hackertarget"}}, [], 4))
        self.assertEqual((code, out), (0, ""))
        self.assertIn("no candidates met the minimum source count", err)
