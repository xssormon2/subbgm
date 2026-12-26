#!/usr/bin/env python3
"""subbgm: passive subdomain inventory from certificate and search data."""
import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

VERSION = "1.4.0"
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
MAX_BYTES = 16 * 1024 * 1024
ALLOWED_PROVIDERS = frozenset({"api.certspotter.com", "serpapi.com", "api.search.brave.com", "otx.alienvault.com", "urlscan.io", "api.subdomain.center", "api.hackertarget.com"})

def domain_name(raw):
    value = raw.strip().rstrip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("invalid internationalized domain") from None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not domain names")
    if len(value) > 253 or "." not in value or not all(
        LABEL.fullmatch(label) for label in value.split(".")
    ):
        raise ValueError(f"invalid DNS name: {raw!r}")
    return value

def input_domain(raw):
    """Accept a bare domain or HTTP(S) URL; only return the validated hostname."""
    value = raw.strip()
    # Avoid ambiguity from URL parsers that silently remove control characters.
    if not value or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value) or "\\" in value:
        raise ValueError("invalid domain or URL; use example.com or https://example.com")
    try:
        has_scheme = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value)
        parsed = urlsplit(value if has_scheme else "//" + value)
        if parsed.scheme.lower() not in ("", "http", "https"):
            raise ValueError
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError
        # Validate a supplied port, even though passive discovery ignores it.
        if parsed.netloc.endswith(":"):
            raise ValueError
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError
    except ValueError:
        # Never echo a full URL that may contain sensitive credentials or query data.
        raise ValueError("invalid domain or HTTP(S) URL; use example.com or https://example.com, without credentials") from None
    try:
        return domain_name(parsed.hostname)
    except ValueError:
        raise ValueError("invalid hostname; enter a valid domain such as example.com (not an IP address)") from None

def valid_children(names, domain):
    result = set()
    for raw in names:
        if not isinstance(raw, str):
            continue
        # A wildcard certificate does not prove that a concrete hostname exists.
        if "*" in raw:
            continue
        try:
            name = domain_name(raw)
        except ValueError:
            continue
        if name.endswith("." + domain):
            result.add(name)
    return result

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not forward API credentials across redirects.
        return None

def fetch_bytes(url, timeout, token=None, *, extra_headers=None, accept="application/json"):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc not in ALLOWED_PROVIDERS
            or parsed.username is not None or parsed.password is not None):
        raise ValueError("refusing non-provider or non-HTTPS request")
    headers = {"User-Agent": f"subbgm/{VERSION}", "Accept": accept}
    if extra_headers:
        headers.update(extra_headers)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(url, headers=headers)
    with build_opener(NoRedirect()).open(req, timeout=timeout) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("response exceeded 16 MiB")
    return data

def fetch_json(url, timeout, token=None, *, expected=list, extra_headers=None):
    payload = json.loads(fetch_bytes(url, timeout, token, extra_headers=extra_headers))
    if not isinstance(payload, expected):
        raise ValueError("source returned an unexpected JSON response")
    return payload

def subdomaincenter(domain, timeout, pages):
    """Query the indexed hostname database; no active crawl or API key."""
    url = "https://api.subdomain.center/?" + urlencode({"domain": domain_name(domain)})
    entries = fetch_json(url, timeout)
    names = {item for item in entries if isinstance(item, str)}
    warning = "free result limit reached; results may be incomplete" if len(entries) >= 500 else None
    return names, warning

def hackertarget(domain, timeout, pages):
    """Query stored forward DNS data without resolving returned hosts."""
    url = "https://api.hackertarget.com/hostsearch/?" + urlencode({"q": domain_name(domain)})
    data = fetch_bytes(url, timeout, accept="text/plain")
    try:
        body = data.decode("utf-8").strip()
    except UnicodeError:
        raise ValueError("HackerTarget returned an invalid response") from None
    if not body or body.lower() in ("no dns a records found", "no records found"):
        return set(), None
    rows = body.splitlines()
    names = set()
    for row in rows:
        fields = row.split(",")
        if len(fields) != 2:
            continue
        name, address = (field.strip() for field in fields)
        try:
            ipaddress.ip_address(address)
        except ValueError:
            continue
        names.add(name)
    if not names:
        if "limit" in body.lower() or "count exceeded" in body.lower() or "rate" in body.lower():
            raise ValueError("HackerTarget free quota exceeded; try later")
        raise ValueError("HackerTarget returned an unexpected response; check service access")
    warning = "free result limit reached; results may be incomplete" if len(rows) >= 50 else None
    return names, warning

def certspotter(domain, timeout, pages, *, use_key=True):
    names, after = set(), None
    token = os.environ.get("CERTSPOTTER_API_KEY") if use_key else None
    for _ in range(pages):
        query = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after is not None:
            query["after"] = after
        url = "https://api.certspotter.com/v1/issuances?" + urlencode(query)
        try:
            entries = fetch_json(url, timeout, token)
        except (HTTPError, URLError, OSError, ValueError) as exc:
            if after is not None:
                return names, f"partial data: {describe_error(exc)}"
            raise
        if not entries:
            return names, None
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("dns_names"), list):
                names.update(n for n in item["dns_names"] if isinstance(n, str))
        last = entries[-1]
        cursor = last.get("id") if isinstance(last, dict) else None
        if cursor is None or str(cursor) == after:
            return names, "pagination cursor missing or repeated"
        after = str(cursor)
    return names, "page limit reached; results may be incomplete"

def optional_key_header(env_name, header_name):
    """Build a provider-specific credential header without echoing invalid secrets."""
    key = os.environ.get(env_name)
    if not key:
        return {}
    if any(not 33 <= ord(ch) <= 126 for ch in key):
        raise ValueError(f"{env_name} has an invalid key format")
    return {header_name: key}

def otx(domain, timeout, pages):
    """Read historical passive DNS records, not live DNS."""
    domain = domain_name(domain)
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    headers = optional_key_header("OTX_API_KEY", "X-OTX-API-KEY")
    data = fetch_json(url, timeout, expected=dict, extra_headers=headers)
    entries = data.get("passive_dns")
    if not isinstance(entries, list):
        raise ValueError("OTX returned unexpected passive DNS data; check access or quota")
    names = {item["hostname"] for item in entries
             if isinstance(item, dict) and isinstance(item.get("hostname"), str)}
    total = data.get("count")
    warning = "historical results may be incomplete" if isinstance(total, int) and total > len(entries) else None
    return names, warning

def urlscan(domain, timeout, pages, *, use_key=True):
    """Read public historical scan records only; never submit a new scan."""
    domain = domain_name(domain)
    query = {"q": f"(page.domain:{domain} OR task.domain:{domain}) AND task.visibility:public",
             "size": 100, "datasource": "scans"}
    headers = optional_key_header("URLSCAN_API_KEY", "api-key") if use_key else {}
    data = fetch_json("https://urlscan.io/api/v1/search?" + urlencode(query), timeout,
                      expected=dict, extra_headers=headers)
    entries = data.get("results")
    if not isinstance(entries, list):
        raise ValueError("urlscan returned unexpected search data; check access or quota")
    names = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        task = item.get("task")
        if isinstance(task, dict) and task.get("visibility") not in (None, "public"):
            continue
        for record in (item.get("page"), task):
            if isinstance(record, dict) and isinstance(record.get("domain"), str):
                names.add(record["domain"])
    total = data.get("total")
    more = bool(data.get("has_more")) or (isinstance(total, int) and total > len(entries))
    if more or (not isinstance(total, int) and len(entries) >= 100):
        return names, "search result limit reached; results may be incomplete"
    return names, None

SOURCES = {"subdomaincenter": subdomaincenter, "certspotter": certspotter, "otx": otx, "urlscan": urlscan, "hackertarget": hackertarget}
FREE_SOURCES = tuple(name for name in SOURCES if name != "otx")

def result_hosts(results, url_field):
    """Only parse result URLs; never request the result pages."""
    if not isinstance(results, list):
        raise ValueError("unexpected search results")
    names = set()
    for result in results:
        if not isinstance(result, dict):
            continue
        url = result.get(url_field)
        if not isinstance(url, str):
            continue
        try:
            parsed = urlsplit(url)
            if parsed.scheme in ("http", "https") and parsed.hostname:
                names.add(parsed.hostname)
        except ValueError:
            continue
    return names

def serp_search(engine, domain, timeout, pages):
    key = os.environ.get("SERPAPI_KEY")
    if not key:
        raise ValueError(f"{engine} requires SERPAPI_KEY (see README)")
    # One request per selected search engine and domain.
    url = "https://serpapi.com/search.json?" + urlencode({
        "engine": engine, "q": f"site:{domain}", "api_key": key
    })
    try:
        data = fetch_json(url, timeout, expected=dict)
    except URLError as exc:
        if isinstance(exc, HTTPError):
            raise
        raise ValueError("search API network error") from None
    if data.get("error"):
        raise ValueError("search API returned an error; check quota and credentials")
    return result_hosts(data.get("organic_results", []), "link"), None

def brave_search(domain, timeout, pages):
    key = os.environ.get("BRAVE_SEARCH_API_KEY")
    if not key:
        raise ValueError("brave requires BRAVE_SEARCH_API_KEY (see README)")
    url = "https://api.search.brave.com/res/v1/web/search?" + urlencode({
        "q": f"site:{domain}", "count": 20
    })
    data = fetch_json(url, timeout, expected=dict,
                      extra_headers={"X-Subscription-Token": key})
    if data.get("error"):
        raise ValueError("Brave Search reported an error; check quota and credentials")
    web = data.get("web", {})
    if not isinstance(web, dict):
        raise ValueError("unexpected Brave Search response")
    return result_hosts(web.get("results", []), "url"), None

SEARCH_ENGINES = {
    "google": lambda d, t, p: serp_search("google", d, t, p),
    "bing": lambda d, t, p: serp_search("bing", d, t, p),
    "duckduckgo": lambda d, t, p: serp_search("duckduckgo", d, t, p),
    "brave": brave_search,
}


def describe_error(exc):
    if isinstance(exc, HTTPError):
        return f"HTTP {exc.code}" + (" (rate limited)" if exc.code == 429 else "")
    if isinstance(exc, URLError):
        return "network error (provider unavailable or connection failed)"
    if isinstance(exc, OSError):
        return "I/O error while contacting provider"
    return str(exc)

def discover(domain, sources, timeout, pages, *, anonymous=False):
    provenance = defaultdict(set)
    warnings = []
    succeeded = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(sources)) as pool:
        providers = {**SOURCES, **SEARCH_ENGINES}
        if anonymous:
            if any(source not in FREE_SOURCES for source in sources):
                raise ValueError("free mode supports only keyless sources")
            providers["certspotter"] = lambda d, t, p: certspotter(d, t, p, use_key=False)
            providers["urlscan"] = lambda d, t, p: urlscan(d, t, p, use_key=False)
        jobs = {pool.submit(providers[source], domain, timeout, pages): source
                for source in sources}
        for job in concurrent.futures.as_completed(jobs):
            source = jobs[job]
            try:
                names, warning = job.result()
            except (HTTPError, URLError, OSError, ValueError) as exc:
                warnings.append(f"{source}: {describe_error(exc)}")
                continue
            succeeded += 1
            if warning:
                warnings.append(f"{source}: {warning}")
            for name in valid_children(names, domain):
                provenance[name].add(source)
    return provenance, sorted(warnings), succeeded

def format_records(records, jsonl=False, show_sources=False):
    for root, host, sources in records:
        if jsonl:
            yield json.dumps({"domain": root, "host": host, "sources": sorted(sources)},
                             ensure_ascii=False)
        elif show_sources:
            yield f"{host}\t{','.join(sorted(sources))}"
        else:
            yield host

def show_desert_banner(stream):
    """Show decorative icons only on a compatible interactive terminal."""
    if not stream.isatty():
        return
    artwork = "🌴  🐪  ☀️"
    try:
        artwork.encode(stream.encoding or "ascii")
        print(artwork, file=stream)
    except (UnicodeError, LookupError):
        # Unsupported terminal encodings must not interrupt discovery.
        return

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="subbgm",
        description=f"subbgm {VERSION} | Passive subdomain discovery for authorized domains.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
        epilog="""Examples:
  subbgm -d example.com
  subbgm -d https://example.com/path
  subbgm -d example.com -f google -cs
  subbgm -d example.com -f brave --search-only
  subbgm -d example.com -f all -o results.txt
  subbgm -d example.com -oJ -o results.jsonl
  subbgm -dL domains.txt -silent
  subbgm -ls

The -d and -dL inputs accept a domain or HTTP(S) URL; only the hostname
is used for passive discovery (no requests to the input URL).

API keys (environment variables):
  SERPAPI_KEY            Google, Bing, DuckDuckGo
  BRAVE_SEARCH_API_KEY   Brave
  CERTSPOTTER_API_KEY    Optional, subject to provider limits
  OTX_API_KEY            Optional, historical passive DNS
  URLSCAN_API_KEY        Optional, public scan history

By default, queries Subdomain Center, Cert Spotter, urlscan and HackerTarget.
Use --free to ignore configured API keys and --import-results FILE to merge
plain-text hostnames from other tools without executing them.
OTX is enabled by default if OTX_API_KEY is configured; select it explicitly
with -s otx to try anonymous access. Provider access and quotas may vary.
Optional search engines selected with -f require keys. No direct connections to target hosts are made.
Results are candidates, not DNS-verified live hosts. No results does not
prove the website or domain does not exist.
Exit codes: 0 success, 1 partial results, 2 failure, 130 interrupted.
""")
    group = p.add_mutually_exclusive_group()
    group.add_argument("-d", "--domain", metavar="DOMAIN", help="one authorized root domain or HTTP(S) URL")
    group.add_argument("-dL", "--domain-list", type=Path, metavar="FILE", help="file of authorized domains or HTTP(S) URLs (up to 20)")
    default_sources = tuple(name for name in SOURCES if name != "otx" or os.environ.get("OTX_API_KEY"))
    p.add_argument("-s", "--sources", default=None, help="passive sources: subdomaincenter,certspotter,urlscan,hackertarget,otx")
    p.add_argument("--free", action="store_true", help="use keyless public sources only, ignoring configured keys")
    p.add_argument("--import-results", type=Path, metavar="FILE", help="merge hostnames from a local tool output (one per line, up to 1 MiB)")
    p.add_argument("-f", "--find", action="append", metavar="ENGINE",
                   help="google,bing,duckduckgo,brave,all; repeat or comma-separate")
    p.add_argument("--search-only", action="store_true", help="use only engines selected with -f")
    p.add_argument("-ls", "--list-sources", action="store_true", help="list passive sources and search engines")
    p.add_argument("-o", "--output", type=Path, help="write results to a new file")
    p.add_argument("-oJ", "--jsonl", action="store_true", help="JSON Lines output")
    p.add_argument("-cs", "--show-sources", action="store_true", help="include source names next to each host")
    p.add_argument("--min-sources", type=int, default=1, metavar="N", help="require at least N source labels per result (not live DNS verification)")
    p.add_argument("-silent", "--silent", action="store_true", help="hide decorative icons and status; errors still shown")
    p.add_argument("--timeout", type=int, default=30, help="per-request timeout in seconds (1–120)")
    p.add_argument("--pages", type=int, default=5, help="Cert Spotter page limit (1–20)")
    p.add_argument("--version", action="version", version=f"subbgm {VERSION}", help="show version and exit")
    argv = sys.argv[1:] if argv is None else argv
    args = p.parse_args(["--help" if arg in ("—help", "–help") else arg for arg in argv])
    if args.list_sources:
        print("Passive sources: " + ", ".join(SOURCES))
        print("Search engines (-f): " + ", ".join(SEARCH_ENGINES))
        return 0
    if not args.domain and not args.domain_list:
        p.error("specify -d DOMAIN or -dL FILE")
    if not 1 <= args.timeout <= 120 or not 1 <= args.pages <= 20:
        p.error("timeout must be 1–120; pages must be 1–20")
    source_value = args.sources if args.sources is not None else ",".join(FREE_SOURCES if args.free else default_sources)
    sources = tuple(dict.fromkeys(s.strip() for s in source_value.split(",") if s.strip()))
    if not sources or any(s not in SOURCES for s in sources):
        p.error("choose sources from: " + ", ".join(SOURCES))
    engines = tuple(dict.fromkeys(e.strip().lower() for value in (args.find or [])
                                   for e in value.split(",") if e.strip()))
    if any(e not in SEARCH_ENGINES and e != "all" for e in engines):
        p.error("choose engines from: " + ", ".join(SEARCH_ENGINES))
    if "all" in engines:
        engines = tuple(SEARCH_ENGINES)
    if args.free and (engines or args.search_only or any(source not in FREE_SOURCES for source in sources)):
        p.error("--free accepts only keyless passive sources; omit -f, --search-only and otx")
    if args.search_only and not engines:
        p.error("--search-only requires -f ENGINE")
    sources = engines if args.search_only else sources + engines
    if not 1 <= args.min_sources <= len(sources) + bool(args.import_results):
        p.error("--min-sources must be between 1 and the number of selected sources")
    if args.output and args.output.exists():
        p.error("output already exists; choose a new filename")
    try:
        if args.domain:
            raw = [args.domain]
        else:
            with args.domain_list.open("rb") as file:
                data = file.read(65537)
            if len(data) > 65536:
                raise ValueError("domain-list exceeds 64 KiB")
            raw = data.decode("utf-8-sig").splitlines()
        roots = list(dict.fromkeys(input_domain(s) for s in raw if s.strip() and not s.lstrip().startswith("#")))
    except (OSError, ValueError) as exc:
        p.error(str(exc))
    if not roots or len(roots) > 20:
        p.error("provide 1–20 distinct domains")
    imported = []
    if args.import_results:
        try:
            with args.import_results.open("rb") as file:
                data = file.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError("import-results exceeds 1 MiB")
            imported = data.decode("utf-8-sig").splitlines()
        except (OSError, ValueError):
            p.error("could not read import-results; use a readable UTF-8 file up to 1 MiB")
    if not args.silent:
        show_desert_banner(sys.stderr)
    records, all_failed, partial = [], True, False
    merged = defaultdict(set)
    for domain in roots:
        if not args.silent:
            print(f"[*] Inventory: {domain}", file=sys.stderr)
        if args.free:
            hits, warnings, succeeded = discover(domain, sources, args.timeout, args.pages, anonymous=True)
        else:
            hits, warnings, succeeded = discover(domain, sources, args.timeout, args.pages)
        source_count = len(sources)
        if args.import_results:
            for host in valid_children(imported, domain):
                hits.setdefault(host, set()).add("imported")
            succeeded += 1
            source_count += 1
        before_filter = len(hits)
        if args.min_sources > 1:
            hits = {host: labels for host, labels in hits.items() if len(labels) >= args.min_sources}
            if before_filter and not hits and not args.silent:
                print(f"[i] {domain}: no candidates met the minimum source count", file=sys.stderr)
        all_failed &= succeeded == 0
        partial |= bool(warnings)
        for warning in warnings:
            print(f"[!] {domain}: {warning}", file=sys.stderr)
        for host, providers in hits.items():
            merged[host].update(providers)
            records.append((domain, host, providers))
        if succeeded == 0:
            print(f"[!] {domain}: could not check domain; all selected sources failed. Check connectivity or provider credentials.", file=sys.stderr)
        elif not hits and not before_filter:
            if warnings:
                print(f"[!] {domain}: no subdomains returned by available sources; results may be incomplete. Check domain spelling and try again.", file=sys.stderr)
            elif not args.silent:
                print(f"[i] {domain}: no subdomains found. Check domain spelling; this does not prove the domain does not exist.", file=sys.stderr)
        if not args.silent:
            print(f"[+] {domain}: {len(hits)} names from {succeeded}/{source_count} sources", file=sys.stderr)
    if all_failed:
        print("[!] All sources failed; no output written.", file=sys.stderr)
        return 2
    if args.jsonl:
        records.sort(key=lambda row: (row[0], row[1]))
    else:
        records = [("", host, merged[host]) for host in sorted(merged)]
    lines = list(format_records(records, args.jsonl, args.show_sources))
    output = "\n".join(lines) + ("\n" if lines else "")
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8", newline="\n") as f:
                f.write(output)
        except OSError as exc:
            print(f"[!] Could not save output: {exc}", file=sys.stderr)
            return 2
    sys.stdout.write(output)
    return 1 if partial else 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted", file=sys.stderr)
        sys.exit(130)
