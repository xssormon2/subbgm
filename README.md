# subbgm

**Lightweight CLI for passive subdomain discovery.**

Find public subdomain records using certificate transparency logs, historical DNS and public scan records, plus optional search-engine APIs, without directly connecting to the target website.

**Version:** 1.4.0 | **Python:** 3.10+ | **Dependencies:** Standard library only

## Features

- Use four public sources by default: Subdomain Center, Cert Spotter, urlscan and HackerTarget; optional OTX passive DNS.
- Select Google, Bing, DuckDuckGo or Brave Search.
- Accept domains with or without HTTP/HTTPS.
- Filter unrelated domains, wildcard entries and duplicates.
- Process domain lists and export text or JSON Lines.

## Installation

On Kali Linux, Debian or Ubuntu:

```bash
sudo apt update
sudo apt install -y git python3
git clone https://github.com/xssormon2/subbgm.git
cd subbgm
python3 subbgm.py -h
```

Optional: install the command globally:

```bash
sudo install -m 0755 subbgm.py /usr/local/bin/subbgm
subbgm --help
```

No root access is required to run the tool. Without global installation, replace `subbgm` with `python3 subbgm.py` in the examples; on Windows, use `py subbgm.py`. To update, run `git pull` inside the cloned repository and repeat the optional global installation if applicable.

## Usage

```bash
subbgm -d example.com
subbgm -d https://example.com -cs
subbgm -d example.com -f google
subbgm -d example.com --free -cs
subbgm -dL domains.txt -silent
subbgm -d example.com -o results.txt
subbgm -d example.com -oJ -o results.jsonl
```

URLs are normalized to their hostname. HTTP and HTTPS are both supported; paths, query strings and valid ports are ignored. Search engines require API credentials. Domain lists accept one domain or URL per line, and existing output files are not overwritten. Desert icons (🌴 🐪 ☀️) appear only in compatible interactive terminals; `-silent` hides them.

## Commands

| Option | Description |
| --- | --- |
| `-d DOMAIN` | Discover subdomains of a domain or URL |
| `-dL FILE` | Read up to 20 distinct domains or URLs |
| `-s SOURCE` | Select one or more passive sources; see list below |
| `--free` | Use keyless public sources, ignoring configured API keys |
| `--import-results FILE` | Merge hostnames from another tool (plain text, one per line) |
| `-f ENGINE` | Select Google, Bing, DuckDuckGo, Brave or `all` |
| `--search-only` | Use only selected search engines |
| `-ls` | List available sources |
| `-cs` | Show sources of results |
| `--min-sources N` | Keep candidates reported under at least N source labels |
| `-o FILE` | Save results to a new file |
| `-oJ` | Output JSON Lines |
| `-silent` | Hide decorative icons and progress; keep warnings and errors |
| `--timeout 30` | Request timeout (1–120 seconds) |
| `--pages 5` | Cert Spotter page limit (1–20) |
| `-h`, `--help` | Show instructions and exit codes |
| `--version` | Show the current version |

## Sources and API keys

Subdomain Center, Cert Spotter, urlscan and HackerTarget are enabled by default. OTX is added automatically when `OTX_API_KEY` is configured. Use `--free` to ignore configured credentials. Public endpoints are subject to availability and quotas.

| Source | Environment variable |
| --- | --- |
| [Subdomain Center](https://subdomain.center/) | None (up to 500 candidates per query) |
| [HackerTarget](https://hackertarget.com/find-dns-host-records/) | None (20 queries/day, 50 results/query) |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | `CERTSPOTTER_API_KEY` (optional) |
| [OTX passive DNS](https://otx.alienvault.com/assets/static/external_api.html) | `OTX_API_KEY` (optional) |
| [urlscan public history](https://docs.urlscan.io/apis/urlscan-openapi/search) | `URLSCAN_API_KEY` (optional) |
| Google, Bing, DuckDuckGo via [SerpApi](https://serpapi.com/) | `SERPAPI_KEY` |
| [Brave Search](https://api-dashboard.search.brave.com/documentation/services/web-search) | `BRAVE_SEARCH_API_KEY` |

Set a temporary key using a masked Bash prompt:

```bash
read -rs -p "SerpApi key: " SERPAPI_KEY; echo
export SERPAPI_KEY
subbgm -d example.com -f google --search-only
unset SERPAPI_KEY
```

To merge results from an already-installed external tool, export its hostnames to a text file and run `subbgm -d example.com --free --import-results tool.txt -cs`. Only in-scope hostnames are imported; external programs are not executed by subbgm.

Use the corresponding variable for other providers. Never commit API keys. Check provider terms, quotas and pricing. urlscan searches only existing public records (up to 100 per domain); it never submits a scan.

## Troubleshooting

| Message | Action |
| --- | --- |
| Invalid hostname or URL | Check the format and spelling |
| No subdomains found | Check spelling or try another source; zero results do not prove a domain is nonexistent |
| Source failed / HTTP 429 | Check connectivity, API credentials or provider quota |
| Output already exists | Choose a new filename |

Run `subbgm --help` for detailed options and exit codes.

## Security and testing

- Fixed HTTPS providers, blocked redirects and no direct requests to discovered hosts. Use only authorized domains.
- API keys are not written to results. Third-party providers may observe the query and connection information; anonymity is not guaranteed.
- Discovery is passive: no DNS resolution, port scanning or live-host verification. Results may include stale or unverified candidates. Use `--min-sources 2 -cs` for corroborated results (shared datasets may overlap; this is not live verification).

**168 automated tests** for Python 3.10, 3.11 and 3.12. Tests use simulated responses, not live provider requests.

```bash
python3 -m unittest -v
```

## بالعربي

أداة لحصر النطاقات الفرعية من المصادر العامة ومحركات البحث. للتثبيت اتبع قسم Installation، ثم استخدم `subbgm -h` لعرض الأوامر و`subbgm -d example.com` للبدء. استخدمها فقط على النطاقات المصرح لك بتقييمها.
