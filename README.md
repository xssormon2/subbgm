# subbgm

**Passive subdomain discovery — lightweight, fast and simple.**

Collect subdomain candidates from public records without directly contacting the target website. No API keys or third-party Python packages are required for the default sources.

**Version:** 1.4.0 | **Python:** 3.10+

## Installation

Kali Linux / Debian / Ubuntu:

```bash
sudo apt update
sudo apt install -y git python3
git clone https://github.com/xssormon2/subbgm.git
cd subbgm
sudo install -m 0755 subbgm.py /usr/local/bin/subbgm
subbgm -h
```

Alternatively, run `python3 subbgm.py -h` from the cloned folder without installing globally. Update with `git pull` and repeat the install command if installed globally.

## Usage

```bash
subbgm -d example.com
subbgm -d https://example.com --free -cs
subbgm -d example.com --free --min-sources 2 -cs
subbgm -dL domains.txt -silent
subbgm -d example.com -o results.txt
subbgm -d example.com -oJ -o results.jsonl
subbgm -d example.com --import-results tool.txt
```

| Option | Purpose |
| --- | --- |
| `--free` | Use public sources without API keys |
| `-s SOURCE` / `-ls` | Select or list sources |
| `-f ENGINE` | Select optional search engine (requires its API key) |
| `-cs` / `--min-sources N` | Show sources or require N source labels |
| `-dL FILE` | Read up to 20 domains or URLs |
| `-o FILE` / `-oJ` | Save text or output JSON Lines |
| `--import-results FILE` | Merge plain-text hostnames from other tools |
| `-silent` | Hide progress and decoration, retain errors |
| `-h` / `--version` | Show all options or version |

## Sources

| Default source | Free access |
| --- | --- |
| [Subdomain Center](https://subdomain.center/) | Up to 500 candidates/query |
| [HackerTarget](https://hackertarget.com/find-dns-host-records/) | 20 queries/day, 50 results/query |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | Optional `CERTSPOTTER_API_KEY` |
| [urlscan](https://docs.urlscan.io/apis/urlscan-openapi/search) | Optional `URLSCAN_API_KEY` |

OTX is enabled with an optional `OTX_API_KEY`. Google, Bing and DuckDuckGo require `SERPAPI_KEY`; Brave requires `BRAVE_SEARCH_API_KEY`. Provider quotas and availability vary. Use `--free` to ignore configured keys.

## Safety and testing

- Use only authorized domains. Search providers may observe queries and connection information; anonymity is not guaranteed.
- No DNS resolution, port scanning, or direct requests to target hosts. Results are candidates, not verified live hosts.
- Existing output files are not overwritten. Errors and partial results are reported separately; check `--help` for exit codes.
- **168 automated tests passed** on Python 3.10, 3.11 and 3.12. Run `python3 -m unittest -v` to test with simulated responses.

## بالعربي

أداة خفيفة لاكتشاف النطاقات الفرعية من المصادر العامة دون اتصال مباشر بالموقع المستهدف. لتجربة البحث المجاني: `subbgm -d example.com --free`. ولعرض كل الأوامر: `subbgm -h`.
