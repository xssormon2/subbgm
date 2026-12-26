# subbgm

**Passive subdomain discovery for security researchers and authorized assessments.**

subbgm is a lightweight Python command-line tool that collects public subdomain records from certificate transparency logs and optional search-engine APIs. It normalizes, filters and deduplicates results without directly connecting to the target website.

**Version:** 1.2.1 · **Python:** 3.10+ · **Dependencies:** Python standard library only

[Installation](#installation) · [Quick start](#quick-start) · [Commands](#command-reference) · [Search engines](#search-engines) · [Troubleshooting](#troubleshooting) · [Arabic guide](#الدليل-العربي)

## Features

- Discover subdomains using crt.sh and Cert Spotter.
- Select Google, Bing, DuckDuckGo or Brave Search with the `-f` option and the appropriate API credentials.
- Accept a domain with or without `http://` or `https://`.
- Process a single domain or a list of up to 20 distinct domains.
- Filter out unrelated domains, wildcard entries and duplicate results.
- Export plain text or JSON Lines, optionally including the source of each result.
- Continue returning available results when an individual provider fails.

Use the tool only for domains you own or have permission to assess.

## Installation

### Kali Linux / Debian / Ubuntu

Install Python and Git, then clone the repository:

```bash
sudo apt update
sudo apt install -y git python3

git clone https://github.com/xssormon2/subbgm.git
cd subbgm
python3 subbgm.py --help
```

### Run from anywhere (optional)

```bash
sudo install -m 0755 subbgm.py /usr/local/bin/subbgm
subbgm --help
subbgm --version
```

Root privileges are not needed to run the tool. If you skip installation, replace `subbgm` in the examples with `python3 subbgm.py`. On Windows, use `py subbgm.py`. Internet access is required for discovery.

### Update to the latest version

From the cloned repository:

```bash
git pull
```

If you installed the command globally, repeat the optional install command.

## Quick start

**Discover subdomains using certificate transparency sources:**

```bash
subbgm -d example.com
```

The following inputs are also accepted:

```bash
subbgm -d http://example.com
subbgm -d https://example.com/path
```

Only the hostname is used. Paths, query strings, fragments and valid ports are ignored. URLs containing credentials, unsupported protocols or invalid hosts are rejected.

**Choose a search engine (requires its API key):**

```bash
subbgm -d example.com -f google
subbgm -d example.com -f bing --search-only
```

**View sources and export results:**

```bash
subbgm -d example.com -cs
subbgm -d example.com -o results.txt
subbgm -d example.com -oJ -o results.jsonl
```

**Process multiple domains:**

```bash
subbgm -dL domains.txt -silent
```

Put one domain or HTTP(S) URL per line in `domains.txt`. Blank lines and comment lines beginning with `#` are ignored. Output files must not already exist.

## Command reference

| Option | Description |
| --- | --- |
| `-d DOMAIN` | Discover subdomains of one domain or HTTP(S) URL |
| `-dL FILE` | Read up to 20 distinct domains or URLs from a file |
| `-s crtsh,certspotter` | Select certificate transparency sources |
| `-f ENGINE` | Select Google, Bing, DuckDuckGo, Brave or `all` |
| `--search-only` | Use only search engines selected with `-f` |
| `-ls` | List available sources and search engines |
| `-cs` | Show the source of each result |
| `-o FILE` | Save results to a new file |
| `-oJ` | Output JSON Lines |
| `-silent` | Hide progress; warnings and errors remain visible |
| `--timeout 30` | Set the per-request timeout (1–120 seconds) |
| `--pages 5` | Limit Cert Spotter pagination (1–20 pages) |
| `-h`, `--help` | Show all options and examples |
| `--version` | Show the current version |

## Search engines

Certificate transparency sources are enabled by default. Search engines are optional and require the corresponding API key.

| Provider | Environment variable |
| --- | --- |
| [crt.sh](https://crt.sh/) | None |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | `CERTSPOTTER_API_KEY` (optional) |
| Google, Bing, DuckDuckGo via [SerpApi](https://serpapi.com/) | `SERPAPI_KEY` |
| [Brave Search](https://api-dashboard.search.brave.com/documentation/services/web-search) | `BRAVE_SEARCH_API_KEY` |

Select one or more engines:

```bash
subbgm -d example.com -f duckduckgo
subbgm -d example.com -f brave
subbgm -d example.com -f google,brave -cs
subbgm -d example.com -f all
```

Use a masked prompt to enter a temporary API key in Bash without putting the secret in your command history:

```bash
bash
read -rs -p "SerpApi key: " SERPAPI_KEY; echo
export SERPAPI_KEY
subbgm -d example.com -f google --search-only
unset SERPAPI_KEY
```

Use the corresponding environment variable for Brave or Cert Spotter. Check provider terms, quotas and pricing. Never commit API keys or store them in domain lists or result files.

## Troubleshooting

| Message | Meaning / suggested action |
| --- | --- |
| `invalid hostname` or `invalid domain or HTTP(S) URL` | Verify the input format and spelling |
| `no subdomains found` | Search completed with zero matching records; verify the spelling or try other sources |
| `no subdomains returned by available sources` | Some sources reported warnings; results may be incomplete |
| `all selected sources failed` | Check internet connectivity, provider availability, quotas and API credentials |
| `HTTP 429 (rate limited)` | A provider has limited requests; check its quota and retry later |
| `output already exists` | Choose a different filename; existing files are never overwritten |

A valid-looking but misspelled domain cannot always be identified by passive discovery. Zero results do not prove the domain or website is nonexistent.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Successful search, including zero matches |
| `1` | Partial results or provider warning |
| `2` | Invalid arguments, all sources failed or output error |
| `130` | Interrupted by the user |

Status messages and warnings go to standard error so result files and piped output remain clean.

## Security and privacy

- Requests use fixed HTTPS provider endpoints; redirects are blocked.
- API keys are read from environment variables and are not included in result files.
- Domain names are normalized, matched to the requested scope and deduplicated.
- Input size, response size, request timeouts and pagination are limited.
- Queries are sent to selected third-party providers, which may observe domain names and connection information. Avoid submitting confidential targets without permission.
- The tool does not perform DNS resolution, port scanning, exploitation or direct requests to discovered hosts.

Results are public-record candidates, not verified live hosts. Discovery may be incomplete; the tool does not guarantee anonymity or website availability.

## Testing

```bash
python3 -m unittest -v
python3 subbgm.py --help
```

The suite contains **122 automated tests** for URL input, domain scope, provider response handling, HTTPS restrictions, credential redaction, pagination, error messages, CLI options and output safety.

GitHub Actions runs the suite on Python 3.10, 3.11 and 3.12. Tests use synthetic responses and dummy credentials; they do not verify live provider availability or guarantee complete discovery.

## الدليل العربي

**subbgm** أداة سطر أوامر لحصر النطاقات الفرعية عبر السجلات العامة للشهادات ومحركات البحث، دون الاتصال المباشر بالموقع المستهدف.

- تدعم كتابة النطاق مع أو بدون `http://` و`https://`.
- تدعم اختيار Google وBing وDuckDuckGo وBrave باستخدام `-f` ومفتاح API المناسب.
- تحفظ النتائج في ملفات نصية أو JSON Lines، وتوضح أخطاء الإدخال والبحث.

لتثبيتها على كالي، اتبع قسم [Installation](#installation). بعد التثبيت:

```bash
subbgm -h
subbgm -d example.com
subbgm -d https://example.com -cs
subbgm -d example.com -o results.txt
```

عدم العثور على نطاقات فرعية لا يعني أن الموقع غير موجود. استخدم الأداة فقط على النطاقات المصرح لك بتقييمها، ولا تحفظ مفاتيح API داخل المشروع.
