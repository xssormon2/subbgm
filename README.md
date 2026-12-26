# subbgm v1.2.1

A lightweight Python CLI for **passive subdomain discovery**, using public certificate transparency records and optional web search APIs. Use it only for domains you own or are authorized to assess. No third-party Python packages are needed.

## Install on Kali Linux

Install Git and Python, then clone the official repository:

```bash
sudo apt update
sudo apt install -y git python3
git clone https://github.com/xssormon2/subbgm.git
cd subbgm
python3 subbgm.py -h
```

Optional: install the command on your PATH so it works from any directory:

```bash
sudo install -m 0755 subbgm.py /usr/local/bin/subbgm
subbgm --help
subbgm --version
```

No root privileges are needed to run the tool. For future updates, run `git pull` from the original clone and repeat the optional install command if you used it. Python 3.10+ and internet access are required. On Windows, use `py subbgm.py` instead of `python3 subbgm.py`.

## Quick start

```bash
subbgm -d example.com
subbgm -d http://example.com
subbgm -d https://example.com/path
subbgm -d example.com -cs
subbgm -d example.com -o results.txt
subbgm -d example.com -oJ -o results.jsonl
subbgm -dL domains.txt -silent
subbgm -ls
```

If you skipped optional installation, replace `subbgm` with `python3 subbgm.py`. Use a domain you are authorized to assess. The examples use a reserved example domain. Both `-d` and `-dL` accept bare domain names or HTTP(S) URLs. The tool extracts only the hostname, ignoring paths, query strings, fragments and valid ports; it does not request the input website. URLs containing credentials, invalid hosts or unsupported protocols are rejected.

## Command reference

| Flag | Purpose |
| --- | --- |
| `-h`, `--help` | Print usage, examples and exit codes |
| `--version` | Display the current version |
| `-d DOMAIN` | One root domain or HTTP(S) URL |
| `-dL FILE` | Up to 20 distinct domains or HTTP(S) URLs, one per line |
| `-s crtsh,certspotter` | Select certificate sources |
| `-f google` | Choose Google, Bing, DuckDuckGo or Brave; use commas, repeat the flag, or use all |
| `--search-only` | Use only selected search engines |
| `-ls` | List all supported sources |
| `-cs` | Show sources for each result |
| `-o FILE` | Write results to a new file |
| `-oJ` | Export JSON Lines |
| `-silent` | Hide progress (warnings remain visible) |
| `--timeout 30` | Per-request timeout, 1–120 seconds |
| `--pages 5` | Cert Spotter page limit, 1–20 |

Output files must not already exist; the CLI will not overwrite them.

## Optional search engines

```bash
subbgm -d example.com -f google
subbgm -d example.com -f bing --search-only
subbgm -d example.com -f duckduckgo
subbgm -d example.com -f brave -cs
subbgm -d example.com -f google,brave -oJ -o findings.jsonl
subbgm -d example.com -f all
```

| Source | API key environment variable |
| --- | --- |
| [crt.sh](https://crt.sh/) | None |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | CERTSPOTTER_API_KEY (optional, subject to limits) |
| Google, Bing, DuckDuckGo via [SerpApi](https://serpapi.com/) | SERPAPI_KEY |
| [Brave Search](https://api-dashboard.search.brave.com/documentation/services/web-search) | BRAVE_SEARCH_API_KEY |

Check the provider's terms and pricing before using a key. For a temporary key in a Bash session, use a masked prompt rather than typing the key into shell history:

```bash
bash
read -rs -p "SerpApi key: " SERPAPI_KEY; echo
export SERPAPI_KEY
subbgm -d example.com -f google --search-only
unset SERPAPI_KEY
```

Use the analogous named variable for Brave or Cert Spotter. Never commit API keys to the repository or put them into domain lists/output files. Google, Bing and DuckDuckGo results require SerpApi; Brave requires its own API key. The original certificate sources can run without search API keys.

## Safety, privacy and limitations

- Queries only fixed, HTTPS-enabled data provider endpoints; follows no redirects and never requests the target result URLs.
- Exact domain-suffix matching, IDNA normalization, deduplication and wildcard exclusion. A found hostname does not prove that it is currently reachable.
- API keys are read from environment variables and not written to results. Search queries are sent to selected third-party providers; do not submit confidential domains without authorization.
- Limits domain-list input to 64 KiB, 20 unique domains, per-request timeout, response size and certificate pagination.
- Rate limits and provider errors are reported; other sources can still return results. Search requests may consume provider quota.
- No DNS resolution, port scans, exploitation, direct requests to discovered hosts or guaranteed completeness.

### Understanding errors and empty results

| Message | Meaning | Exit code |
| --- | --- | --- |
| `invalid hostname` / `invalid domain or HTTP(S) URL` | Invalid input format; check spelling and use a domain or HTTP(S) URL | 2 |
| `no subdomains found` | Selected providers responded without matching subdomains; check spelling. This is not proof that the domain is nonexistent | 0 |
| `no subdomains returned by available sources` | At least one source reported a warning; the empty result may be incomplete | 1 |
| `could not check domain; all selected sources failed` | Provider requests failed, for example because of connectivity, quota or credentials | 2 if all domains fail; 1 if other domains succeed |

Messages go to standard error, so result files and piped output remain clean. The `-silent` flag suppresses informational messages, but not failures or provider warnings. A syntactically valid misspelled domain cannot always be detected by passive discovery; subbgm does not make DNS or website availability checks.

Exit codes: **0** successful request (including zero matches); **1** partial results/provider warning; **2** all sources failed or invalid arguments; **130** interrupted.

## Testing

```bash
python3 -m unittest -v
python3 subbgm.py --help
```

The suite contains **122 automated tests**, including the original 100 tests plus 17 URL-input and 5 error-reporting regression tests. Coverage areas include URL normalization and credential rejection, domain validation and scope, HTTPS transport and redirect restrictions, response limits, credential redaction, provider parsing and pagination, aggregation, CLI options and exit codes, and output file safety. Tests use synthetic responses and dummy credentials, not live requests. GitHub Actions runs the full suite on Python 3.10, 3.11 and 3.12. Passing tests do not guarantee live provider availability, complete discovery, or anonymity; live search requires valid provider credentials.

## بالعربي

أداة لحصر النطاقات الفرعية الظاهرة في سجلات الشهادات العامة ومحركات البحث. للتثبيت على كالي، نفّذ أوامر **Install on Kali Linux** أعلاه، واكتب `subbgm -h` لعرض جميع الخيارات بعد التثبيت الاختياري. تستطيع كذلك التشغيل مباشرةً باستخدام `python3 subbgm.py -h`. تقبل الأداة النطاق مع أو بدون http:// أو https:// وتستخرج اسم المضيف فقط. استخدمها على نطاقات تملك صلاحية تقييمها، ولا تحفظ مفاتيح API داخل ملفات المشروع.
