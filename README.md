# Security Log Auditor

A Python tool that reads NGINX/Apache access logs and flags likely attacks
(remote code execution attempts, login brute force, vulnerability scanning,
abnormal request rates). It writes the results as a JSON incident report and a
simple HTML dashboard.

There are two ways it can run:

- **Deterministic mode** – plain rule-based detection in Python. No API key, runs
  instantly. This is the default if no key is set.
- **Agent mode** – a LangChain agent (using the Google Gemini API) that gets the
  parsed evidence through tools, decides which IPs to look at, and writes up the
  incidents in its own words.

I built this to learn how to wire an LLM agent into a real security workflow
instead of just calling a chat API. The idea was to do the heavy parsing in
Python and let the model reason over a small, clean summary rather than dumping
a huge log into the prompt.

## How it's put together

```
access log
   -> log_parser.py       parse each line, build a per-IP profile, run heuristics
   -> security_agent.py    LangChain + Gemini agent with 3 tools, or the fallback
   -> incident_report.json
   -> report_html.py       turns the JSON into index.html
```

The agent has three tools: `get_flagged_ips`, `get_ip_detail`, and
`get_corpus_stats`. It calls them to pull the evidence it wants, then returns the
final report. The whole log never goes into the model context, only the digests.

## What it detects

| Type | Severity | How it's flagged |
|------|----------|------------------|
| `rce_exploit` | critical | command-injection payloads in the URL (ThinkPHP `invokefunction`, `shell_exec`, `wget` of a `.x86/.mips` binary) |
| `brute_force` | high (critical if a login then succeeds) | many 401/403s on login paths from one IP |
| `vulnerability_scan` | high | requests for `/.env`, `/wp-login`, `/.git`, `/phpmyadmin`, etc. |
| `dos_suspected` | low–medium | very high request rate (known crawlers like Googlebot are ignored) |
| `anomalous_origin` | low | blank or missing user-agent over many requests |

## Dataset

I tested it on the **Web Server Access Logs** dataset from Kaggle:

- https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs
- The archive contains `access.log` (NGINX combined format, ~10.3M lines,
  ~3.5 GB) from the Iranian e-commerce site zanbil.ir, plus
  `client_hostname.csv`.

The full log is too big to keep in the repo, so I included `sample_access.log`
(519 lines) which is a slice of the real `access.log` with some of the actual
attack traffic left in, so the detections are reproducible without downloading
3.5 GB.

To run on the full file, download it from Kaggle and point `--log` at it.

## What it found in the Kaggle log

Running it over the real `access.log` turned up genuine attacks, not made-up
test data:

- **ThinkPHP RCE dropping botnet malware** was by far the most common. Dozens of
  IPs sent the same payload
  (`/index.php?s=/index/\think\app/invokefunction&...shell_exec...`) that runs a
  shell command to `wget` a Mirai-family binary into `/tmp` and execute it.
  Binaries seen included `Yowai.x86`, `Tsunami.x86`, `Solstice.mips`,
  `Scorpion.x86` and others, targeting multiple CPU architectures.
- **WordPress login scanning** – repeated `/wp-login.php` hits from bots, even
  though the site doesn't run WordPress.
- **Config/secret probing** – scans for `/.env`, `/.git/config`, `/phpmyadmin`,
  `/xmlrpc.php`.
- **High-rate single IPs** doing hundreds to thousands of requests per minute.

Full write-up with example payloads in [THREATS.md](THREATS.md).

## Running it

Install dependencies:

```bash
pip install -r requirements.txt
```

Run without a key (rule-based, works right away):

```bash
python security_agent.py --no-llm --html
```

Run with the Gemini agent:

1. Get a free key at https://aistudio.google.com/apikey
2. Copy `.env.example` to `.env` and put your key in it:
   ```
   GOOGLE_API_KEY=your_key_here
   ```
3. Run:
   ```bash
   python security_agent.py --html
   ```

Then open `index.html` in a browser.

### Options

| Flag | Default | Meaning |
|------|---------|---------|
| `--log` | `sample_access.log` | log file to read |
| `--out` | `incident_report.json` | where to write the JSON |
| `--model` | `gemini-3.5-flash-lite` | Gemini model |
| `--top` | `20` | only investigate the top N IPs by priority (`0` = all) |
| `--html` | off | also write the HTML dashboard |
| `--no-llm` | off | force rule-based mode |

Note: the Gemini free tier allows only about 5 requests per minute, so a run can
hit a rate limit. The client retries with backoff; if it still fails it falls
back to rule-based mode and says so.

## Files

```
security_agent.py   the agent + report generation + CLI
log_parser.py       parsing, per-IP profiles, detection heuristics
report_html.py      JSON -> HTML dashboard
sample_access.log   519-line demo log (real attacks included)
incident_report.json / index.html   example output
THREATS.md          notes on the attacks found in the Kaggle data
```

## Notes / limitations

- The parser expects the NGINX/Apache combined log format. Lines that don't
  match are skipped.
- Detection is heuristic, so it can miss things or over-flag. The rule-based and
  agent modes don't always agree, which is kind of the point of keeping both.
- This is for defensive/learning use. The malware URLs in THREATS.md are real
  indicators from old public botnet campaigns.

## License

MIT
