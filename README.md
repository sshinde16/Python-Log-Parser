# Log Parser: Security Insights from Log Files

Python scripts that parse security-relevant log files and produce summary insights for security monitoring. Two log formats are supported:

| Script | Log format | Example use |
| --- | --- | --- |
| `logparser.py` | Common Log Format (web server access logs) | request success rate, top paths, server errors |
| `keyvalue_parser.py` | Timestamp + `key=value` pairs, with quoted values | access control and camera events, login failures |

All parsing is written by hand using only the Python standard library. No third-party log-parsing packages are used.

## Common design

Both parsers follow the same structure:

1. **Stream the file line by line** (`for line in f`), so memory use for reading does not grow with file size.
2. **Parse each line into a dictionary:** `{"Timestamp": datetime, "Fields": {...}}`. Keeping the same shape for every format means the analysis code works on either one.
3. **Skip and count malformed lines.** Each line is parsed inside `try/except (ValueError, IndexError)`. `ValueError` covers bad timestamps and pieces that are not `key=value`; `IndexError` covers lines with missing fields. Only data errors are caught, so bugs in the code still surface.
4. **Summarize with `collections.Counter` and `defaultdict`**, in a single O(n) pass per insight.

---

## 1. Common Log Format parser (`logparser.py`)

### Log format

```
10.0.0.5 - carol [16/Dec/2026:09:00:50 -0800] "GET /images/logo.png HTTP/1.1" 200 24470
```

| Field | Example | Notes |
| --- | --- | --- |
| IP | `10.0.0.5` | client address |
| ident | `-` | almost always `-` |
| user | `carol` | `-` means not logged in |
| timestamp | `[16/Dec/2026:09:00:50 -0800]` | parsed with `%d/%b/%Y:%H:%M:%S %z` |
| request | `"GET /images/logo.png HTTP/1.1"` | method, path, protocol |
| status | `200` | HTTP status code |
| bytes | `24470` | `-` means no body was sent |

### How it parses

In CLF the request path never contains a space, so splitting on spaces puts every field at a fixed position. The timestamp's two pieces are rejoined and its brackets stripped before parsing; the quote is stripped from the method.

### Insights

- Overall request success rate
- Requests per HTTP method (GET, POST)
- Top 3 most requested paths
- Logged-in users ranked by number of requests
- Paths that returned server errors (5xx)

### Usage

Put the log in the same folder as the script, named `access.log`, then run:

```
python logparser.py
```

### Sample output

From the included synthetic sample (142 lines; 137 parsed, 4 malformed lines skipped):

```
137
Success rate:  62.0
No. of requests using GET and POST methods:  [('GET', 118), ('POST', 19)]
Top 3 most requested paths:  [('/login', 28), ('/index.html', 24), ('/images/logo.png', 21)]
Users who made most requests:  [('carol', 23), ('bob', 22), ('alice', 21), ('admin', 1)]
Paths with errors:  Counter({'/images/logo.png': 2, '/index.html': 2, '/static/app.js': 2})
```

---

## 2. Key=value parser (`keyvalue_parser.py`)

### Log format

Each line starts with a timestamp, followed by `key=value` pairs. Values containing spaces are wrapped in double quotes:

```
2026-12-14T07:31:30Z action=badge_scan actor=priya door="Loading Dock" result=granted
2026-12-14T07:36:03Z action=camera_status camera=cam-lobby status=offline
2026-12-14T08:02:41Z action=login actor=marcus ip=10.20.0.11 result=success
```

### How it parses

1. Split off the timestamp at the first space and parse it with `%Y-%m-%dT%H:%M:%SZ`.
2. Split the rest into `key=value` pieces with a regular expression that keeps quoted values together, so `door="Loading Dock"` stays one piece even though it contains a space:

   ```python
   re.compile(r'(?:[^\s"]|"(?:\\.|[^"])*")+')
   ```

   Each match is a run of non-space characters, where anything inside double quotes (including spaces and escaped quotes) counts as one unit.
3. Split each piece at the first `=` into key and value, and strip the surrounding quotes from quoted values.

Lines with an unterminated quote, a piece with no `=`, a missing timestamp or an invalid date are skipped and counted.

### Insights

<!-- TODO: replace this list with the insights your script actually prints -->
- TODO: event counts by action type
- TODO: login successes vs failures
- TODO: failed logins by source IP
- TODO: distinct users targeted per IP (password spraying)

### Usage

```
python keyvalue_parser.py
```

### Sample output

```
Status code per API:  [('200', 94), ('403', 16), ('401', 6)]
198.18.7.44 -> 8 endpoints:  ['/api/v1/admin', '/api/v1/audit', '/api/v1/doors', '/api/v1/export', '/api/v1/footage', '/api/v1/keys', '/api/v1/settings', '/api/v1/users']
```

---

## Why these insights matter for security

- **A low success rate** or a spike in 401/403 responses can indicate credential attacks.
- **One IP failing against many different users** is a sign of password spraying.
- **Unexpected paths** among the most requested can reveal scanning or probing.
- **Rare accounts** (for example, `admin` appearing once) are worth checking against failed logins from the same IP.
- **Server errors** clustered on one endpoint can indicate a bug or an attempt to break it with malformed input.

## Sample data

The log files in this repository contain **synthetic data generated for demonstration**. They do not contain real logs from any organization.

## Roadmap

- [ ] Detection functions: brute force (failures within a time window), path probing (`/.env`, `/.git`), unusual data volume
- [ ] Firewall log support (timestamp with a space, summing byte counts)
- [ ] Export parsed records and findings to CSV
- [ ] Command-line options for the input file and detection thresholds
- [ ] Unit tests for tricky lines (quoted values, bad timestamps, missing fields, `-` values)
