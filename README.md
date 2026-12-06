# Web Access Log Threat Analyzer

This tool reads a web server access log and finds suspicious IP addresses.
An IP address is suspicious when it makes 10 or more failed requests in a short time.
For each suspicious IP address, the tool shows the time range, the reasons, and the failed requests.

## Requirements

- Python 3.10 or newer.
- No other packages are necessary.

## How to use the tool

Run the tool from the project folder:

```bash
python3 main.py --log-file <path to log file> [options]
```

### Options

| Option | Required | Description |
|---|---|---|
| `--log-file FILE` | Yes | The path to the access log file. |
| `--window MINUTES` | No | The length of the time window in minutes. The default is 10. The value must be a positive integer. |
| `--ip IP` | No | Show only the incidents of this IP address. |
| `--status CODE` | No | Show only the failed requests with this status code. |
| `--path PATH` | No | Show only the failed requests to this path. The path must match exactly. |
| `-h`, `--help` | No | Show the help text. |

You can use only one filter at a time: `--ip`, `--status`, or `--path`.
If you use two filters together, the tool shows an error.

### Examples

Analyze a log file:

```bash
python3 main.py --log-file test_data/access_sample.log
```

Use a 5-minute window:

```bash
python3 main.py --log-file test_data/access_sample.log --window 5
```

Show only the incidents of one IP address:

```bash
python3 main.py --log-file test_data/access_sample.log --ip 192.0.2.10
```

Show only the failed requests with status 404:

```bash
python3 main.py --log-file test_data/access_sample.log --status 404
```

## How the tool works

The tool has four parts. Each part does one task.

```text
command line -> CLI -> Parser -> Detector (+ Reason checker) -> Filter and output -> terminal
```

### 1. CLI module (`cli.py`)

The CLI module reads the options from the command line.
It makes sure that `--log-file` is present.
It also makes sure that you use only one filter.

### 2. Parser module (`log_parser.py`)

The parser reads the log file line by line.
It changes each line into a `Log` object with these fields:
IP address, time, method, path, status code, response size, referer, user agent, and request time.
The `Log` object also keeps the original line.

The parser accepts two time formats:

- Apache format, for example `02/Nov/2026:10:06:20 +0000`.
- ISO 8601 format, for example `2026-11-02T10:06:20+00:00`.

If a line is incomplete or incorrect, the parser does not stop.
It skips the line and adds it to the list of invalid lines.

### 3. Detector module (`failed_request_detector.py`) and reason checker module (`reason_checker.py`)

The detector finds the incidents:

1. It puts the requests into groups by IP address.
2. It sorts the requests of each IP address by time.
3. It counts the failed requests in a sliding time window. A request fails when its status code is 4xx or 5xx.
4. When an IP address has 10 or more failed requests in the window, the detector marks an incident.
5. If two incidents of the same IP address overlap, the detector joins them into one incident.

An incident contains the IP address, the start time, the end time, the requests, and the reasons.

The reason checker explains why an incident is suspicious.
It does not find incidents itself. It gives these reasons:

- **Failed requests:** the number of failed requests for each status code.
- **Login brute-force:** 5 or more failed requests to a login page, for example `/login`.
- **Path scanning:** failed requests to 5 or more different paths.
- **Sensitive paths:** requests to paths that attackers often try, for example `/admin`, `/wp-admin`, `/.env`, or backup files such as `backup.zip`.

One request to a sensitive path is not an incident.
The tool shows a sensitive path only as a reason for an incident that the detector found.

### 4. Filter and output (`main.py`)

The filters do not change the detection.
The detector always uses all lines of the log file.
After the detection, the filters select the data to show:

- `--ip` shows only the incidents of that IP address.
- `--status` and `--path` show only the failed requests that match. If an incident has no matching requests, the tool does not show the incident.
- The reasons always describe the full incident.

The output shows the number of parsed lines, the number of invalid lines, and the number of incidents.
Then it shows each incident with its reasons and its failed requests, in the format of the original log file.
If no incident matches the filter, the tool shows `No incidents match the filters`.

## Tests

Run the tests from the project folder:

```bash
python3 -m tests.test_reason_checker
```
