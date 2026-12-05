# Web Access Log Threat Analyzer

Analyze Apache/Nginx access logs for suspicious bursts of failed requests.

Keywords: log analysis, threat detection, sliding window.

## Failed-request detector

Requires Python 3.10+ and uses only the standard library. Run from the project
root. The detector is ready for the CLI/output module to call:

```python
from failed_request_detector import detect
from log_parser import LogParser

parser = LogParser()
parser.parse_logs("path/to/access.log")
incidents = detect(parser.get_logs(), window=10)

for incident in incidents:
    print(incident.ip, incident.start_time, incident.end_time)
    print(len(incident.requests), incident.reasons)
```

`detect(logs: list[Log], window: int = 10) -> list[Incident]` accepts the parser's
`Log` objects. Pass the CLI's `args.window` as `window`, in minutes; it must be a
positive integer. The threshold is 10 failed requests (HTTP 400-599), counted
separately for each IP in a sliding window, with both boundaries included.
Successful requests and sensitive paths alone cannot trigger an incident.

Each `Incident` in `models.py` contains `ip`, `start_time`, `end_time`, `requests`
(a chronological list of the original `Log` objects), and `reasons` (a list of
strings). The detector calls `reason_checker.get_reasons()` internally once per
incident, so callers receive the explanations together with the results.

Overlapping qualifying request ranges from one IP merge into one incident.
Separate ranges remain separate incidents, even for the same IP. A sustained
burst can therefore last longer than the configured window. Each range starts
at its first qualifying failure and ends at its last; requests from that IP
inside the range are included as context, including successful requests and
requests with the same boundary timestamps. `len(incident.requests)` is the
total request count; the failure count appears in `reasons`.

Input order does not matter, and the input list and `Log` objects are not
modified. Timestamps must be all timezone-aware or all naive; the provided
sample formats have timezone offsets. Results are ordered by start time, then
IP. Apply any result filters after detection so they do not change which
requests contribute to the threshold. Filtering and terminal display are
separate integration steps.

## Tests

```sh
python -m unittest tests.test_failed_request_detector -v
python -m tests.test_reason_checker
```

Detector tests use synthetic requests and do not require the coach's log files.
