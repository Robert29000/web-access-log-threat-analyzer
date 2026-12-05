from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from models import Log
from reason_checker import get_reasons, is_failed

# 10 default..
FAILURE_THRESHOLD = 10


@dataclass
class Incident:
    ip: str
    start_time: datetime
    end_time: datetime
    requests: list[Log]
    reasons: list[str]


def detect(logs: list[Log], window: int = 10) -> list[Incident]:
    # find 10+ failures per IP within {window} minutes.

    if isinstance(window, bool) or not isinstance(window, int) or window <= 0:
        raise ValueError("window must be a positive integer number of minutes")

    duration = timedelta(minutes=window)
    requests_by_ip: dict[str, list[Log]] = defaultdict(list)
    for log in logs:
        requests_by_ip[log.ip].append(log)

    incidents = []
    for ip, requests in requests_by_ip.items():
        requests.sort(key=lambda log: log.timestamp)
        failures: deque[Log] = deque()
        ranges: list[tuple[datetime, datetime]] = []

        for request in requests:
            if not is_failed(request):
                continue

            # Only failures still inside this IP's sliding window count.
            while failures and request.timestamp - failures[0].timestamp > duration:
                failures.popleft()
            failures.append(request)

            if len(failures) < FAILURE_THRESHOLD:
                continue

            start = failures[0].timestamp
            end = request.timestamp
            if ranges and start <= ranges[-1][1]:
                ranges[-1] = (ranges[-1][0], end)
            else:
                ranges.append((start, end))

        if not ranges:
            continue

        timestamps = [request.timestamp for request in requests]
        for start, end in ranges:
            # Include context at both boundaries, even with tied timestamps.
            incident_requests = requests[
                bisect_left(timestamps, start):bisect_right(timestamps, end)
            ]
            incidents.append(Incident(
                ip=ip,
                start_time=start,
                end_time=end,
                requests=incident_requests,
                reasons=get_reasons(incident_requests),
            ))

    return sorted(incidents, key=lambda incident: (incident.start_time, incident.ip))
