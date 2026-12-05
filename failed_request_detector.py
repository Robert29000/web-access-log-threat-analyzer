"""Detect bursts of failed requests and explain them with the reason checker."""

from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from datetime import datetime, timedelta

from models import Incident, Log
from reason_checker import get_reasons, is_failed


FAILURE_THRESHOLD = 10


def detect(logs: list[Log], window: int = 10) -> list[Incident]:
    """Return incidents containing 10+ failures per IP in ``window`` minutes.

    Window boundaries are inclusive. Overlapping qualifying request ranges
    from the same IP merge into one incident, which can exceed one window.
    Each incident includes all that IP's requests between its first and last
    qualifying failure, including successful requests for context.

    Input may be unsorted; neither the input list nor its Log objects change.
    Timestamps must be consistently timezone-aware or consistently naive.
    ``window`` must be a positive integer number of minutes.
    """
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
