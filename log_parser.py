from models import Log, HTTPMethod

import re
from datetime import datetime

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/\d(?:\.\d)?" '
    r'(?P<status>\d{3}) (?P<size>\d+) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
    r'(?: (?P<request_time>\d+(?:\.\d+)?))?'
)

APACHE_TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"    # Apache style


def parse_timestamp(value):
    try:
        return datetime.fromisoformat(value)        # ISO format
    except ValueError:
        pass

    try:
        return datetime.strptime(value, APACHE_TIMESTAMP_FORMAT)
    except ValueError:
        raise ValueError(f"Unknown timestamp format: {value}")


class LogParser:
    def __init__(self):
        self.logs = []
        self.invalid_lines = []

    def parse_logs(self, file_path):
        with open(file_path, 'r') as file:
            for line in file:
                log = self.parse_log(line)
                if log:
                    self.logs.append(log)
                else:
                    self.invalid_lines.append(line)

    def parse_log(self, log_line):
        raw_line = log_line.strip()
        match = LOG_PATTERN.fullmatch(raw_line)
        if not match:
            return None
        else:
            try:
                return Log(
                    raw_line=raw_line,
                    ip=match["ip"],
                    timestamp=parse_timestamp(match["timestamp"]),
                    method=HTTPMethod(match["method"]),
                    path=match["path"],
                    status=int(match["status"]),
                    size=int(match["size"]),
                    referer=None if match["referer"] == "-" else match["referer"],
                    user_agent=match["user_agent"],
                    request_time=float(match["request_time"] or 0),
                )
            except ValueError:
                return None

    def get_logs(self):
        return self.logs

    def get_invalid_lines(self):
        return self.invalid_lines

    def clear_data(self):
        self.logs = []
        self.invalid_lines = []
