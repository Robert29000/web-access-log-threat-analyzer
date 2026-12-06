from dataclasses import dataclass
from enum import Enum

from datetime import datetime

class HTTPMethod(Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    

@dataclass
class Log:
    raw_line: str
    ip: str
    timestamp: datetime
    method: HTTPMethod
    path: str
    status: int
    size: int
    referer: str | None
    user_agent: str
    request_time: float = 0.0

    def is_failed(self) -> bool:
        """A request failed when the server answered 4xx or 5xx."""
        return 400 <= self.status <= 599

@dataclass
class Incident:
    ip: str
    start_time: datetime
    end_time: datetime
    requests: list[Log]
    reasons: list[str]
    