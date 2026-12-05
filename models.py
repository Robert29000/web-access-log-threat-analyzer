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
    ip: str
    timestamp: datetime
    method: HTTPMethod
    path: str
    status: int
    size: int
    referer: str | None
    user_agent: str
    request_time: float = 0.0


@dataclass
class Incident:
    """One suspicious burst from an IP, with its requests and explanations."""

    ip: str
    start_time: datetime
    end_time: datetime
    requests: list[Log]
    reasons: list[str]
