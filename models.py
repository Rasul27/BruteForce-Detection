"""Common data structures shared by the parser and all detectors."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

FAILED = "FAILED"
SUCCESS = "SUCCESS"


@dataclass(frozen=True)
class Event:
    """One authentication event taken from the log."""
    timestamp: datetime
    username: str
    ip_address: str
    status: str  # FAILED or SUCCESS


@dataclass
class Alert:
    """One detected incident (a continuous burst of activity, not a single line)."""
    method: str
    severity: str  # LOW / MEDIUM / HIGH
    start: datetime
    end: datetime
    attempts: int
    ip_address: Optional[str] = None
    username: Optional[str] = None
    unique_ips: int = 0
    unique_accounts: int = 0
    risk_score: Optional[int] = None
    reasons: list = field(default_factory=list)
    compromised: bool = False  # a successful login followed a burst of failures
    source_ips: set = field(default_factory=set)  # IPs whose failures built the alert
