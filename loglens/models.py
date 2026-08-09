"""
Data models for LogLens.

Defines the core data structures used throughout the application:
- LogEntry: A single parsed log line
- LogPattern: A group of similar log entries (fingerprinted)
- ErrorBurst: A time window with abnormal error concentration
- AnalysisResult: The complete analysis output
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class LogLevel(Enum):
    """Standard log levels."""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_string(cls, level_str: str) -> "LogLevel":
        """Convert a string to LogLevel, case-insensitive."""
        level_map = {
            "debug": cls.DEBUG,
            "info": cls.INFO,
            "information": cls.INFO,
            "warn": cls.WARNING,
            "warning": cls.WARNING,
            "error": cls.ERROR,
            "err": cls.ERROR,
            "critical": cls.CRITICAL,
            "crit": cls.CRITICAL,
            "fatal": cls.CRITICAL,
            "severe": cls.CRITICAL,
            "exception": cls.ERROR,
        }
        return level_map.get(level_str.lower().strip(), cls.UNKNOWN)

    def severity(self) -> int:
        """Return numeric severity for comparison."""
        return {
            self.DEBUG: 0,
            self.INFO: 1,
            self.WARNING: 2,
            self.ERROR: 3,
            self.CRITICAL: 4,
            self.UNKNOWN: -1,
        }[self]


class LogFormat(Enum):
    """Supported log formats."""
    JSON = "json"
    APACHE = "apache"
    NGINX = "nginx"
    SYSLOG = "syslog"
    DOCKER = "docker"
    STANDARD = "standard"  # Common format: YYYY-MM-DD HH:MM:SS [LEVEL] message
    CUSTOM = "custom"
    UNKNOWN = "unknown"


@dataclass
class LogEntry:
    """A single parsed log entry."""
    timestamp: Optional[datetime]
    level: LogLevel
    message: str
    source: Optional[str] = None        # Service name, module, file
    raw_line: str = ""                  # Original raw line
    line_number: int = 0                # Line number in the file
    file_path: Optional[str] = None     # Source file path
    extra: dict = field(default_factory=dict)  # Additional parsed fields

    def __str__(self) -> str:
        time_str = self.timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.timestamp else "N/A"
        return f"[{time_str}] {self.level.value}: {self.message}"


@dataclass
class LogPattern:
    """A group of similar log entries identified by fingerprint."""
    fingerprint: str                    # Hash representing the pattern
    level: LogLevel
    sample_message: str                 # First message that matched
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sample_entries: list[LogEntry] = field(default_factory=list)

    @property
    def duration(self) -> Optional[float]:
        """Duration in seconds between first and last occurrence."""
        if self.first_seen and self.last_seen:
            return (self.last_seen - self.first_seen).total_seconds()
        return None

    @property
    def rate_per_minute(self) -> float:
        """Average occurrences per minute."""
        if self.duration and self.duration > 0:
            return (self.count / self.duration) * 60
        return 0.0


@dataclass
class ErrorBurst:
    """A time window with abnormal concentration of errors."""
    start_time: datetime
    end_time: datetime
    error_count: int
    entries: list[LogEntry] = field(default_factory=list)
    patterns: list[LogPattern] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return (self.end_time - self.start_time).total_seconds()

    @property
    def errors_per_minute(self) -> float:
        if self.duration_seconds > 0:
            return (self.error_count / self.duration_seconds) * 60
        return float(self.error_count)


@dataclass
class TimelineEvent:
    """A single event point for the timeline visualization."""
    timestamp: datetime
    event_type: str                     # "error", "warning", "burst_start", "burst_end"
    description: str
    count: int = 1


@dataclass
class AnalysisResult:
    """Complete analysis result for one or more log files."""
    file_path: str
    total_lines: int = 0
    parsed_lines: int = 0
    log_format: LogFormat = LogFormat.UNKNOWN
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None
    entries: list[LogEntry] = field(default_factory=list)
    level_counts: dict[str, int] = field(default_factory=dict)
    patterns: list[LogPattern] = field(default_factory=list)
    error_bursts: list[ErrorBurst] = field(default_factory=list)
    timeline_events: list[TimelineEvent] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    parse_errors: list[tuple[int, str, str]] = field(default_factory=list)
    # line_number, raw_line, error_reason

    @property
    def duration(self) -> Optional[float]:
        if self.time_range_start and self.time_range_end:
            return (self.time_range_end - self.time_range_start).total_seconds()
        return None

    @property
    def error_count(self) -> int:
        return self.level_counts.get("ERROR", 0) + self.level_counts.get("CRITICAL", 0)

    @property
    def error_rate(self) -> float:
        if self.parsed_lines > 0:
            return (self.error_count / self.parsed_lines) * 100
        return 0.0

    @property
    def entries_per_minute(self) -> float:
        if self.duration and self.duration > 0:
            return (self.parsed_lines / self.duration) * 60
        return 0.0