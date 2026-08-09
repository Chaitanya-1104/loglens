"""
Apache/Nginx access log format parser.

Handles Combined and Common Log Formats:

Combined:
    127.0.0.1 - frank [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326 "http://ref.com" "Mozilla/5.0"

Common:
    127.0.0.1 - frank [10/Oct/2024:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326
"""

import re
from datetime import datetime
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogFormat
from loglens.parsers.base import BaseParser


class ApacheParser(BaseParser):
    """Parser for Apache/Nginx access log formats."""

    format_type = LogFormat.APACHE

    # Combined Log Format pattern
    COMBINED_PATTERN = re.compile(
        r'^(?P<ip>\S+)\s+'           # IP address
        r'\S+\s+'                     # identd
        r'(?P<user>\S+)\s+'          # user
        r'\[(?P<time>[^\]]+)\]\s+'   # timestamp
        r'"(?P<request>[^"]*)"\s+'   # request line
        r'(?P<status>\d{3})\s+'      # status code
        r'(?P<size>\S+)'             # response size
        r'(?:\s+"(?P<referer>[^"]*)")?'   # referer (optional)
        r'(?:\s+"(?P<agent>[^"]*)")?'     # user agent (optional)
    )

    # Timestamp format: 10/Oct/2024:13:55:36 -0700
    TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

    # HTTP status code to log level mapping
    STATUS_TO_LEVEL = {
        1: LogLevel.INFO,
        2: LogLevel.INFO,
        3: LogLevel.INFO,
        4: LogLevel.WARNING,
        5: LogLevel.ERROR,
    }

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """Parse a single Apache/Nginx log line."""
        line = line.strip()
        if not line:
            return None

        match = self.COMBINED_PATTERN.match(line)
        if not match:
            return None

        groups = match.groupdict()

        timestamp = self._parse_timestamp(groups.get('time', ''))
        status = self._parse_status(groups.get('status', '0'))
        level = self.STATUS_TO_LEVEL.get(status // 100, LogLevel.INFO)

        request = groups.get('request', '')
        size = groups.get('size', '0')
        ip = groups.get('ip', '')
        user = groups.get('user', '-')
        referer = groups.get('referer', '-')
        agent = groups.get('agent', '-')

        message = f"{request} - {status} {size}"
        if referer and referer != '-':
            message += f" ref={referer}"

        extra = {
            'ip': ip,
            'user': user if user != '-' else None,
            'status': status,
            'size': int(size) if size.isdigit() else 0,
            'referer': referer if referer and referer != '-' else None,
            'user_agent': agent if agent and agent != '-' else None,
        }

        return LogEntry(
            timestamp=timestamp,
            level=level,
            message=message,
            source=ip,
            raw_line=line,
            line_number=line_number,
            extra=extra,
        )

    def can_parse(self, sample_lines: list[str]) -> bool:
        """Check if sample lines match Apache/Nginx log format."""
        match_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            if self.COMBINED_PATTERN.match(line):
                match_count += 1
        return match_count >= 2

    def get_confidence(self, sample_lines: list[str]) -> float:
        """Calculate confidence based on pattern match rate."""
        total = 0
        match_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            total += 1
            if self.COMBINED_PATTERN.match(line):
                match_count += 1
        return match_count / total if total > 0 else 0.0

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        """Parse Apache/Nginx timestamp format."""
        try:
            return datetime.strptime(ts_str.strip(), ApacheParser.TIME_FORMAT)
        except (ValueError, AttributeError):
            return None

    @staticmethod
    def _parse_status(status_str: str) -> int:
        """Parse HTTP status code."""
        try:
            return int(status_str)
        except (ValueError, AttributeError):
            return 0