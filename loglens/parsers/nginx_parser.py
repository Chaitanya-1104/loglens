"""
Nginx access/error log format parser.

Nginx access logs use a similar format to Apache but error logs have
a different structure:

Nginx Error Log:
    2024/01/01 10:00:00 [error] 1234#1234: *56 message, client: 1.2.3.4, server: ...
    2024/01/01 10:00:00 [warn] 1234#1234: *56 message

Nginx Access Log (uses Apache combined format, delegated to ApacheParser).
"""

import re
from datetime import datetime
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogFormat
from loglens.parsers.base import BaseParser


class NginxParser(BaseParser):
    """Parser for Nginx error log format."""

    format_type = LogFormat.NGINX

    # Nginx error log pattern
    ERROR_PATTERN = re.compile(
        r'^(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})'  # timestamp
        r'\s+\[(?P<level>\w+)\]\s+'                             # level
        r'(?P<pid>\d+)#(?P<tid>\d+):\s+'                        # pid#tid
        r'(?:\*(?P<connection>\d+)\s+)?'                         # *connection (optional)
        r'(?:(?P<error>\w+):\s+)?'                               # error type (optional)
        r'(?P<message>.+)'                                       # message
    )

    TIME_FORMAT = "%Y/%m/%d %H:%M:%S"

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """Parse a single Nginx error log line."""
        line = line.strip()
        if not line:
            return None

        match = self.ERROR_PATTERN.match(line)
        if not match:
            return None

        groups = match.groupdict()

        timestamp = self._parse_timestamp(groups.get('time', ''))
        level = LogLevel.from_string(groups.get('level', ''))
        message = groups.get('message', '').strip()
        pid = groups.get('pid')
        connection = groups.get('connection')
        error_type = groups.get('error')

        # Extract client IP from message if present
        client_match = re.search(r'client:\s+(\S+)', message)
        source = client_match.group(1) if client_match else None

        extra = {
            'pid': pid,
            'tid': groups.get('tid'),
            'connection': connection,
            'error_type': error_type,
            'client_ip': source,
        }

        return LogEntry(
            timestamp=timestamp,
            level=level,
            message=message,
            source=source,
            raw_line=line,
            line_number=line_number,
            extra=extra,
        )

    def can_parse(self, sample_lines: list[str]) -> bool:
        """Check if sample lines match Nginx error log format."""
        match_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            if self.ERROR_PATTERN.match(line):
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
            if self.ERROR_PATTERN.match(line):
                match_count += 1
        return match_count / total if total > 0 else 0.0

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        """Parse Nginx timestamp format."""
        try:
            return datetime.strptime(ts_str.strip(), NginxParser.TIME_FORMAT)
        except (ValueError, AttributeError):
            return None