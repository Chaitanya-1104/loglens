"""
Syslog format parser.

Handles standard syslog format (RFC 3164):

Examples:
    Jan  1 10:00:00 hostname service[pid]: message
    Jan  1 10:00:00 hostname service: message
"""

import re
from datetime import datetime
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogFormat
from loglens.parsers.base import BaseParser


class SyslogParser(BaseParser):
    """Parser for syslog format."""

    format_type = LogFormat.SYSLOG

    # RFC 3164 BSD syslog pattern
    SYSLOG_PATTERN = re.compile(
        r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+'           # Month Day
        r'(?P<time>\d{2}:\d{2}:\d{2})\s+'                     # Time
        r'(?P<hostname>\S+)\s+'                                # Hostname
        r'(?P<service>\S+?)(?:\[(?P<pid>\d+)\])?:\s*'         # Service[PID]:
        r'(?P<message>.+)'                                     # Message
    )

    MONTHS = {
        'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4,
        'May': 5, 'Jun': 6, 'Jul': 7, 'Aug': 8,
        'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12,
    }

    # Common syslog keyword to level mapping
    LEVEL_KEYWORDS = {
        'emerg': LogLevel.CRITICAL,
        'alert': LogLevel.CRITICAL,
        'crit': LogLevel.CRITICAL,
        'err': LogLevel.ERROR,
        'error': LogLevel.ERROR,
        'warn': LogLevel.WARNING,
        'warning': LogLevel.WARNING,
        'notice': LogLevel.INFO,
        'info': LogLevel.INFO,
        'debug': LogLevel.DEBUG,
    }

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """Parse a single syslog line."""
        line = line.strip()
        if not line:
            return None

        match = self.SYSLOG_PATTERN.match(line)
        if not match:
            return None

        groups = match.groupdict()

        timestamp = self._parse_timestamp(
            groups.get('month', ''),
            groups.get('day', '1'),
            groups.get('time', ''),
        )
        hostname = groups.get('hostname', '')
        service = groups.get('service', '')
        pid = groups.get('pid')
        message = groups.get('message', '').strip()

        # Try to detect level from message content
        level = self._detect_level(message)

        source = f"{hostname}/{service}"
        if pid:
            source += f"[{pid}]"

        extra = {
            'hostname': hostname,
            'service': service,
            'pid': pid,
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
        """Check if sample lines match syslog format."""
        match_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            if self.SYSLOG_PATTERN.match(line):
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
            if self.SYSLOG_PATTERN.match(line):
                match_count += 1
        return match_count / total if total > 0 else 0.0

    def _parse_timestamp(self, month_str: str, day_str: str, time_str: str) -> Optional[datetime]:
        """Parse syslog timestamp (no year, use current year)."""
        try:
            month = self.MONTHS.get(month_str)
            if not month:
                return None
            day = int(day_str)
            time_parts = time_str.split(':')
            hour, minute, second = int(time_parts[0]), int(time_parts[1]), int(time_parts[2])
            year = datetime.now().year
            return datetime(year, month, day, hour, minute, second)
        except (ValueError, IndexError, AttributeError):
            return None

    @staticmethod
    def _detect_level(message: str) -> LogLevel:
        """Try to detect log level from message content."""
        message_lower = message.lower()
        for keyword, level in SyslogParser.LEVEL_KEYWORDS.items():
            if keyword in message_lower:
                return level
        return LogLevel.INFO