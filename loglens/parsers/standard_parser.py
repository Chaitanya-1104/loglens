"""
Standard log format parser.

Handles the most common application log formats:

Supported formats:
    2024-01-01 10:00:00 [ERROR] Some error message
    2024-01-01 10:00:00,123 ERROR Some error message
    2024-01-01T10:00:00 INFO [module] Message here
    [2024-01-01 10:00:00] ERROR - Message
    10:00:00 ERROR Message (time only)
"""

import re
from datetime import datetime
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogFormat
from loglens.parsers.base import BaseParser


class StandardParser(BaseParser):
    """Parser for standard/common log formats."""

    format_type = LogFormat.STANDARD

    # Patterns tuple: (regex, timestamp_format)
    # Each pattern captures: timestamp, level, optional source, message
    PATTERNS = [
        # Django-style: ERROR 2026-07-20 18:13:18,312 [module:] file function line message
        # LEVEL DATE TIME [source] rest_of_message
        (
            re.compile(
                r'^(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|CRIT|FATAL|SEVERE)'  # level first
                r'\s+'
                r'(\d{4}[-/]\d{2}[-/]\d{2}\s+\d{2}:\d{2}:\d{2}(?:[,.]\d{3,6})?)'  # timestamp
                r'\s+'
                r'\[(?P<source>[^\]]+)\]'  # [module:action] or [module:]
                r'\s+'
                r'(?P<message>.+)'  # file function line message
            ),
            None,
        ),
        # 2024-01-01 10:00:00,123 [ERROR] [source] message
        (
            re.compile(
                r'^(\d{4}[-/]\d{2}[-/]\d{2}\s+\d{2}:\d{2}:\d{2}(?:[,.]\d{3,6})?)'  # timestamp
                r'\s+'
                r'[\[\(]?(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|CRIT|FATAL|SEVERE)[\]\)]?'  # level
                r'(?:\s+[\[\(]?(?P<source>[^\]\)]+)[\]\)]?)?'  # optional source
                r'\s*[-:]*\s*'
                r'(?P<message>.+)'  # message
            ),
            None,  # Will try multiple formats
        ),
        # [2024-01-01 10:00:00] ERROR message
        (
            re.compile(
                r'^[\[\(](\d{4}[-/]\d{2}[-/]\d{2}\s+\d{2}:\d{2}:\d{2}(?:[,.]\d{3,6})?)[\]\)]'  # timestamp
                r'\s+'
                r'[\[\(]?(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|CRIT|FATAL|SEVERE)[\]\)]?'  # level
                r'\s*[-:]*\s*'
                r'(?P<message>.+)'  # message
            ),
            None,
        ),
        # 10:00:00 ERROR message (time only, use today's date)
        (
            re.compile(
                r'^(\d{2}:\d{2}:\d{2}(?:[,.]\d{3,6})?)'  # time only
                r'\s+'
                r'[\[\(]?(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|CRIT|FATAL|SEVERE)[\]\)]?'  # level
                r'(?:\s+[\[\(]?(?P<source>[^\]\)]+)[\]\)]?)?'  # optional source
                r'\s*[-:]*\s*'
                r'(?P<message>.+)'  # message
            ),
            None,
        ),
    ]

    TIMESTAMP_FORMATS = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y/%m/%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%H:%M:%S.%f",
        "%H:%M:%S",
    ]

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """Parse a single standard format log line."""
        line = line.strip()
        if not line:
            return None

        # Skip traceback continuation lines (start with whitespace or "Traceback" or "File " or "  ")
        # These are multi-line Python tracebacks that get attached to the previous error
        if line and (line[0] in ' \t' or line.startswith('Traceback') or line.startswith('File ') or line.startswith('botocore')):
            return None

        for i, (pattern, _) in enumerate(self.PATTERNS):
            match = pattern.match(line)
            if match:
                groups = match.groups()
                
                # First pattern (Django-style) has LEVEL first, then TIMESTAMP
                # Other patterns have TIMESTAMP first, then LEVEL
                if i == 0:
                    level_str = groups[0]
                    ts_str = groups[1]
                else:
                    ts_str = groups[0]
                    level_str = groups[1]

                # Extract named groups
                source = match.group('source') if match.groupdict().get('source') else None
                message = match.group('message') if match.groupdict().get('message') else line

                timestamp = self._parse_timestamp(ts_str)
                level = LogLevel.from_string(level_str)

                return LogEntry(
                    timestamp=timestamp,
                    level=level,
                    message=message.strip(),
                    source=source,
                    raw_line=line,
                    line_number=line_number,
                )

        return None

    def can_parse(self, sample_lines: list[str]) -> bool:
        """Check if sample lines match standard log patterns."""
        match_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            for pattern, _ in self.PATTERNS:
                if pattern.match(line):
                    match_count += 1
                    break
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
            for pattern, _ in self.PATTERNS:
                if pattern.match(line):
                    match_count += 1
                    break
        return match_count / total if total > 0 else 0.0

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        """Try multiple timestamp formats to parse a timestamp string."""
        ts_str = ts_str.strip().replace(",", ".")

        for fmt in StandardParser.TIMESTAMP_FORMATS:
            try:
                return datetime.strptime(ts_str, fmt)
            except ValueError:
                continue

        # If time-only pattern, add today's date
        if re.match(r'^\d{2}:\d{2}:\d{2}', ts_str):
            today = datetime.now().strftime("%Y-%m-%d")
            combined = f"{today} {ts_str}"
            for fmt in ["%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"]:
                try:
                    return datetime.strptime(combined, fmt)
                except ValueError:
                    continue

        return None