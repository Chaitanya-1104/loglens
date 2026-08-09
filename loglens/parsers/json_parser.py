"""
JSON log format parser.

Handles logs in JSON format, commonly used by modern applications,
Docker containers, and cloud services.

Supported formats:
    {"timestamp": "2024-01-01T10:00:00", "level": "ERROR", "message": "..."}
    {"time": "...", "lvl": "...", "msg": "..."}  # Loguru style
    {"@timestamp": "...", "severity": "...", "message": "..."}  # Elastic style
"""

import json
import re
from datetime import datetime
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogFormat
from loglens.parsers.base import BaseParser


class JsonParser(BaseParser):
    """Parser for JSON-formatted log lines."""

    format_type = LogFormat.JSON

    # Common timestamp field names
    TIMESTAMP_FIELDS = [
        "timestamp", "time", "@timestamp", "ts", "datetime", "date", "t",
    ]

    # Common level field names
    LEVEL_FIELDS = [
        "level", "lvl", "severity", "log_level", "loglevel", "level_name",
    ]

    # Common message field names
    MESSAGE_FIELDS = [
        "message", "msg", "text", "log", "description",
    ]

    # Common source field names
    SOURCE_FIELDS = [
        "source", "logger", "module", "service", "app", "name", "file",
    ]

    # Timestamp formats to try
    TIMESTAMP_FORMATS = [
        "%Y-%m-%dT%H:%M:%S.%fZ",       # 2024-01-01T10:00:00.000000Z
        "%Y-%m-%dT%H:%M:%SZ",           # 2024-01-01T10:00:00Z
        "%Y-%m-%dT%H:%M:%S.%f",         # 2024-01-01T10:00:00.000000
        "%Y-%m-%dT%H:%M:%S",            # 2024-01-01T10:00:00
        "%Y-%m-%d %H:%M:%S.%f",         # 2024-01-01 10:00:00.000000
        "%Y-%m-%d %H:%M:%S",            # 2024-01-01 10:00:00
        "%Y-%m-%d %H:%M:%S.%f%z",       # With timezone
        "%Y-%m-%dT%H:%M:%S.%f%z",       # ISO with timezone
        "%Y-%m-%dT%H:%M:%S%z",          # ISO with timezone no ms
    ]

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """Parse a single JSON log line."""
        line = line.strip()
        if not line:
            return None

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None

        if not isinstance(data, dict):
            return None

        timestamp = self._extract_timestamp(data)
        level = self._extract_level(data)
        message = self._extract_message(data)
        source = self._extract_source(data)

        # Collect remaining fields as extra
        used_keys = set()
        for fields in [self.TIMESTAMP_FIELDS, self.LEVEL_FIELDS,
                       self.MESSAGE_FIELDS, self.SOURCE_FIELDS]:
            for key in fields:
                if key.lower() in {k.lower() for k in data.keys()}:
                    used_keys.add(key.lower())

        extra = {
            k: v for k, v in data.items()
            if k.lower() not in used_keys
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
        """Check if sample lines are valid JSON."""
        json_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            if line.startswith("{") and line.endswith("}"):
                try:
                    json.loads(line)
                    json_count += 1
                except json.JSONDecodeError:
                    pass
        return json_count > len(sample_lines) / 2

    def get_confidence(self, sample_lines: list[str]) -> float:
        """Calculate confidence based on how many lines are valid JSON objects."""
        total = 0
        json_count = 0
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            total += 1
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                    if isinstance(data, dict):
                        json_count += 1
                except json.JSONDecodeError:
                    pass
        return json_count / total if total > 0 else 0.0

    def _extract_timestamp(self, data: dict) -> Optional[datetime]:
        """Extract and parse timestamp from JSON data."""
        for key in self.TIMESTAMP_FIELDS:
            # Case-insensitive key search
            for actual_key, value in data.items():
                if actual_key.lower() == key.lower() and value:
                    return self._parse_timestamp(str(value))
        return None

    def _extract_level(self, data: dict) -> LogLevel:
        """Extract log level from JSON data."""
        for key in self.LEVEL_FIELDS:
            for actual_key, value in data.items():
                if actual_key.lower() == key.lower() and value:
                    return LogLevel.from_string(str(value))
        return LogLevel.UNKNOWN

    def _extract_message(self, data: dict) -> str:
        """Extract message from JSON data."""
        for key in self.MESSAGE_FIELDS:
            for actual_key, value in data.items():
                if actual_key.lower() == key.lower() and value:
                    return str(value)
        # Fallback: return the entire JSON as message
        return json.dumps(data)

    def _extract_source(self, data: dict) -> Optional[str]:
        """Extract source/logger name from JSON data."""
        for key in self.SOURCE_FIELDS:
            for actual_key, value in data.items():
                if actual_key.lower() == key.lower() and value:
                    return str(value)
        return None

    @staticmethod
    def _parse_timestamp(ts_str: str) -> Optional[datetime]:
        """Try multiple timestamp formats to parse a timestamp string."""
        # Handle ISO format with timezone offset like +00:00
        ts_str = ts_str.strip()

        for fmt in JsonParser.TIMESTAMP_FORMATS:
            try:
                return datetime.strptime(ts_str, fmt)
            except ValueError:
                continue

        # Try handling ISO format with fromisoformat (Python 3.7+)
        try:
            # Replace 'Z' with '+00:00' for fromisoformat
            fixed = ts_str.replace("Z", "+00:00")
            return datetime.fromisoformat(fixed)
        except (ValueError, AttributeError):
            pass

        return None