"""
Pattern finder analyzer.

Groups similar log entries by creating fingerprints that normalize
variable parts of messages (IDs, timestamps, numbers, etc).

For example, these become one pattern:
    "User 123 not found"
    "User 456 not found"
    "User 789 not found"
→ Fingerprint: "User * not found"
"""

import re
from collections import defaultdict
from typing import Optional

from loglens.models import LogEntry, LogLevel, LogPattern


class PatternFinder:
    """Finds and groups similar log message patterns."""

    # Patterns to normalize in messages
    NORMALIZATION_RULES = [
        (re.compile(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b'), '<timestamp>'),
        (re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.IGNORECASE), '<uuid>'),
        (re.compile(r'\b\d+\.\d+\.\d+\.\d+(?::\d+)?\b'), '<ip>'),
        (re.compile(r'\b0x[0-9a-f]+\b', re.IGNORECASE), '<hex>'),
        (re.compile(r'\b\d{5,}\b'), '<id>'),       # Long numbers (IDs)
        (re.compile(r'"/[^"]*"'), '<path>'),       # Quoted paths
        (re.compile(r"'[^']*'"), '<string>'),       # Single-quoted strings
        (re.compile(r'\b\d+\b'), '<num>'),          # Any remaining numbers
    ]

    def __init__(self, entries: list[LogEntry], max_samples: int = 3):
        """
        Initialize with parsed log entries.

        Args:
            entries: List of parsed LogEntry objects.
            max_samples: Maximum sample entries to keep per pattern.
        """
        self.entries = entries
        self.max_samples = max_samples
        self.patterns: dict[str, LogPattern] = {}

    def analyze(self) -> list[LogPattern]:
        """
        Analyze entries and group into patterns.

        Returns:
            List of LogPattern objects sorted by count descending.
        """
        self.patterns = {}

        for entry in self.entries:
            fingerprint = self._create_fingerprint(entry.message)
            key = f"{entry.level.value}:{fingerprint}"

            if key not in self.patterns:
                self.patterns[key] = LogPattern(
                    fingerprint=fingerprint,
                    level=entry.level,
                    sample_message=entry.message,
                    count=1,
                    first_seen=entry.timestamp,
                    last_seen=entry.timestamp,
                    sample_entries=[entry] if self.max_samples > 0 else [],
                )
            else:
                pattern = self.patterns[key]
                pattern.count += 1
                if entry.timestamp:
                    if pattern.first_seen is None or entry.timestamp < pattern.first_seen:
                        pattern.first_seen = entry.timestamp
                    if pattern.last_seen is None or entry.timestamp > pattern.last_seen:
                        pattern.last_seen = entry.timestamp
                if len(pattern.sample_entries) < self.max_samples:
                    pattern.sample_entries.append(entry)

        # Sort by count descending
        return sorted(self.patterns.values(), key=lambda p: p.count, reverse=True)

    def analyze_errors_only(self) -> list[LogPattern]:
        """Analyze only ERROR and CRITICAL entries."""
        error_entries = [
            e for e in self.entries
            if e.level in (LogLevel.ERROR, LogLevel.CRITICAL)
        ]
        self.entries = error_entries
        return self.analyze()

    def get_top_patterns(self, limit: int = 10) -> list[LogPattern]:
        """
        Get the most frequent patterns.

        Args:
            limit: Maximum number of patterns to return.

        Returns:
            List of top LogPattern objects.
        """
        if not self.patterns:
            self.analyze()
        return list(self.patterns.values())[:limit]

    @staticmethod
    def _create_fingerprint(message: str) -> str:
        """
        Create a normalized fingerprint of a log message.

        Replaces variable parts (numbers, IDs, timestamps) with placeholders.

        Args:
            message: The original log message.

        Returns:
            A normalized fingerprint string.
        """
        fingerprint = message.strip()
        for pattern, replacement in PatternFinder.NORMALIZATION_RULES:
            fingerprint = pattern.sub(replacement, fingerprint)
        return fingerprint