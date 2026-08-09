"""
Error detector analyzer.

Counts log levels and identifies error entries from parsed log data.
"""

from collections import Counter
from typing import Optional

from loglens.models import LogEntry, LogLevel, AnalysisResult


class ErrorDetector:
    """Detects and categorizes errors in log entries."""

    def __init__(self, entries: list[LogEntry]):
        """
        Initialize with parsed log entries.

        Args:
            entries: List of parsed LogEntry objects.
        """
        self.entries = entries
        self.level_counts: dict[str, int] = {}
        self.error_entries: list[LogEntry] = []
        self.warning_entries: list[LogEntry] = []

    def analyze(self) -> dict[str, int]:
        """
        Analyze entries and count by log level.

        Returns:
            Dictionary mapping level names to counts.
        """
        counter = Counter()
        self.error_entries = []
        self.warning_entries = []

        for entry in self.entries:
            counter[entry.level.value] += 1
            if entry.level in (LogLevel.ERROR, LogLevel.CRITICAL):
                self.error_entries.append(entry)
            elif entry.level == LogLevel.WARNING:
                self.warning_entries.append(entry)

        self.level_counts = dict(counter)
        return self.level_counts

    def get_error_rate(self, total: int) -> float:
        """Calculate error rate as percentage."""
        if total == 0:
            return 0.0
        error_count = (
            self.level_counts.get("ERROR", 0) +
            self.level_counts.get("CRITICAL", 0)
        )
        return (error_count / total) * 100

    def get_top_error_sources(self, limit: int = 10) -> list[tuple[str, int]]:
        """
        Get the most common error sources.

        Args:
            limit: Maximum number of sources to return.

        Returns:
            List of (source, count) tuples sorted by count descending.
        """
        source_counter = Counter()
        for entry in self.error_entries:
            if entry.source:
                source_counter[entry.source] += 1
        return source_counter.most_common(limit)

    def generate_recommendations(self) -> list[str]:
        """Generate recommendations based on error analysis."""
        recommendations = []

        error_count = self.level_counts.get("ERROR", 0) + self.level_counts.get("CRITICAL", 0)
        warning_count = self.level_counts.get("WARNING", 0)
        total = len(self.entries)

        if total == 0:
            return recommendations

        error_rate = (error_count / total) * 100

        if error_rate > 10:
            recommendations.append(
                f"High error rate ({error_rate:.1f}%). Consider investigating the top error patterns below."
            )
        elif error_rate > 1:
            recommendations.append(
                f"Moderate error rate ({error_rate:.1f}%). Monitor for increasing trends."
            )

        if warning_count > total * 0.2:
            recommendations.append(
                f"High warning count ({warning_count}). Many warnings may indicate degrading system health."
            )

        # Check for specific error patterns
        top_sources = self.get_top_error_sources(3)
        if top_sources:
            top_source, count = top_sources[0]
            if count > error_count * 0.5:
                recommendations.append(
                    f"Most errors ({count}/{error_count}) come from '{top_source}'. "
                    f"Focus investigation there."
                )

        return recommendations