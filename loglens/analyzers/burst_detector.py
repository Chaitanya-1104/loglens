"""
Error burst detector analyzer.

Detects time windows where error concentration is abnormally high,
indicating potential incidents or system issues.

Uses a sliding window approach to find periods where the error rate
significantly exceeds the baseline.
"""

from datetime import timedelta
from typing import Optional

from loglens.models import LogEntry, LogLevel, ErrorBurst, LogPattern


class BurstDetector:
    """Detects bursts of errors in log entries."""

    def __init__(
        self,
        entries: list[LogEntry],
        window_seconds: float = 120.0,
        min_errors: int = 5,
        threshold_multiplier: float = 2.0,
    ):
        """
        Initialize the burst detector.

        Args:
            entries: List of parsed LogEntry objects (should be sorted by timestamp).
            window_seconds: Size of the sliding window in seconds.
            min_errors: Minimum errors in a window to consider it a burst.
            threshold_multiplier: How many standard deviations above mean to trigger.
        """
        self.entries = entries
        self.window_seconds = window_seconds
        self.min_errors = min_errors
        self.threshold_multiplier = threshold_multiplier
        self.bursts: list[ErrorBurst] = []

    def analyze(self) -> list[ErrorBurst]:
        """
        Detect error bursts in the log entries.

        Returns:
            List of ErrorBurst objects sorted by start_time.
        """
        self.bursts = []

        # Filter to error/critical entries with timestamps
        error_entries = [
            e for e in self.entries
            if e.level in (LogLevel.ERROR, LogLevel.CRITICAL) and e.timestamp is not None
        ]

        if len(error_entries) < self.min_errors:
            return self.bursts

        # Sort by timestamp
        error_entries.sort(key=lambda e: e.timestamp)

        # Calculate baseline error rate
        time_range = (error_entries[-1].timestamp - error_entries[0].timestamp).total_seconds()
        if time_range <= 0:
            return self.bursts

        baseline_rate = len(error_entries) / (time_range / 60)  # errors per minute
        window_rate = baseline_rate * (self.window_seconds / 60)  # expected errors in window

        # Threshold: mean + multiplier * standard deviation
        threshold = max(window_rate * self.threshold_multiplier, self.min_errors)

        # Sliding window detection
        i = 0
        for j in range(len(error_entries)):
            # Move start of window
            while (
                i < j
                and (error_entries[j].timestamp - error_entries[i].timestamp).total_seconds()
                > self.window_seconds
            ):
                i += 1

            # Count errors in current window
            count = j - i + 1
            if count >= threshold:
                burst_start = error_entries[i].timestamp
                burst_end = error_entries[j].timestamp

                # Check if this burst overlaps with the last one
                if self.bursts and burst_start <= self.bursts[-1].end_time:
                    # Extend existing burst
                    self.bursts[-1].end_time = burst_end
                    self.bursts[-1].error_count += count
                    self.bursts[-1].entries.extend(error_entries[i:j + 1])
                else:
                    # Create new burst
                    burst = ErrorBurst(
                        start_time=burst_start,
                        end_time=burst_end,
                        error_count=count,
                        entries=error_entries[i:j + 1],
                    )
                    self.bursts.append(burst)

        return self.bursts

    def get_burst_summary(self) -> list[dict]:
        """
        Get a summary of detected bursts.

        Returns:
            List of dictionaries with burst summary information.
        """
        if not self.bursts:
            return []

        summaries = []
        for burst in self.bursts:
            # Find most common error patterns in this burst
            pattern_counts: dict[str, int] = {}
            for entry in burst.entries:
                msg = entry.message[:100]  # Truncate for grouping
                pattern_counts[msg] = pattern_counts.get(msg, 0) + 1

            top_patterns = sorted(pattern_counts.items(), key=lambda x: x[1], reverse=True)[:5]

            summaries.append({
                'start_time': burst.start_time,
                'end_time': burst.end_time,
                'duration': burst.duration_seconds,
                'error_count': burst.error_count,
                'errors_per_minute': burst.errors_per_minute,
                'top_patterns': top_patterns,
            })

        return summaries

    def generate_recommendations(self) -> list[str]:
        """Generate recommendations based on burst analysis."""
        recommendations = []

        if not self.bursts:
            return recommendations

        total_bursts = len(self.bursts)
        total_burst_errors = sum(b.error_count for b in self.bursts)

        recommendations.append(
            f"Detected {total_bursts} error burst(s) with {total_burst_errors} total errors."
        )

        # Find the largest burst
        if self.bursts:
            largest = max(self.bursts, key=lambda b: b.error_count)
            recommendations.append(
                f"Largest burst: {largest.error_count} errors in "
                f"{largest.duration_seconds:.0f}s "
                f"({largest.errors_per_minute:.1f} errors/min) "
                f"starting at {largest.start_time.strftime('%H:%M:%S')}."
            )

        # Check if bursts are recurring
        if total_bursts > 3:
            recommendations.append(
                "Multiple recurring bursts detected. This may indicate a systemic issue "
                "rather than isolated incidents."
            )

        return recommendations