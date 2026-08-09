"""
LogLens analysis engine.

Orchestrates the full analysis pipeline:
1. Read log file
2. Auto-detect format
3. Parse all lines
4. Run analyzers (errors, patterns, bursts)
5. Generate recommendations
"""

import os
from datetime import datetime
from typing import Optional

from loglens.models import (
    LogEntry, LogFormat, AnalysisResult, TimelineEvent, LogLevel
)
from loglens.parsers.auto_detect import AutoDetectParser
from loglens.analyzers.error_detector import ErrorDetector
from loglens.analyzers.pattern_finder import PatternFinder
from loglens.analyzers.burst_detector import BurstDetector


class LogLensEngine:
    """Main analysis engine for LogLens."""

    def __init__(self, forced_format: Optional[LogFormat] = None):
        """
        Initialize the engine.

        Args:
            forced_format: Optionally force a specific log format.
        """
        self.forced_format = forced_format
        self.result: Optional[AnalysisResult] = None

    def analyze_file(
        self,
        file_path: str,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        level_filter: Optional[LogLevel] = None,
    ) -> AnalysisResult:
        """
        Analyze a single log file.

        Args:
            file_path: Path to the log file.
            since: Only include entries after this time.
            until: Only include entries before this time.
            level_filter: Only include entries at or above this level.

        Returns:
            Complete AnalysisResult.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Log file not found: {file_path}")

        # Step 1: Read sample and detect format
        sample_lines = AutoDetectParser.read_sample_lines(file_path)
        detector = AutoDetectParser(forced_format=self.forced_format)
        log_format = detector.detect(sample_lines)

        # Step 2: Parse all lines
        entries = []
        parse_errors = []
        total_lines = 0

        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line_number, line in enumerate(f, 1):
                total_lines += 1
                line = line.rstrip('\n\r')
                if not line.strip():
                    continue

                try:
                    entry = detector.parse_line(line, line_number)
                    if entry:
                        entry.file_path = file_path
                        # Apply filters
                        if since and entry.timestamp and entry.timestamp < since:
                            continue
                        if until and entry.timestamp and entry.timestamp > until:
                            continue
                        if level_filter and entry.level.severity() < level_filter.severity():
                            continue
                        entries.append(entry)
                    else:
                        parse_errors.append((line_number, line[:200], "No parser matched"))
                except Exception as e:
                    parse_errors.append((line_number, line[:200], str(e)))

        # Step 3: Create result
        self.result = AnalysisResult(
            file_path=file_path,
            total_lines=total_lines,
            parsed_lines=len(entries),
            log_format=log_format,
            entries=entries,
            parse_errors=parse_errors,
        )

        # Set time range
        timestamped = [e for e in entries if e.timestamp]
        if timestamped:
            self.result.time_range_start = min(e.timestamp for e in timestamped)
            self.result.time_range_end = max(e.timestamp for e in timestamped)

        # Step 4: Run analyzers
        self._run_error_detection(entries)
        self._run_pattern_finding(entries)
        self._run_burst_detection(entries)
        self._build_timeline(entries)
        self._generate_recommendations()

        return self.result

    def _run_error_detection(self, entries: list[LogEntry]) -> None:
        """Run error detection analysis."""
        detector = ErrorDetector(entries)
        self.result.level_counts = detector.analyze()

    def _run_pattern_finding(self, entries: list[LogEntry]) -> None:
        """Run pattern finding analysis."""
        finder = PatternFinder(entries, max_samples=3)
        self.result.patterns = finder.analyze()

    def _run_burst_detection(self, entries: list[LogEntry]) -> None:
        """Run burst detection analysis."""
        detector = BurstDetector(entries)
        self.result.error_bursts = detector.analyze()

    def _build_timeline(self, entries: list[LogEntry]) -> None:
        """Build timeline events for visualization."""
        timeline = []

        # Add burst events
        for burst in self.result.error_bursts:
            timeline.append(TimelineEvent(
                timestamp=burst.start_time,
                event_type="burst_start",
                description=f"Error burst: {burst.error_count} errors",
                count=burst.error_count,
            ))
            timeline.append(TimelineEvent(
                timestamp=burst.end_time,
                event_type="burst_end",
                description="Burst ended",
            ))

        # Add significant error points (sample to avoid too many events)
        error_entries = [
            e for e in entries
            if e.level in (LogLevel.ERROR, LogLevel.CRITICAL) and e.timestamp
        ]
        if len(error_entries) <= 50:
            for entry in error_entries:
                timeline.append(TimelineEvent(
                    timestamp=entry.timestamp,
                    event_type="error",
                    description=entry.message[:80],
                ))
        else:
            # Sample evenly
            step = len(error_entries) // 50
            for entry in error_entries[::step]:
                timeline.append(TimelineEvent(
                    timestamp=entry.timestamp,
                    event_type="error",
                    description=entry.message[:80],
                ))

        # Sort by timestamp
        timeline.sort(key=lambda e: e.timestamp)
        self.result.timeline_events = timeline

    def _generate_recommendations(self) -> None:
        """Generate recommendations from all analyzers."""
        from loglens.analyzers.error_detector import ErrorDetector
        from loglens.analyzers.burst_detector import BurstDetector

        # Error-based recommendations
        error_detector = ErrorDetector(self.result.entries)
        error_detector.analyze()
        self.result.recommendations.extend(error_detector.generate_recommendations())

        # Burst-based recommendations
        burst_detector = BurstDetector(self.result.entries)
        burst_detector.bursts = self.result.error_bursts
        self.result.recommendations.extend(burst_detector.generate_recommendations())

        # Pattern-based recommendations
        if self.result.patterns:
            top = self.result.patterns[0]
            if top.count > 50:
                self.result.recommendations.append(
                    f"Most frequent pattern ({top.count} occurrences): \"{top.fingerprint[:80]}\". "
                    f"This may be worth investigating."
                )

        # Parse error recommendations
        if self.result.parse_errors:
            parse_rate = (len(self.result.parse_errors) / max(self.result.total_lines, 1)) * 100
            if parse_rate > 10:
                self.result.recommendations.append(
                    f"High parse failure rate ({parse_rate:.1f}%). "
                    f"The log format may not be fully supported."
                )