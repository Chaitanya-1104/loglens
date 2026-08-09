"""
Base parser module for LogLens.

Defines the abstract base class that all log format parsers must implement.
"""

from abc import ABC, abstractmethod
from typing import Optional

from loglens.models import LogEntry, LogFormat


class BaseParser(ABC):
    """Abstract base class for all log parsers."""

    format_type: LogFormat = LogFormat.UNKNOWN

    @abstractmethod
    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """
        Parse a single log line into a LogEntry.
        
        Args:
            line: The raw log line string.
            line_number: The line number in the source file.
            
        Returns:
            A LogEntry if parsing succeeds, None if the line should be skipped.
        """
        ...

    @abstractmethod
    def can_parse(self, sample_lines: list[str]) -> bool:
        """
        Determine if this parser can handle the given sample lines.
        
        Used by the auto-detection system to select the right parser.
        
        Args:
            sample_lines: First few lines from the log file.
            
        Returns:
            True if this parser is suitable for these lines.
        """
        ...

    def get_confidence(self, sample_lines: list[str]) -> float:
        """
        Get confidence score (0.0 to 1.0) for parsing these lines.
        
        Default implementation returns 1.0 if can_parse is True, 0.0 otherwise.
        Override for more nuanced scoring.
        
        Args:
            sample_lines: Sample lines to evaluate.
            
        Returns:
            Confidence score between 0.0 and 1.0.
        """
        return 1.0 if self.can_parse(sample_lines) else 0.0