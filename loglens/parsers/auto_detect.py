"""
Auto-detection parser.

Intelligently selects the best parser for a given log file by sampling
the first lines and testing each available parser.
"""

from typing import Optional, Type

from loglens.models import LogEntry, LogFormat
from loglens.parsers.base import BaseParser
from loglens.parsers.json_parser import JsonParser
from loglens.parsers.standard_parser import StandardParser
from loglens.parsers.apache_parser import ApacheParser
from loglens.parsers.nginx_parser import NginxParser
from loglens.parsers.syslog_parser import SyslogParser

# Order matters: test more specific formats first
PARSER_ORDER = [
    JsonParser,       # JSON is very distinct
    ApacheParser,     # Apache combined format
    NginxParser,      # Nginx error format
    SyslogParser,     # Syslog format
    StandardParser,   # Standard format (most generic, last)
]

SAMPLE_SIZE = 20  # Number of lines to sample for detection


class AutoDetectParser:
    """Auto-detects log format and delegates to the appropriate parser."""

    def __init__(self, forced_format: Optional[LogFormat] = None):
        """
        Initialize the auto-detect parser.

        Args:
            forced_format: If provided, skip detection and use this format.
        """
        self._parser: Optional[BaseParser] = None
        self._detected_format: LogFormat = LogFormat.UNKNOWN
        self._forced_format = forced_format
        self._confidence: float = 0.0

    @property
    def detected_format(self) -> LogFormat:
        """Return the detected log format."""
        return self._detected_format

    @property
    def confidence(self) -> float:
        """Return the detection confidence (0.0 to 1.0)."""
        return self._confidence

    @property
    def parser(self) -> Optional[BaseParser]:
        """Return the selected parser instance."""
        return self._parser

    def detect(self, sample_lines: list[str]) -> LogFormat:
        """
        Detect the log format from sample lines.

        Args:
            sample_lines: First N lines from the log file.

        Returns:
            The detected LogFormat.
        """
        if self._forced_format:
            self._detected_format = self._forced_format
            self._parser = self._create_parser(self._forced_format)
            self._confidence = 1.0
            return self._detected_format

        best_format = LogFormat.UNKNOWN
        best_confidence = 0.0

        # Filter out empty lines
        clean_samples = [line for line in sample_lines if line.strip()]
        if not clean_samples:
            self._detected_format = LogFormat.UNKNOWN
            return self._detected_format

        for parser_class in PARSER_ORDER:
            parser = parser_class()
            if parser.can_parse(clean_samples):
                confidence = parser.get_confidence(clean_samples)
                if confidence > best_confidence:
                    best_confidence = confidence
                    best_format = parser.format_type
                    self._parser = parser

        self._detected_format = best_format
        self._confidence = best_confidence

        if best_format == LogFormat.UNKNOWN and self._parser is None:
            # Fallback to standard parser
            self._parser = StandardParser()
            self._detected_format = LogFormat.STANDARD
            self._confidence = 0.0

        return self._detected_format

    def parse_line(self, line: str, line_number: int) -> Optional[LogEntry]:
        """
        Parse a single line using the detected parser.

        Must call detect() first.

        Args:
            line: The raw log line.
            line_number: Line number in the source file.

        Returns:
            A LogEntry if parsing succeeds, None otherwise.
        """
        if self._parser is None:
            raise RuntimeError(
                "No parser selected. Call detect() with sample lines first."
            )
        return self._parser.parse_line(line, line_number)

    @staticmethod
    def _create_parser(format_type: LogFormat) -> BaseParser:
        """Create a parser instance for the given format."""
        format_to_parser = {
            LogFormat.JSON: JsonParser,
            LogFormat.STANDARD: StandardParser,
            LogFormat.APACHE: ApacheParser,
            LogFormat.NGINX: NginxParser,
            LogFormat.SYSLOG: SyslogParser,
        }
        parser_class = format_to_parser.get(format_type, StandardParser)
        return parser_class()

    @staticmethod
    def read_sample_lines(file_path: str, sample_size: int = SAMPLE_SIZE) -> list[str]:
        """
        Read sample lines from a file for format detection.

        Handles different encodings gracefully.

        Args:
            file_path: Path to the log file.
            sample_size: Number of lines to read.

        Returns:
            List of sample lines.
        """
        encodings = ['utf-8', 'latin-1', 'cp1252']

        for encoding in encodings:
            try:
                lines = []
                with open(file_path, 'r', encoding=encoding, errors='replace') as f:
                    for i, line in enumerate(f):
                        if i >= sample_size:
                            break
                        lines.append(line)
                return lines
            except (UnicodeDecodeError, OSError):
                continue

        # Last resort: read with utf-8 and replace errors
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            return [next(f, '') for _ in range(sample_size)]