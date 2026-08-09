"""Log parser modules."""
from loglens.parsers.base import BaseParser
from loglens.parsers.json_parser import JsonParser
from loglens.parsers.standard_parser import StandardParser
from loglens.parsers.apache_parser import ApacheParser
from loglens.parsers.nginx_parser import NginxParser
from loglens.parsers.syslog_parser import SyslogParser
from loglens.parsers.auto_detect import AutoDetectParser

__all__ = [
    "BaseParser",
    "JsonParser",
    "StandardParser",
    "ApacheParser",
    "NginxParser",
    "SyslogParser",
    "AutoDetectParser",
]