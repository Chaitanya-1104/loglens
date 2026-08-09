# 🔍 LogLens

A powerful CLI log analyzer and debugger for developers.

Auto-detects log formats, detects error patterns, identifies error bursts, creates timelines, and generates beautiful reports — all from your terminal.

## Features

- **Auto-detection** — Supports JSON, Standard, Apache, Nginx, and Syslog formats
- **Error Pattern Grouping** — Groups similar errors using smart fingerprinting (normalizes IDs, timestamps, IPs)
- **Error Burst Detection** — Finds time windows with abnormal error concentration
- **Beautiful Output** — Rich terminal output with tables, bars, and color coding
- **Multiple Commands** — `analyze`, `stats`, `patterns` for different use cases
- **JSON Export** — Output results as JSON for CI/CD integration
- **Filtering** — Filter by time range and log level

## Installation

```bash
# From source
cd loglens
pip install -e .

# Or install globally
pip install -e .
```

## Usage

### Analyze a log file

```bash
loglens analyze app.log
```

### Show quick statistics

```bash
loglens stats app.log
```

### Show top error patterns

```bash
loglens patterns app.log --errors-only --top 5
```

### Filter by time range and level

```bash
loglens analyze app.log --since "2024-01-15T10:00:00" --until "2024-01-15T11:00:00" --level warning
```

### Force a specific format

```bash
loglens analyze app.log --format json
```

### Export as JSON

```bash
loglens analyze app.log --json-output > report.json
```

## Supported Log Formats

| Format | Example |
|--------|---------|
| **Standard** | `2024-01-15 10:00:00,123 ERROR [module] Message` |
| **Django/Python** | `ERROR 2026-07-20 18:13:18,312 [module:] file func line message` |
| **JSON** | `{"timestamp": "...", "level": "ERROR", "message": "..."}` |
| **Apache** | `127.0.0.1 - user [10/Oct/2024:13:55:36] "GET / HTTP/1.1" 200 2326` |
| **Nginx** | `2024/01/01 10:00:00 [error] 1234#1234: *56 message` |
| **Syslog** | `Jan  1 10:00:00 hostname service[pid]: message` |

## Sample Output

```
$ loglens analyze app.log

╭─ 🔍 LogLens Analysis Report ─────────────────────────────────────────────╮
│                                                                          │
│  File:     app.log                                                       │
│  Format:   standard                                                      │
│  Total:    56 lines                                                      │
│  Parsed:   56 entries                                                    │
│  Duration: 4m                                                            │
│  Rate:     14 entries/min                                                │
│                                                                          │
╰──────────────────────────────────────────────────────────────────────────╯

┌─────────────────────────────────────────────────────────────┐
│                  Log Level Distribution                     │
├──────────┬────────┬────────────┬────────────────────────────┤
│ Level    │  Count │ Percentage │ Bar                        │
├──────────┼────────┼────────────┼────────────────────────────┤
│ DEBUG    │      4 │    7.1%    │ █████                      │
│ INFO     │     28 │   50.0%    │ ██████████████████████     │
│ WARNING  │      7 │   12.5%    │ ████████                   │
│ ERROR    │     17 │   30.4%    │ ████████████████           │
└──────────┴────────┴────────────┴────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│              Top Error Patterns (5 unique)                  │
├────┬────────┬───────────────────────────────────────────────┤
│ #  │  Count │ Pattern                                       │
├────┼────────┼───────────────────────────────────────────────┤
│ 1  │     10 │ ConnectionTimeoutError: database unreachable  │
│ 2  │      5 │ InternalServerError: Failed to process req... │
│ 3  │      1 │ Account locked: <string> after <num> fail... │
└────┴────────┴───────────────────────────────────────────────┘

╭─ 💡 Recommendations ─────────────────────────────────────────────────────╮
│ • High error rate (30.4%). Consider investigating the top error patterns │
│   below.                                                                 │
│ • Most errors (10/17) come from 'app.db'. Focus investigation there.    │
╰──────────────────────────────────────────────────────────────────────────╯
```

## Project Structure

```
loglens/
├── pyproject.toml
├── README.md
├── loglens/
│   ├── __init__.py
│   ├── cli.py                    # Click CLI with Rich output
│   ├── engine.py                 # Main analysis engine
│   ├── models.py                 # Data models
│   ├── parsers/                  # Log format parsers
│   │   ├── base.py
│   │   ├── json_parser.py
│   │   ├── standard_parser.py
│   │   ├── apache_parser.py
│   │   ├── nginx_parser.py
│   │   ├── syslog_parser.py
│   │   └── auto_detect.py
│   └── analyzers/                # Analysis modules
│       ├── error_detector.py
│       ├── pattern_finder.py
│       └── burst_detector.py
└── tests/
    ├── sample_logs/              # Sample log files
    └── test_*.py
```

## Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Format code
black loglens/
ruff check loglens/
```

## License
