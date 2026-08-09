"""
LogLens CLI - Command line interface using Click and Rich.

Provides beautiful terminal output for log analysis.

Usage:
    loglens analyze app.log
    loglens analyze app.log --report report.html
    loglens stats app.log
    loglens patterns app.log --top 10
    loglens follow app.log --level error
"""

from datetime import datetime
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.markdown import Markdown
from rich.columns import Columns

from loglens.engine import LogLensEngine
from loglens.models import LogFormat, LogLevel

console = Console()


def format_duration(seconds: float) -> str:
    """Format duration in human-readable format."""
    if seconds < 60:
        return f"{seconds:.0f}s"
    elif seconds < 3600:
        minutes = seconds / 60
        if minutes == int(minutes):
            return f"{int(minutes)}m"
        return f"{minutes:.1f}m"
    else:
        hours = seconds / 3600
        return f"{hours:.1f}h"


def print_summary(result) -> None:
    """Print analysis summary to console."""
    # Header
    console.print()
    console.print(
        Panel.fit(
            "[bold blue]🔍 LogLens Analysis Report[/bold blue]",
            border_style="blue",
        )
    )
    console.print()

    # File info table
    info_table = Table(show_header=False, box=None, padding=(0, 1))
    info_table.add_column("Label", style="cyan")
    info_table.add_column("Value", style="white")

    info_table.add_row("File:", f"[bold]{result.file_path}[/bold]")
    info_table.add_row("Format:", f"[green]{result.log_format.value}[/green]")
    info_table.add_row("Total Lines:", f"{result.total_lines:,}")
    info_table.add_row("Parsed:", f"{result.parsed_lines:,}")

    if result.duration:
        info_table.add_row("Duration:", format_duration(result.duration))
        info_table.add_row("Rate:", f"{result.entries_per_minute:.0f} entries/min")

    console.print(info_table)
    console.print()

    # Level counts
    if result.level_counts:
        level_table = Table(title="[blue]Log Level Distribution[/blue]", show_edge=True, border_style="blue")
        level_table.add_column("Level", style="white")
        level_table.add_column("Count", justify="right", style="white")
        level_table.add_column("Percentage", justify="right", style="white")
        level_table.add_column("Bar", style="dim")

        level_colors = {
            "DEBUG": "dim",
            "INFO": "green",
            "WARNING": "yellow",
            "ERROR": "red",
            "CRITICAL": "bold red",
            "UNKNOWN": "white",
        }

        max_count = max(result.level_counts.values()) if result.level_counts else 1

        for level in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "UNKNOWN"]:
            count = result.level_counts.get(level, 0)
            if count > 0:
                pct = (count / result.parsed_lines * 100) if result.parsed_lines > 0 else 0
                bar_len = int((count / max_count) * 20)
                bar = "█" * bar_len
                level_table.add_row(
                    f"[{level_colors.get(level, 'white')}] {level} [/{level_colors.get(level, 'white')}] ",
                    f"{count:,}",
                    f"{pct:.1f}%",
                    bar,
                )

        console.print(level_table)
        console.print()

    # Error patterns
    error_patterns = [
        p for p in result.patterns
        if p.level in (LogLevel.ERROR, LogLevel.CRITICAL)
    ]

    if error_patterns:
        pattern_table = Table(
            title=f"[red]Top Error Patterns ({len(error_patterns)} unique)[/red]",
            show_edge=True,
            border_style="red",
        )
        pattern_table.add_column("#", style="dim", width=3)
        pattern_table.add_column("Count", justify="right", style="red", width=8)
        pattern_table.add_column("Pattern", style="white", overflow="fold")

        for i, pattern in enumerate(error_patterns[:10], 1):
            pattern_table.add_row(
                str(i),
                f"{pattern.count:,}",
                pattern.fingerprint[:100],
            )

        console.print(pattern_table)
        console.print()

    # Error bursts
    if result.error_bursts:
        burst_table = Table(
            title=f"[yellow]⚡ Error Bursts Detected ({len(result.error_bursts)})[/yellow]",
            show_edge=True,
            border_style="yellow",
        )
        burst_table.add_column("#", style="dim", width=3)
        burst_table.add_column("Start", style="white", width=18)
        burst_table.add_column("End", style="white", width=18)
        burst_table.add_column("Duration", justify="right", style="white", width=8)
        burst_table.add_column("Errors", justify="right", style="red", width=8)
        burst_table.add_column("Rate", justify="right", style="yellow", width=12)

        for i, burst in enumerate(result.error_bursts[:10], 1):
            burst_table.add_row(
                str(i),
                burst.start_time.strftime("%H:%M:%S"),
                burst.end_time.strftime("%H:%M:%S"),
                f"{burst.duration_seconds:.0f}s",
                f"{burst.error_count:,}",
                f"{burst.errors_per_minute:.1f}/min",
            )

        console.print(burst_table)
        console.print()

    # Recommendations
    if result.recommendations:
        rec_panel = Panel(
            "\n".join(f"• {rec}" for rec in result.recommendations),
            title="💡 Recommendations",
            border_style="green",
        )
        console.print(rec_panel)
        console.print()


@click.group()
@click.version_option(version="0.1.0")
def main():
    """LogLens - A powerful CLI log analyzer and debugger."""
    pass


@main.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice([
    "json", "standard", "apache", "nginx", "syslog"
]), help="Force a specific log format")
@click.option("--since", type=str, help="Only include entries after this time (ISO format)")
@click.option("--until", type=str, help="Only include entries before this time (ISO format)")
@click.option("--level", type=click.Choice([
    "debug", "info", "warning", "error", "critical"
]), help="Minimum log level to include")
@click.option("--report", "-r", type=str, help="Generate HTML report file")
@click.option("--json-output", "-j", is_flag=True, help="Output results as JSON")
def analyze(file_path, fmt, since, until, level, report, json_output):
    """Analyze a log file and display results."""
    console.print("[dim]Detecting log format...[/dim]")

    engine = LogLensEngine()
    if fmt:
        engine.forced_format = LogFormat(fmt)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Analyzing...", total=None)

        result = engine.analyze_file(
            file_path=file_path,
            since=datetime.fromisoformat(since) if since else None,
            until=datetime.fromisoformat(until) if until else None,
            level_filter=LogLevel.from_string(level) if level else None,
        )

        progress.update(task, completed=True)

    if json_output:
        import json
        output = {
            "file": result.file_path,
            "format": result.log_format.value,
            "total_lines": result.total_lines,
            "parsed_lines": result.parsed_lines,
            "error_count": result.error_count,
            "error_rate": round(result.error_rate, 2),
            "level_counts": result.level_counts,
            "patterns": [
                {
                    "fingerprint": p.fingerprint,
                    "count": p.count,
                    "level": p.level.value,
                }
                for p in result.patterns[:20]
            ],
            "bursts": len(result.error_bursts),
            "recommendations": result.recommendations,
        }
        console.print_json(data=output)
    else:
        print_summary(result)


@main.command()
@click.argument("file_path", type=click.Path(exists=True))
def stats(file_path):
    """Show quick statistics for a log file."""
    engine = LogLensEngine()
    result = engine.analyze_file(file_path)

    table = Table(title=f"[cyan]Quick Stats: {Path(file_path).name}[/cyan]", show_edge=True, border_style="cyan")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="white")

    table.add_row("Total Lines", f"{result.total_lines:,}")
    table.add_row("Parsed Lines", f"{result.parsed_lines:,}")
    table.add_row("Format", result.log_format.value)

    if result.duration:
        table.add_row("Duration", format_duration(result.duration))
        table.add_row("Entries/Min", f"{result.entries_per_minute:.0f}")

    table.add_row("Errors", f"[red]{result.error_count:,}[/red]")
    table.add_row("Error Rate", f"[{'red' if result.error_rate > 5 else 'green'}]{result.error_rate:.2f}%[/{'red' if result.error_rate > 5 else 'green'}]")
    table.add_row("Unique Patterns", f"{len(result.patterns)}")
    table.add_row("Error Bursts", f"[{'yellow' if result.error_bursts else 'green'}]{len(result.error_bursts)}[/{'yellow' if result.error_bursts else 'green'}]")

    console.print(table)


@main.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--top", "-n", default=10, help="Number of patterns to show")
@click.option("--errors-only", "-e", is_flag=True, help="Show only error patterns")
def patterns(file_path, top, errors_only):
    """Show the most common log message patterns."""
    engine = LogLensEngine()
    result = engine.analyze_file(file_path)

    if errors_only:
        pattern_list = [
            p for p in result.patterns
            if p.level in (LogLevel.ERROR, LogLevel.CRITICAL)
        ]
    else:
        pattern_list = result.patterns

    table = Table(
        title=f"[magenta]Top {min(top, len(pattern_list))} Log Patterns[/magenta]",
        show_edge=True,
        border_style="magenta",
    )
    table.add_column("#", style="dim", width=3)
    table.add_column("Count", justify="right", style="white", width=8)
    table.add_column("Level", style="white", width=10)
    table.add_column("Pattern", style="white", overflow="fold")

    level_styles = {
        "ERROR": "red",
        "CRITICAL": "bold red",
        "WARNING": "yellow",
        "INFO": "green",
        "DEBUG": "dim",
    }

    for i, pattern in enumerate(pattern_list[:top], 1):
        style = level_styles.get(pattern.level.value, "white")
        table.add_row(
            str(i),
            f"{pattern.count:,}",
            f"[{style}]{pattern.level.value}[/{style}]",
            pattern.fingerprint[:100],
        )

    console.print(table)


if __name__ == "__main__":
    main()