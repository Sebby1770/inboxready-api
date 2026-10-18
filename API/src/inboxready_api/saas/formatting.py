"""Jinja filters for timestamps and percentages in account pages."""

from __future__ import annotations

from datetime import UTC, datetime


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def when(value: str | None) -> str:
    parsed = _parse(value)
    if parsed is None:
        return "—"
    return parsed.astimezone(UTC).strftime("%d %b %Y, %H:%M UTC").lstrip("0")


def ago(value: str | None, now: datetime | None = None) -> str:
    parsed = _parse(value)
    if parsed is None:
        return "never"
    delta = (now or datetime.now(UTC)) - parsed
    seconds = int(delta.total_seconds())
    future = seconds < 0
    seconds = abs(seconds)
    if seconds < 60:
        text = "moments"
    elif seconds < 3600:
        text = f"{seconds // 60} min"
    elif seconds < 86_400:
        hours = seconds // 3600
        text = f"{hours} hour{'s' if hours != 1 else ''}"
    else:
        days = seconds // 86_400
        text = f"{days} day{'s' if days != 1 else ''}"
    if text == "moments":
        return "just now" if not future else "in a moment"
    return f"in {text}" if future else f"{text} ago"


def pct(value: float | int | None, digits: int = 1) -> str:
    if value is None:
        return "—"
    return f"{float(value) * 100:.{digits}f}%"


def register(env) -> None:  # type: ignore[no-untyped-def]
    env.filters["when"] = when
    env.filters["ago"] = ago
    env.filters["pct"] = pct
