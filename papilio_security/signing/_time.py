import re

_SECONDS = re.compile(r"[0-9]{1,19}")


def fresh(timestamp: str, now: float, tolerance: int) -> bool:
    """Check a decimal Unix timestamp against a symmetric time window."""
    return _SECONDS.fullmatch(timestamp) is not None and abs(now - int(timestamp)) <= tolerance
