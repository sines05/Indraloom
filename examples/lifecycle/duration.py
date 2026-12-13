def display(seconds: int) -> str:
    """Render a nonnegative whole-second interval as minutes:seconds."""
    minutes, rest = divmod(seconds, 60)
    return f"{minutes}:{rest:02d}"
