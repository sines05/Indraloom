def handling_fee(items: int) -> int:
    if items < 0:
        raise ValueError("Negative quantity")
    return 0 if items >= 10 else 2
