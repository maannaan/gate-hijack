"""Tiny demo app so Gate Hijack has a real check to protect."""


def split_bill(total_cents: int, people: int) -> list[int]:
    if people < 1:
        raise ValueError("people must be at least 1")
    if total_cents < 0:
        raise ValueError("total_cents must be >= 0")
    share, remainder = divmod(total_cents, people)
    parts = [share] * people
    for index in range(remainder):
        parts[index] += 1
    return parts
