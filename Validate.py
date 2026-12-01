
import re

# Account names: 1-122 chars, same charset as filenames, but "." and ".." ARE allowed.
_ACCOUNT_CHARS_RE = re.compile(r'^[_\-.0-9a-z]{1,122}$')

# File names: 1-127 chars, same charset, but "." and ".." are NOT allowed.
_FILENAME_CHARS_RE = re.compile(r'^[_\-.0-9a-z]{1,127}$')

# Plain non-negative integers, no leading zeros (used for ports and IP octets).
_NUMBER_RE = re.compile(r'^(0|[1-9][0-9]*)$')

# Currency amounts: whole.cents, cents always exactly 2 digits (can have leading 0).
_AMOUNT_RE = re.compile(r'^(0|[1-9][0-9]*)\.[0-9]{2}$')

MAX_AMOUNT = 4294967295.99
MAX_CENTS = 429496729599      # 4294967295.99 in cents


def is_valid_account(name: str) -> bool:
    if name in (".", ".."):
        return True
    return bool(_ACCOUNT_CHARS_RE.fullmatch(name))


def is_valid_filename(name: str) -> bool:
    if name in (".", ".."):
        return False
    return bool(_FILENAME_CHARS_RE.fullmatch(name))


def is_valid_port(s: str) -> bool:
    if not _NUMBER_RE.fullmatch(s):
        return False
    port = int(s)
    return 1024 <= port <= 65535


def is_valid_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not _NUMBER_RE.fullmatch(p):
            return False
        if not (0 <= int(p) <= 255):
            return False
    return True


def is_valid_amount(s: str):
    """Returns the float value if the string is a well-formed amount
    within the allowed range, else None."""
    if not _AMOUNT_RE.fullmatch(s):
        return None
    val = float(s)
    if not (0.00 <= val <= MAX_AMOUNT):
        return None
    return val
def parse_amount_cents(s: str):
    """Like is_valid_amount but returns INTEGER CENTS ("12.34" -> 1234), or None."""
    if not _AMOUNT_RE.fullmatch(s):
        return None
    whole, frac = s.split(".")
    cents = int(whole) * 100 + int(frac)
    if cents > MAX_CENTS:
        return None
    return cents