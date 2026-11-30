# messages.py -- the JSON layer between atm and bank. pure functions: no
# sockets, no encryption, no printing, no files.
#
#   request (atm -> bank): {"account", "mode" n/d/w/g, "amount" in cents (not for g), "card" hex}
#   reply   (bank -> atm): {"ok":true} | {"ok":true,"balance":cents} | {"ok":false}
#                          (one rejection shape for every reason, so nobody can probe accounts)
#
#   atm : build_request -> encode -> seal/send ... parse_reply(decode(...), mode)
#   bank: parse_request(decode(...)) -> decide(...) -> encode(reply) -> send,
#         THEN commit the new record and print the summary
#   anything that fails raises ValueError: atm exits 63, bank prints protocol_error

import hmac
import json
from Validate import is_valid_account, MAX_CENTS


# bytes <-> dict

def encode(obj) -> bytes:
    # compact, no spaces
    return json.dumps(obj, separators=(",", ":")).encode()


def decode(data: bytes) -> dict:
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise ValueError("message is not a json object")
    return obj


# requests

def build_request(account, mode, amount, card):
    """atm side. amount is integer cents (None for mode "g"), card is bytes."""
    req = {"account": account, "mode": mode, "card": card.hex()}
    if mode != "g":
        req["amount"] = amount
    return req


def _is_cents(x):
    # bool is a subclass of int in python, so True would sneak through
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def parse_request(obj):
    """bank side. never trust the client: raises ValueError on ANYTHING odd.
    returns (account, mode, amount_or_None, card_bytes)."""
    mode = obj.get("mode")
    if mode not in ("n", "d", "w", "g"):
        raise ValueError("bad mode")

    # exact field set: no missing fields, no extras
    expected = {"account", "mode", "card"} | (set() if mode == "g" else {"amount"})
    if set(obj) != expected:
        raise ValueError("wrong fields")

    account = obj["account"]
    if not isinstance(account, str) or not is_valid_account(account):
        raise ValueError("bad account")

    card_hex = obj["card"]
    if not isinstance(card_hex, str) or len(card_hex) != 64:
        raise ValueError("bad card")
    card = bytes.fromhex(card_hex)
    if len(card) != 32:                 # fromhex quietly skips whitespace
        raise ValueError("bad card")

    amount = None
    if mode != "g":
        amount = obj["amount"]
        if not _is_cents(amount) or amount > MAX_CENTS:
            raise ValueError("bad amount")
        if mode == "n" and amount < 1000:        # spec: initial balance >= 10.00
            raise ValueError("balance too small")
        if mode in ("d", "w") and amount <= 0:   # spec: must be > 0.00
            raise ValueError("amount must be positive")
    return account, mode, amount, card


# replies

def parse_reply(obj, mode):
    """atm side. returns (ok, balance_or_None). raises ValueError if malformed.
    ok == False means the bank REJECTED it: that's exit 255, not 63."""
    ok = obj.get("ok")
    if ok is False and set(obj) == {"ok"}:
        return False, None
    if ok is True:
        if mode == "g":
            if set(obj) == {"ok", "balance"} and _is_cents(obj["balance"]):
                return True, obj["balance"]
        elif set(obj) == {"ok"}:
            return True, None
    raise ValueError("bad reply")


# printing the spec's output lines

def cents_to_str(cents):
    """1000 -> "10", 6310 -> "63.1", 5 -> "0.05". built from the integer so
    there's no float rounding and no limit on how big a balance can get."""
    whole, frac = divmod(cents, 100)
    if frac == 0:
        return str(whole)
    return f"{whole}.{frac:02d}".rstrip("0")


def summary_line(account, key, cents):
    """e.g. summary_line("bob", "deposit", 10000) -> {"account":"bob","deposit":100}
    key is one of: initial_balance, deposit, withdraw, balance"""
    return '{"account":' + json.dumps(account) + ',"' + key + '":' + cents_to_str(cents) + '}'


# the bank's decision logic (still pure: it only READS accounts)

def decide(accounts, account, mode, amount, card):
    """accounts maps name -> {"balance": int cents, "card": bytes}.
    returns (reply, new_record_or_None, summary_line_or_None).
    it never changes accounts. the caller commits new_record only AFTER the
    reply was sent, so a failed send leaves nothing to roll back."""
    reject = ({"ok": False}, None, None)
    rec = accounts.get(account)

    if mode == "n":
        if rec is not None:                      # account must be unique
            return reject
        return ({"ok": True}, {"balance": amount, "card": card},
                summary_line(account, "initial_balance", amount))

    # d / w / g: account must exist AND the card must match. same rejection
    # for both. compare even when the account is missing so timing doesn't
    # give away which accounts exist.
    stored = rec["card"] if rec is not None else bytes(32)
    card_ok = hmac.compare_digest(stored, card)
    if rec is None or not card_ok:
        return reject

    if mode == "g":
        return ({"ok": True, "balance": rec["balance"]}, None,
                summary_line(account, "balance", rec["balance"]))
    if mode == "d":
        return ({"ok": True}, {"balance": rec["balance"] + amount, "card": rec["card"]},
                summary_line(account, "deposit", amount))
    if amount > rec["balance"]:                  # w: balance can't go negative
        return reject
    return ({"ok": True}, {"balance": rec["balance"] - amount, "card": rec["card"]},
            summary_line(account, "withdraw", amount))