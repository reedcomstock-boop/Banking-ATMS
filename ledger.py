# ledger.py -- the bank's account store. IN MEMORY ONLY (the spec says the bank
# can't write state files), so to_json/from_json work on strings, for debugging.
# every change goes through __setitem__ (checked), get() returns a copy, and a
# card can never be swapped, so a bug elsewhere can't quietly corrupt an account.
# drop-in for the dict decide() expects: get(name), ledger[name] = record

import json


class Ledger:
    def __init__(self):
        self._accounts = {}

    # ---- reading ----
    def get(self, name, default=None):
        rec = self._accounts.get(name)
        if rec is None:
            return default
        return dict(rec)                # a copy: callers can't edit ours in place

    def __contains__(self, name):
        return name in self._accounts

    def __len__(self):
        return len(self._accounts)

    def users(self):
        """the list of account names, sorted."""
        return sorted(self._accounts)

    def __iter__(self):
        return iter(self.users())

    # ---- writing (the ONLY way to change anything) ----
    def __setitem__(self, name, rec):
        if not isinstance(name, str):
            raise ValueError("account name must be a string")
        if set(rec) != {"balance", "card"}:
            raise ValueError("record must have exactly balance and card")
        balance, card = rec["balance"], rec["card"]
        # bool is a subclass of int in python, so rule it out explicitly
        if not isinstance(balance, int) or isinstance(balance, bool) or balance < 0:
            raise ValueError("balance must be a non-negative integer (cents)")
        if not isinstance(card, bytes) or len(card) != 32:
            raise ValueError("card must be 32 bytes")
        old = self._accounts.get(name)
        if old is not None and old["card"] != card:
            raise ValueError("an account's card can't be changed")
        self._accounts[name] = {"balance": balance, "card": card}

    # ---- debugging / tests (strings, not files) ----
    def to_json(self):
        # bytes can't go in JSON, so the card secret becomes hex.
        # careful: this prints card secrets, so never leave it in the real bank.
        return json.dumps(
            {n: {"balance": r["balance"], "card": r["card"].hex()}
             for n, r in sorted(self._accounts.items())},
            separators=(",", ":"))
    @classmethod    
    def from_json(cls, text):
        ledger = cls()
        for name, rec in json.loads(text).items():
            ledger[name] = {"balance": rec["balance"], "card": bytes.fromhex(rec["card"])}
        return ledger