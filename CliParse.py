"""

These are some ways around the limits of Argparse that i have coded in:
  - short-option clustering: "-ga ray" == "-g -a ray"
  - attached values: "-i4000" == "-i 4000"
  - attached values after a cluster: "-gi4000" == "-g -i 4000"
  - value-option not last in a cluster: "-ag" -> a="g"
  - dash-prefixed values: "-n -5.00" and "-n-5.00" both correctly give n="-5.00"
    (our downstream regex validation in validate.py then rejects it for
    not matching the amount format -- argparse itself doesn't get confused
    and treat "-5.00" as a new option)
  - "--" is never given special treatment here: with no positionals
    defined, anything after it always ends up as an "unrecognized
    arguments" error, so it's rejected exactly like any other bad input

Two things argparse does NOT give you for free, patched below:
  - duplicate options (argparse silently keeps the last value) -> _NoDup
  - the exit code on any parse error is 2 by default, and -h/--help is
    auto-added and prints to stdout + exit(0) -- both wrong per spec
    (need exit 255, nothing on stdout, and -h isn't a defined option at
    all) -> StrictParser below
"""

import sys
import argparse

MAX_ARG_LEN = 4096


class StrictParser(argparse.ArgumentParser):
    def error(self, message):
        # Spec: invalid command-line input -> exit 255, nothing on stdout.
        # (We don't bother printing `message` anywhere -- stderr output is
        # allowed but ignored per spec, so there's no point.)
        sys.exit(255)


class _NoDup(argparse.Action):
    """Rejects an option given more than once. Works for both plain
    value options (default nargs) and flags (pass nargs=0, const=True,
    default=False, mirroring how argparse implements store_true itself)."""

    def __call__(self, parser, namespace, values, option_string=None):
        seen_attr = f"_seen_{self.dest}"
        if getattr(namespace, seen_attr, False):
            parser.error(f"duplicate option: {option_string}")
        setattr(namespace, seen_attr, True)
        # For flags (nargs=0), argparse passes values=[] regardless of
        # what the user typed -- it's self.const that holds the real
        # "flag was present" value (True), mirroring how argparse's own
        # _StoreConstAction behaves internally.
        if self.nargs == 0:
            setattr(namespace, self.dest, self.const)
        else:
            setattr(namespace, self.dest, values)


def check_arg_lengths(argv):
    """Spec: no single argument may exceed 4096 characters. argparse has
    no concept of this, so it's checked manually before parsing."""
    for tok in argv:
        if len(tok) > MAX_ARG_LEN:
            sys.exit(255)


def add_value_opt(target, flag, dest):
    """`target` is a parser, or a group from parser.add_mutually_exclusive_group()."""
    target.add_argument(flag, dest=dest, action=_NoDup, default=None)


def add_flag_opt(target, flag, dest):
    """`target` is a parser, or a group from parser.add_mutually_exclusive_group()."""
    target.add_argument(
        flag, dest=dest, action=_NoDup, nargs=0, const=True, default=False
    )