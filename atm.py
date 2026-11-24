
# An ATM (client) in Python - CSCI 368

import sys
import os
import socket
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from CliParse import StrictParser, add_value_opt, add_flag_opt, check_arg_lengths
from Validate import (
    is_valid_account,
    is_valid_filename,
    is_valid_port,
    is_valid_ip,
    is_valid_amount,
)


def fail():
    sys.exit(255)


def build_parser():
    p = StrictParser(add_help=False)
    add_value_opt(p, "-a", "account")
    add_value_opt(p, "-s", "auth_file")
    add_value_opt(p, "-i", "ip")
    add_value_opt(p, "-p", "port")
    add_value_opt(p, "-c", "card_file")

    # Exactly one of -n/-d/-w/-g, enforced natively by argparse.
    mode_group = p.add_mutually_exclusive_group(required=True)
    add_value_opt(mode_group, "-n", "new_balance")
    add_value_opt(mode_group, "-d", "deposit")
    add_value_opt(mode_group, "-w", "withdraw")
    add_flag_opt(mode_group, "-g", "get_balance")

    return p


def main():
    argv = sys.argv[1:]
    check_arg_lengths(argv)

    parser = build_parser()
    args = parser.parse_args(argv)

    # -a is required at the protocol level too, but argparse's required=
    # only applies cleanly to individual options, not "required and also
    # format-checked" -- so we still gate it here ourselves.
    if args.account is None:
        fail()
    account = args.account
    if not is_valid_account(account):
        fail()

    if args.new_balance is not None:
        mode = 'n'
    elif args.deposit is not None:
        mode = 'd'
    elif args.withdraw is not None:
        mode = 'w'
    else:
        mode = 'g'  # guaranteed by the required mutually-exclusive group

    # Defaults.
    auth_file = args.auth_file if args.auth_file is not None else "bank.auth"
    ip = args.ip if args.ip is not None else "127.0.0.1"
    port_str = args.port if args.port is not None else "3000"
    card_file = args.card_file if args.card_file is not None else f"{account}.card"

    if not is_valid_filename(auth_file):
        fail()
    if not is_valid_ip(ip):
        fail()
    if not is_valid_port(port_str):
        fail()
    port = int(port_str)
    if not is_valid_filename(card_file):
        fail()

    amount = None
    if mode == 'n':
        amount = is_valid_amount(args.new_balance)
        if amount is None or amount < 10.00:
            fail()
    elif mode in ('d', 'w'):
        raw = args.deposit if mode == 'd' else args.withdraw
        amount = is_valid_amount(raw)
        if amount is None or amount <= 0.00:
            fail()

    # Spec: if the auth file can't be opened or is invalid, exit 255.
    try:
        with open(auth_file, "rb") as f:
            auth_data = f.read()
    except OSError:
        fail()
    # TODO: validate auth_data's actual contents once the file format
    # is designed (bank.py currently writes an empty placeholder).

    if mode == 'n':
        if os.path.exists(card_file):
            fail()
        # NOTE: "the account must be unique" is bank-side; can't check
        # locally until the protocol can report that back.
    else:
        try:
            with open(card_file, "rb") as f:
                card_data = f.read()
        except OSError:
            fail()
        # TODO: validate card_data matches account once format is designed.

    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_sock.settimeout(10)
    try:
        client_sock.connect((ip, port))
    except OSError:
        sys.exit(63)

    # TODO: real protocol exchange. Placeholder round-trip for now.
    try:
        client_sock.sendall(b"")
        _response = client_sock.recv(4096)
    except socket.timeout:
        sys.exit(63)
    except OSError:
        sys.exit(63)
    finally:
        client_sock.close()

    # TODO: parse the bank's response, print the required JSON to stdout
    # (flush=True), and for mode == 'n', write the new card file.


if __name__ == "__main__":
    main()