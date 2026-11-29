
# An ATM (client) in Python - CSCI 368

import sys
import os
import socket
from vault_keys import parse_auth_file, atm_handshake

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
    # TODO: amount is a float here. the spec wants full precision on balances
    #       that can grow without bound, so convert to INTEGER CENTS (e.g. parse
    #       the string "12.34" -> 1234 yourself) and send that to the bank.
    #       floats will give you wrong answers like 0.1 + 0.2.
    # Spec: if the auth file can't be opened or is invalid, exit 255.
    try:
        with open(auth_file, "rb") as f:
            auth_data = f.read()
    except OSError:
        fail()
    try:
        # cert: used to verify the bank's signature during the handshake
        # params: the DH group; secret: mixed into the session key
        cert, params, secret = parse_auth_file(auth_data)
    except Exception:
        fail()          # invalid auth file is exit 255
    if mode == 'n':
        if os.path.exists(card_file):
            fail()
        # NOTE: "the account must be unique" is bank-side; can't check
        # locally until the protocol can report that back.
        # TODO: generate the card secret here (os.urandom(32)) but do NOT
        #       write the file yet. write it only after the bank confirms the
        #       account was created, so a rejected -n leaves no stray card file
    else:
        # every other mode needs an existing card file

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

    try:
        # after this, both sides hold the same session_key, derived from a
        # fresh DH exchange + the auth-file secret
        session_key = atm_handshake(client_sock, cert, params,secret)
        # TODO: build the request (account, mode, amount in cents, card secret),
        #       seal it with session_key, and send it.
        # TODO: read + open the bank's reply. decide how the bank signals
        #       "rejected" (bad card, no funds, account exists...). that should
        #       become exit 255, NOT 63. 63 is for broken protocol/timeouts only.
    except Exception:
        sys.exit(63)    # anything wrong on the wire is exit 63
    finally:
        client_sock.close()     # runs on success AND failure
    # TODO: parse the bank's response, print the required JSON to stdout
    # (flush=True), and for mode == 'n', write the new card file.
    # TODO: JSON key order/format must match the spec examples, e.g.
    #       {"account":"bob","deposit":100}; amounts print as numbers, not
    #       strings. converting cents back to a decimal needs care.



if __name__ == "__main__":
    main()
