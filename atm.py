
# An ATM (client) in Python - CSCI 368

import sys
import os
import socket
from vault_keys import parse_auth_file, atm_handshake
from vault_keys import parse_auth_file, atm_handshake, send_obj, recv_obj
from messages import build_request, parse_reply, summary_line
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

    amount = None                       # INTEGER CENTS from here on, no floats
    if mode == 'n':
        amount = parse_amount_cents(args.new_balance)
        if amount is None or amount < 1000:     # spec: >= 10.00
            fail()
    elif mode in ('d', 'w'):
        raw = args.deposit if mode == 'd' else args.withdraw
        amount = parse_amount_cents(raw)
        if amount is None or amount <= 0:       # spec: > 0.00
            fail()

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
        card_secret = os.urandom(32)    # made now, but only WRITTEN after the bank says ok
    else:
        try:
            with open(card_file, "rb") as f:
                card_secret = f.read(33)
        except OSError:
            fail()
        if len(card_secret) != 32:
            fail()

    request = build_request(account, mode, amount, card_secret)
    
    client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_sock.settimeout(10)
    try:
        client_sock.connect((ip, port))
    except OSError:
        sys.exit(63)

    try:
        atm_to_bank, bank_to_atm = atm_handshake(client_sock, cert, params, secret)
        send_obj(client_sock, atm_to_bank, 0, request)
        ok, balance = parse_reply(recv_obj(client_sock, bank_to_atm, 0), mode)
    except Exception:
        sys.exit(63)    # anything wrong on the wire is exit 63
    finally:
        client_sock.close()

    if not ok:
        fail()          # bank rejected it: 255, NOT 63

    if mode == 'n':
        try:
            with open(card_file, "xb") as f:
                f.write(card_secret)
        except OSError:
            fail()
        print(summary_line(account, "initial_balance", amount), flush=True)
    elif mode == 'd':
        print(summary_line(account, "deposit", amount), flush=True)
    elif mode == 'w':
        print(summary_line(account, "withdraw", amount), flush=True)
    else:
        print(summary_line(account, "balance", balance), flush=True)


if __name__ == "__main__":
    main()
