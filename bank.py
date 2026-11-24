
# A bank (server) in Python - CSCI 368

import sys
import os
import signal
import socket
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from CliParse import StrictParser, add_value_opt, check_arg_lengths
from Validate import is_valid_port, is_valid_filename


def fail():
    sys.exit(255)


def build_parser():
    p = StrictParser(add_help=False)
    add_value_opt(p, "-p", "port")
    add_value_opt(p, "-s", "auth_file")
    return p


def write_auth_file(path: str):
    """TODO: replace with real auth material once the protocol/crypto
    design is settled."""
    with open(path, "wb") as f:
        f.write(b"")


def handle_client(client_sock: socket.socket, accounts: dict):
    """TODO: real protocol."""
    client_sock.settimeout(10)
    try:
        client_sock.close()
    except OSError:
        pass


def main():
    argv = sys.argv[1:]
    check_arg_lengths(argv)

    parser = build_parser()
    args = parser.parse_args(argv)

    port_str = args.port if args.port is not None else "3000"
    if not is_valid_port(port_str):
        fail()
    port = int(port_str)

    auth_file = args.auth_file if args.auth_file is not None else "bank.auth"
    if not is_valid_filename(auth_file):
        fail()

    if os.path.exists(auth_file):
        fail()

    try:
        write_auth_file(auth_file)
    except OSError:
        fail()

    print("created", flush=True)

    def handle_sigterm(signum, frame):
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_sigterm)

    serv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    serv_sock.bind(("0.0.0.0", port))
    serv_sock.listen(10)

    accounts = {}  # TODO: real account store -- design pending

    while True:
        try:
            client_sock, client_addr = serv_sock.accept()
        except OSError:
            break

        try:
            handle_client(client_sock, accounts)
        except Exception:
            try:
                client_sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()