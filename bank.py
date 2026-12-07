# A bank (server) in Python - CSCI 368
#
# FLOW OF main()
#   1. parse + validate the command line      (any problem -> exit 255)
#   2. refuse to start if the auth file already exists  (-> 255)
#   3. make the auth material and write the auth file, then print "created"
#   4. listen forever; for each client: handshake, read request, update
#      accounts, reply, print a JSON summary
#   5. SIGTERM -> exit 0
#
# KEY RULE: the bank must NEVER die because of what a client sends. every
# per-client failure is caught, printed as "protocol_error", and the loop
# keeps serving the next client.
import sys
import os
import signal
import socket
from ledger import Ledger
from vault_keys import (make_auth_material, auth_file_bytes, bank_handshake, send_obj, recv_obj)
from messages import parse_request, decide
from CliParse import StrictParser, add_value_opt, check_arg_lengths
from Validate import is_valid_port, is_valid_filename


def fail():
    sys.exit(255)


def build_parser():
    p = StrictParser(add_help=False)
    add_value_opt(p, "-p", "port")
    add_value_opt(p, "-s", "auth_file")
    return p



def handle_client(client_sock, accounts, cert_priv_key, secret):
    client_sock.settimeout(10)
        # fresh DH exchange for this connection. returns the session key
        # both sides now share (only if the atm had the right auth file)
    try:
        atm_to_bank, bank_to_atm = bank_handshake(client_sock, cert_priv_key, secret)
        account, mode, amount, card = parse_request(recv_obj(client_sock, atm_to_bank, 0))

        reply, change, summary = decide(accounts, account, mode, amount, card)
        send_obj(client_sock, bank_to_atm, 0, reply)   # ONLY the reply, never `change`

        if change is not None:                         # commit AFTER the send worked
            accounts[account] = change
        if summary is not None:
            print(summary, flush=True)
        
        # read the encrypted request and open it with session_key.
        #       if it fails to decrypt, the client didn't have the right
        #       secret (or someone tampered with it) -> protocol_error.
    except Exception:
            print("protocol_error", flush=True)
    finally:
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
        cert_priv_key, cert, secret = make_auth_material()
        with open(auth_file, "xb") as f:      # "x" also refuses to overwrite
            f.write(auth_file_bytes(cert, secret))
    except OSError:
        fail()

    print("created", flush=True)

    def handle_sigterm(signum, frame):
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_sigterm)

    serv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        serv_sock.bind(("0.0.0.0", port))      # fails if another program (e.g. an old bank) holds the port
        serv_sock.listen(10)
    except OSError:
        fail()                                 # spec: unrecoverable errors exit 255

    accounts = Ledger() # real account store

    while True:
        try:
            client_sock, client_addr = serv_sock.accept()
        except OSError:
            break

        try:
            handle_client(client_sock, accounts, cert_priv_key, secret)
        except Exception:
            try:
                client_sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()