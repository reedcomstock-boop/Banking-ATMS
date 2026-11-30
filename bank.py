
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
import ledger
from vault_keys import make_auth_material, auth_file_bytes, bank_handshake
from messages import parse_request, decode, decide
from CliParse import StrictParser, add_value_opt, check_arg_lengths
from Validate import is_valid_port, is_valid_filename


def fail():
    sys.exit(255)


def build_parser():
    p = StrictParser(add_help=False)
    add_value_opt(p, "-p", "port")
    add_value_opt(p, "-s", "auth_file")
    return p



def handle_client(client_sock, accounts, cert_priv_key, params,secret):
    client_sock.settimeout(10)
        # fresh DH exchange for this connection. returns the session key
        # both sides now share (only if the atm had the right auth file)
    try:
        atm_to_bank, bank_to_atm = bank_handshake(client_sock, cert_priv_key, params,secret)
        # read the encrypted request and open it with session_key.
        #       if it fails to decrypt, the client didn't have the right
        #       secret (or someone tampered with it) -> protocol_error.
        client_req = recv_obj(client_sock, atm_to_bank, 0)
        account, mode, amount, card = parse_request(client_req)
        #determine if we have a valid request, if so, assemble change to be made
        check, change, summary = decide(accounts, account, mode, amount, card)
        # TODO: only change balances AFTER every check passes, so there's
        #       nothing to roll back if validation fails midway.
        if change != None:
            accounts.__setitem__(account, change)
        # TODO: send the encrypted reply (success or rejection).
        send_obj(client_sock, bank_to_atm, 0, check)
        if change != None:
            send_obj(client_sock, bank_to_atm, 1, change)
        # TODO: print the JSON summary AFTER the transaction succeeds, e.g.
        #       {"account":"bob","deposit":100}  with flush=True.
        #       open question: if sending the reply fails, should the change
        #       be rolled back? the spec says protocol errors roll back.
        #       check with the oracle.

        #yeah odd but this is a temp soln
        if summary == None:
            summary = "transaction rejected :("
        print(summary, flush=True)
        # TODO: decide what the bank prints for a REJECTED transaction (bad
        #       card, no funds). the spec only gives output for successes.
    except Exception:
        # any failure at all (bad data, timeout, decrypt error) lands here.
        # this also hides programming bugs, so while debugging, temporarily
        # print the exception to stderr (the spec ignores stderr).

        print("protocol_error", flush=True)
        # TODO: roll back any partial change to accounts here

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
            cert_priv_key, cert, params, secret = make_auth_material()
            with open(auth_file, "xb") as f:      # "x" also refuses to overwrite
            f.write(auth_file_bytes(cert, params,secret))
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

    accounts = Ledger()  # TODO: real account store -- design pending

    while True:
        try:
            client_sock, client_addr = serv_sock.accept()
        except OSError:
            break

        try:
            handle_client(client_sock, accounts,secret)
        except Exception:
            try:
                client_sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()
