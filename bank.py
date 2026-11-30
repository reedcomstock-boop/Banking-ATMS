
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
from vault_keys import (make_auth_material, auth_file_bytes, bank_handshake,
                        send_obj, recv_obj)
from messages import parse_request, decide
import sys
import os
import signal
import socket
from vault_keys import make_auth_material, auth_file_bytes, bank_handshake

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
    try:
<<<<<<< HEAD
        session_key = bank_handshake(client_sock, cert_priv_key, params,secret)
        # TODO: read the encrypted request and open it with session_key.
        #       if it fails to decrypt, the client didn't have the right
        #       secret (or someone tampered with it) -> protocol_error.
        # TODO: VALIDATE everything server-side. never trust the client's
        #       fields: check types, account name format, amount range, and
        #       that the mode is one of n/d/w/g.
        # TODO: account store design. something like
        #       accounts[name] = {"balance_cents": int, "card": bytes}
        #       use integer cents, not floats.
        # TODO: per mode:
        #       n: reject if account exists, balance < 10.00; store card secret
        #       d/w/g: account must exist AND card must match. compare with
        #              hmac.compare_digest. give the SAME error for "no such
        #              account" and "wrong card" so attackers can't probe
        #              which accounts exist.
        #       w: reject if it would make the balance negative
        # TODO: only change balances AFTER every check passes, so there's
        #       nothing to roll back if validation fails midway.
        # TODO: send the encrypted reply (success or rejection).
        # TODO: print the JSON summary AFTER the transaction succeeds, e.g.
        #       {"account":"bob","deposit":100}  with flush=True.
        #       open question: if sending the reply fails, should the change
        #       be rolled back? the spec says protocol errors roll back.
        #       check with the oracle.
=======
        atm_to_bank, bank_to_atm = bank_handshake(client_sock, cert_priv_key, params, secret)
        # a wrong secret, tampering or garbage all fail on this next line
        account, mode, amount, card = parse_request(recv_obj(client_sock, atm_to_bank, 0))


        reply, new_record, summary = decide(accounts, account, mode, amount, card)
        send_obj(client_sock, bank_to_atm, 0, reply)

        # commit only AFTER the reply went out. if the send raised we never
        # get here, so there's nothing to roll back.
        

 
>>>>>>> 9a3216d81c52cce51cc990ea7816fb29595464e3
        # TODO: decide what the bank prints for a REJECTED transaction (bad
        #       card, no funds). the spec only gives output for successes.
        if new_record is not None:
            accounts[account] = new_record
        if summary is not None:
            print(summary, flush=True)
    except Exception:
<<<<<<< HEAD
        # any failure at all (bad data, timeout, decrypt error) lands here.
        # this also hides programming bugs, so while debugging, temporarily
        # print the exception to stderr (the spec ignores stderr).
=======
>>>>>>> 9a3216d81c52cce51cc990ea7816fb29595464e3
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
<<<<<<< HEAD
            cert_priv_key, cert, params, secret = make_auth_material()
            with open(auth_file, "xb") as f:      # "x" also refuses to overwrite
=======
        cert_priv_key, cert, params, secret = make_auth_material()        
        with open(auth_file, "xb") as f:      # "x" also refuses to overwrite
>>>>>>> 9a3216d81c52cce51cc990ea7816fb29595464e3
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

    accounts = {}  # TODO: real account store --- design in ledger but I have not wired it yet

    while True:
        try:
            client_sock, client_addr = serv_sock.accept()
        except OSError:
            break

        try:
            handle_client(client_sock, accounts, cert_priv_key, params, secret)
        except Exception:
            try:
                client_sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()
