
import sys
import os
import socket
import json
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#an auth file contains a certificate proving that the server
#is chill like that
#and also the server's public key
#i'm not sure how we want 2 organize that so this is kinda rough but...
def make_auth_material():
    # the cert needs a signing key. DH keys can't sign, so this is EC.
    cert_priv_key = ec.generate_private_key(ec.SECP256R1())
    cert_pub_key = cert_priv_key.public_key()

    # self-signed, so issuer and subject are the same name.
    # x509.Name takes a LIST of attributes
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'bank')])

    now = datetime.datetime.now(datetime.timezone.utc)

    # certificatebuilders are used to sign things
    securesign = x509.CertificateBuilder()
    securesign = securesign.issuer_name(name)
    securesign = securesign.subject_name(name)
    securesign = securesign.public_key(cert_pub_key)
    securesign = securesign.serial_number(x509.random_serial_number())
    securesign = securesign.not_valid_before(now)
    securesign = securesign.not_valid_after(now + datetime.timedelta(days=365))

    # cert is the certificate from the bank
    cert = securesign.sign(cert_priv_key, hashes.SHA256())

    # DH parameters are shared with the atm through the auth file.
    # they're generated once here. bank_handshake makes a fresh key from
    # them for every connection.
    params = dh.generate_parameters(2, 2048)

    # the bank keeps all three in memory. only cert and params go in the auth file
    secret = os.urandom(32)
    return cert_priv_key, cert, params, secret
def auth_file_bytes(cert, params,secret):
    return json.dumps({
        "cert": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "params": params.parameter_bytes(
            serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3).decode(),
        "secret": secret.hex(),
    }).encode()


def parse_auth_file(data: bytes):
    obj = json.loads(data)                         # any failure here means "invalid auth file"
    cert = x509.load_pem_x509_certificate(obj["cert"].encode())
    params = serialization.load_pem_parameters(obj["params"].encode())
    if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey):
        raise ValueError("wrong key type")
    if not isinstance(params, dh.DHParameters):
        raise ValueError("wrong params type")
    secret = bytes.fromhex(obj["secret"])
    if len(secret) != 32:
        raise ValueError("wrong secret length")
    return cert, params, secret
def send_msg(sock, data: bytes):
    sock.sendall(len(data).to_bytes(4, "big") + data)

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf

def recv_msg(sock, max_len=65536):
    n = int.from_bytes(recv_exact(sock, 4), "big")
    if n > max_len:
        raise ValueError("message too large")
    return recv_exact(sock, n)

# TODO: derive TWO keys, not one. Use length=64, then split it:
#       atm_to_bank = okm[:32], bank_to_atm = okm[32:], and return both.
#       With a single shared key, a man in the middle can reflect a message
#       back at its sender and it will decrypt fine. Both handshakes will
#       then return the pair instead of one key. [DONE]
def derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes):
    joint_key =  HKDF(algorithm=hashes.SHA256(), length=64, salt=secret,
                info=b"atm-bank session" + bank_pub_bytes + atm_pub_bytes).derive(shared)
    atm_to_bank = joint_key[32:]
    bank_to_atm = joint_key[:32]
    return atm_to_bank, bank_to_atm

def bank_handshake(sock, cert_priv_key, params, secret):
    bank_priv = params.generate_private_key()
    bank_pub_bytes = bank_priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    send_msg(sock, bank_pub_bytes)
    send_msg(sock, cert_priv_key.sign(bank_pub_bytes, ec.ECDSA(hashes.SHA256())))
    atm_pub_bytes = recv_msg(sock)
    atm_pub = serialization.load_der_public_key(atm_pub_bytes)
    shared = bank_priv.exchange(atm_pub)
    return derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes)

def atm_handshake(sock, cert, params, secret):
    bank_pub_bytes = recv_msg(sock)
    signature = recv_msg(sock)
    cert.public_key().verify(signature, bank_pub_bytes, ec.ECDSA(hashes.SHA256()))
    bank_pub = serialization.load_der_public_key(bank_pub_bytes)
    atm_priv = params.generate_private_key()
    atm_pub_bytes = atm_priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    send_msg(sock, atm_pub_bytes)
    shared = atm_priv.exchange(bank_pub)
    return derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes)
# TODO: seal(session_key, counter, plaintext) / open_(...) helpers. [DONE?]
#       We can use ChaCha20Poly1305 or AESGCM from cryptography.hazmat.primitives.ciphers.aead.
#       Things to decide:
#         - nonce: use a per-direction counter (ATM->bank and bank->ATM must
#           not share a counter, or use different keys per direction)
#         - every failure (bad tag, wrong length) should raise so callers
#           treat it as a protocol error
#assuming that plaintext is already bytes???
def seal(session_key, counter, plaintext):
    try:
        sealer = AESGCM(session_key)
        sealed = sealer.encrypt(counter, plaintext, None)
        counter += 1
        return sealed
    except OverflowError:
        sys.exit(63)

def unseal(session_key, counter, ciphertext):
    try:
        unsealer = AESGSM(session_key)
        unsealed = unsealer.decrypt(counter, ciphertext, None)
        return unsealed
    #if they try to decrypt somethign that doesn't work, sysexit with code 63? this is a protocol error question
    except cryptography.exceptions.InvalidTag:
        sys.exit(63)
# TODO: message format (JSON?) for requests and replies. Think about which
#       fields the bank needs: account, mode, amount IN INTEGER CENTS, card secret.
