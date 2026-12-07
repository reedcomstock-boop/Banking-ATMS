import sys
import os
import socket
import json
import datetime
from messages import encode, decode
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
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

    # random value that proves "I was given the auth file". it never goes over the
    # network; it's mixed into the session key (see derive_session_key).
    secret = os.urandom(32)

    # the bank keeps cert_priv_key in memory only. the auth file gets the cert and the secret.
    return cert_priv_key, cert, secret
def auth_file_bytes(cert, secret):
    return json.dumps({
        "cert": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "secret": secret.hex(),
    }).encode()


def parse_auth_file(data: bytes):
    obj = json.loads(data)                         # any failure here means "invalid auth file"
    cert = x509.load_pem_x509_certificate(obj["cert"].encode())
    if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey):
        raise ValueError("wrong key type")
    secret = bytes.fromhex(obj["secret"])
    if len(secret) != 32:
        raise ValueError("wrong secret length")
    return cert, secret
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

def derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes):
    joint_key =  HKDF(algorithm=hashes.SHA256(), length=64, salt=secret,
                info=b"atm-bank session" + bank_pub_bytes + atm_pub_bytes).derive(shared)
    atm_to_bank = joint_key[32:]
    bank_to_atm = joint_key[:32]
    return atm_to_bank, bank_to_atm

def _raw_pub(priv):
    # an X25519 public key is exactly 32 bytes
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def bank_handshake(sock, cert_priv_key, secret):
    bank_priv = X25519PrivateKey.generate()        # fresh key for every connection
    bank_pub_bytes = _raw_pub(bank_priv)
    send_msg(sock, bank_pub_bytes)
    send_msg(sock, cert_priv_key.sign(bank_pub_bytes, ec.ECDSA(hashes.SHA256())))
    atm_pub_bytes = recv_msg(sock)
    atm_pub = X25519PublicKey.from_public_bytes(atm_pub_bytes)   # ValueError unless exactly 32 bytes
    shared = bank_priv.exchange(atm_pub)           # ValueError for a low-order (all-zero) result
    return derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes)

def atm_handshake(sock, cert, secret):
    bank_pub_bytes = recv_msg(sock)
    signature = recv_msg(sock)
    cert.public_key().verify(signature, bank_pub_bytes, ec.ECDSA(hashes.SHA256()))
    bank_pub = X25519PublicKey.from_public_bytes(bank_pub_bytes)
    atm_priv = X25519PrivateKey.generate()
    atm_pub_bytes = _raw_pub(atm_priv)
    send_msg(sock, atm_pub_bytes)
    shared = atm_priv.exchange(bank_pub)
    return derive_session_key(shared, secret, bank_pub_bytes, atm_pub_bytes)


# seal/unseal RAISE on any problem. never sys.exit() in here: SystemExit
# isn't an Exception, so inside the bank it would kill the whole server.
def _nonce(counter):
    return counter.to_bytes(12, "big")      # AESGCM wants exactly 12 bytes, not an int

def seal(key, counter, plaintext):
    return AESGCM(key).encrypt(_nonce(counter), plaintext, None)

def unseal(key, counter, ciphertext):
    return AESGCM(key).decrypt(_nonce(counter), ciphertext, None)   # raises InvalidTag

# one request + one reply per connection and each direction has its own key,
# so counter 0 is safe for both. (2+ messages in one direction on one connection? then the caller must add 1 each time.)
def send_obj(sock, key, counter, obj):
    send_msg(sock, seal(key, counter, encode(obj)))

def recv_obj(sock, key, counter):
    return decode(unseal(key, counter, recv_msg(sock)))