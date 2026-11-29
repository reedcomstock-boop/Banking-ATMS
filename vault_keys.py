
import sys
import os
import socket
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.x509.oid import NameOID                               
from cryptography.hazmat.primitives import hashes, serialization         
from cryptography.hazmat.primitives.asymmetric import dh, ec             # ec for the signing key
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#an auth file contains a certificate proving that the server
#is chill like that
#and also the server's public key
#i'm not sure how we want 2 organize that so this is kinda rough but...
def main ():
    # DH keys can't sign anything or go in a certificate, because DH is
    # only for key agreement. The cert needs its own signing key, so I used EC.
    cert_priv_key = ec.generate_private_key(ec.SECP256R1())
    cert_pub_key = cert_priv_key.public_key()
    #x509.Name wants a LIST of attributes
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'bank')])

    now = datetime.datetime.now(datetime.timezone.utc)
    securesign = x509.CertificateBuilder()
    securesign = securesign.issuer_name(name)
    securesign = securesign.subject_name(name)
    securesign = securesign.public_key(cert_pub_key)                    
    securesign = securesign.serial_number(x509.random_serial_number())   
    securesign = securesign.not_valid_before(now)                        
    securesign = securesign.not_valid_after(now + datetime.timedelta(days=365)) 
    cert = securesign.sign(cert_priv_key, hashes.SHA256())               #an instance, hashes.SHA256()


    #this is a little more secure in general but
    #:shrug:
    # now this is for the interaction with the atm
    atm_parameters = dh.generate_parameters(2, 2048)
    bank_priv_key = atm_parameters.generate_private_key()
    bank_pub_key = bank_priv_key.public_key()
    # sign the DH public key. Without this a man in the middle can swap in
    # their own key and the atm has no way to tell. The atm checks this signature
    # using the public key from the cert in its auth file.
    bank_pub_bytes = bank_pub_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    signature = cert_priv_key.sign(bank_pub_bytes, ec.ECDSA(hashes.SHA256()))

    # you can't + objects together. Serialize each one to bytes first.
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    param_bytes = atm_parameters.parameter_bytes(
        serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3)

    # to the atm (via the auth file): cert_bytes, param_bytes, bank_pub_bytes, signature
    # the bank keeps cert_priv_key and bank_priv_key private
    return cert_bytes, param_bytes, bank_pub_bytes, signature, cert_priv_key, bank_priv_key