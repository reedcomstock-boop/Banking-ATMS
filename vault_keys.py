
import sys
import os
import socket
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#an auth file contains a certificate proving that the server
#is chill like that
#and also the server's public key
#i'm not sure how we want 2 organize that so this is kinda rough but...
def main ():
    #ok now we need to make and sign our own certificate
    #this seems problematic but like, we wanna do TLS so we need a certificate, and at the very least we can assume that any faked
    #auth file doesn't have a certificate value
    #this is not secure in general but
    #:shrug:

    dh_cert_params = dh.generate_parameters(2, 2048)
    cert_priv_key = dh_cert_params.generate_private_key()
    cert_pub_key = cert_priv_key.public_key()

    #certificatebuilders are used to sign things
    securesign = x509.CertificateBuilder()
    securesign = securesign.issuer_name(x509.Name(x509.NameAttribute(NameOID.COMMON_NAME, 'bank')))
    securesign = securesign.subject_name(x509.Name(x509.NameAttribute(NameOID.COMMON_NAME, 'bank')))
    securesign = securesign.public_key(cert_pub)
    #do you think we need time expiry things? it's easy to add in if you want
    #cert is the certificate from the bank
    cert = securesign.sign(cert_priv_key, SHA256)


    #now this is for the interaction with the atm
    atm_parameters = dh.generate_parameters(2, 2048)
    #this is the key that the bank will offer up for DH key exchange
    bank_priv_key = atm_parameters.generate_private_key()
    bank_pub_key = bank_priv_key.public_key()
    return cert + atm_parameters + bank_pub_key
    #we need to pass along to the atm: cert, atm_parameters,bank_pub_key
