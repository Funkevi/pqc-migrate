"""Example Python module using quantum-vulnerable cryptography."""
import ssl

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x25519
from Crypto.PublicKey import RSA as PyCryptoRSA  # noqa
from nacl.public import PrivateKey  # EXPECT: py-x25519

# rsa.generate_private_key(...) mentioned in a comment must not match.


def make_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT: py-rsa-keygen
    ct = key.public_key().encrypt(b"x", padding.OAEP(  # EXPECT: py-rsa-encryption
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    sig = key.sign(b"x", padding.PSS(  # EXPECT: py-rsa-signature
        mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    eck = ec.generate_private_key(ec.SECP256R1())  # EXPECT: py-ec-keygen
    shared = eck.exchange(ec.ECDH(), eck.public_key())  # EXPECT: py-ecdh
    xk = x25519.X25519PrivateKey.generate()  # EXPECT: py-x25519
    return ct, sig, shared, xk


def token(payload, key):
    return jwt.encode(payload, key, algorithm="RS256")  # EXPECT: jwt-classical-alg


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # EXPECT: py-ssl-tls12-cap
    return ctx
