from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hashlib
import hmac
import os

def generate_key(size:int):
    return os.urandom(size)

def aes_encrypt(key: bytes, plaintext: bytes, associated_data: bytes = None):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext

def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes = None):
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)
    return plaintext

def hash_sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def mac(key: bytes, data:bytes) -> bytes:
    return hmac.new(key,data,hashlib.sha256).digest()

def verify_mac(key: bytes, tag: bytes, expected_data: bytes) -> bytes:
    computed_tag = hmac.new(key, expected_data, hashlib.sha256).digest()
    return hmac.compare_digest(computed_tag, tag)