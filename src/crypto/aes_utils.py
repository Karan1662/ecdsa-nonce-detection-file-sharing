import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def generate_aes_key():
    """
    Generate a random 256-bit AES key.
    """
    return secrets.token_bytes(32)  # 32 bytes = AES-256


def aes_encrypt(data: bytes, key: bytes) -> bytes:
    """
    Encrypt data using AES-256-CBC.

    Returns:
        iv + ciphertext
    """

    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes (AES-256).")

    iv = secrets.token_bytes(16)

    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return iv + ciphertext


def aes_decrypt(encrypted_data: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-CBC encrypted data.
    """

    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes (AES-256).")

    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()

    return data