from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def encrypt_aes_key(aes_key, receiver_public_key):
    """
    Encrypt AES session key using ECC (ECDH + AES-GCM).
    """

    # Generate ephemeral key pair
    ephemeral_private_key = ec.generate_private_key(ec.SECP256R1())
    ephemeral_public_key = ephemeral_private_key.public_key()

    # Serialize ephemeral public key for storage/transfer
    ephemeral_public_bytes = ephemeral_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Derive shared secret
    shared_secret = ephemeral_private_key.exchange(ec.ECDH(), receiver_public_key)

    # Derive symmetric key
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ecc-key-encryption",
    ).derive(shared_secret)

    aesgcm = AESGCM(derived_key)

    nonce = os.urandom(12)

    encrypted_key = aesgcm.encrypt(nonce, aes_key, None)

    return {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "ephemeral_public_key": ephemeral_public_bytes
    }


def decrypt_aes_key(encrypted_data, receiver_private_key):
    """
    Decrypt AES session key using ECC private key.
    """

    encrypted_key = encrypted_data["encrypted_key"]
    nonce = encrypted_data["nonce"]

    ephemeral_public_key = serialization.load_pem_public_key(
        encrypted_data["ephemeral_public_key"]
    )

    shared_secret = receiver_private_key.exchange(ec.ECDH(), ephemeral_public_key)

    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ecc-key-encryption",
    ).derive(shared_secret)

    aesgcm = AESGCM(derived_key)

    aes_key = aesgcm.decrypt(nonce, encrypted_key, None)

    return aes_key