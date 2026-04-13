from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import os


KEY_FOLDER = "keys"
PRIVATE_KEY_FILE = os.path.join(KEY_FOLDER, "private_key.pem")
PUBLIC_KEY_FILE = os.path.join(KEY_FOLDER, "public_key.pem")


def generate_key_pair():
    """
    Generate ECC key pair and save to disk.
    """

    os.makedirs(KEY_FOLDER, exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    return private_key, public_key


def load_private_key():
    """
    Load ECC private key.
    If it doesn't exist, generate a new pair.
    """

    if not os.path.exists(PRIVATE_KEY_FILE):
        generate_key_pair()

    with open(PRIVATE_KEY_FILE, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    return private_key


def load_public_key():
    """
    Load ECC public key.
    If it doesn't exist, generate a new pair.
    """

    if not os.path.exists(PUBLIC_KEY_FILE):
        generate_key_pair()

    with open(PUBLIC_KEY_FILE, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    return public_key