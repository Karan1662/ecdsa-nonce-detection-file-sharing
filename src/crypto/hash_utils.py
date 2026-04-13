import hashlib


def compute_sha256(data: bytes) -> bytes:
    """
    Compute SHA-256 hash of given data.

    Args:
        data (bytes): Input data

    Returns:
        bytes: 32-byte SHA256 hash
    """

    sha256 = hashlib.sha256()
    sha256.update(data)
    return sha256.digest()


def compute_sha256_hex(data: bytes) -> str:
    """
    Compute SHA-256 hash and return hexadecimal string.

    Args:
        data (bytes): Input data

    Returns:
        str: SHA256 hash in hex format
    """

    return compute_sha256(data).hex()