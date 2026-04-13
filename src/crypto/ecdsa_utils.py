from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

_last_r_value = None


def sign_hash(hash_bytes, private_key):
    """
    Secure ECDSA signing.
    """

    signature = private_key.sign(
        hash_bytes,
        ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    )

    r, s = decode_dss_signature(signature)

    return signature, str(r)


def weak_sign_hash(hash_bytes, private_key):
    

    global _last_r_value

    signature = private_key.sign(
        hash_bytes,
        ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    )

    r, s = decode_dss_signature(signature)

    if _last_r_value is None:
        _last_r_value = r
    else:
        r = _last_r_value

    return signature, str(r)


def verify_signature(hash_bytes, signature, public_key):
    """
    Verify ECDSA signature.
    """

    try:
        public_key.verify(
            signature,
            hash_bytes,
            ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
        return True
    except Exception:
        return False


def extract_r(signature):
    """
    Extract r value from signature.
    """

    r, s = decode_dss_signature(signature)

    return str(r)