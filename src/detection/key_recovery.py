import sqlite3


def recover_private_key():
    """
    Recover ECDSA private key from reused nonces (weak mode only).
    When two signatures share the same r value, the nonce k was reused,
    and the private key can be mathematically recovered.

    Math:
        k = (h1 - h2) * inverse(s1 - s2) mod n
        d = (s1 * k - h1) * inverse(r) mod n
    """

    # SECP256R1 curve order
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

    with sqlite3.connect("database.db") as conn:
        c = conn.cursor()

        
        c.execute("""
            SELECT r_value FROM files
            WHERE r_value IS NOT NULL
            AND sign_mode = 'weak'
            GROUP BY r_value
            HAVING COUNT(*) > 1
        """)
        repeated_rs = c.fetchall()

    if not repeated_rs:
        return None

    results = []

    for (r_value,) in repeated_rs:
        with sqlite3.connect("database.db") as conn:
            c = conn.cursor()
            c.execute("""
                SELECT file_hash, signature, r_value
                FROM files
                WHERE r_value = ?
                AND sign_mode = 'weak'
                LIMIT 2
            """, (r_value,))
            rows = c.fetchall()

        if len(rows) < 2:
            continue

        try:
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

            hash1_hex, sig1_bytes, r_str = rows[0]
            hash2_hex, sig2_bytes, _     = rows[1]

            r1, s1 = decode_dss_signature(sig1_bytes)
            r2, s2 = decode_dss_signature(sig2_bytes)

            h1 = int(hash1_hex, 16)
            h2 = int(hash2_hex, 16)
            r  = int(r_str)

            # Recover nonce k
            k = (h1 - h2) * pow(s1 - s2, -1, n) % n

            # Recover private key d
            d = (s1 * k - h1) * pow(r, -1, n) % n

            results.append({
                "r_value": r_str,
                "recovered_private_key": hex(d),
                "recovered_nonce_k": hex(k),
            })

        except Exception as e:
            results.append({
                "r_value": r_value,
                "error": str(e)
            })

    return results if results else None