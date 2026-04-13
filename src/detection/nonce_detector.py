import sqlite3


def detect_repeated_r():
    """
    Detect repeated r values in the database.
    Repeated r indicates possible nonce reuse in ECDSA signatures.
    Only scans files signed in weak mode — secure mode files always
    have unique nonces and should never appear in detection results.
    """

    with sqlite3.connect("database.db") as conn:
        c = conn.cursor()

        c.execute("""
            SELECT r_value, COUNT(*)
            FROM files
            WHERE r_value IS NOT NULL
            AND sign_mode = 'weak'
            GROUP BY r_value
            HAVING COUNT(*) > 1
        """)

        rows = c.fetchall()

    repeated_r = []

    for r_value, count in rows:
        repeated_r.append({
            "r_value": r_value,
            "occurrences": count
        })

    return repeated_r