import sqlite3


def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        sender TEXT,
        receiver TEXT,
        file_hash TEXT,
        aes_key BLOB,
        signature BLOB,
        r_value TEXT,
        sign_mode TEXT DEFAULT 'secure'
    )
    """)

    
    try:
        c.execute("ALTER TABLE files ADD COLUMN sign_mode TEXT DEFAULT 'secure'")
    except:
        pass

    try:
        c.execute("ALTER TABLE users ADD COLUMN password TEXT")
    except:
        pass

    conn.commit()
    conn.close()