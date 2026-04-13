from flask import Flask, render_template, request, jsonify, send_file, session, redirect
import os
import sqlite3

from database import init_db
from crypto.aes_utils import generate_aes_key, aes_encrypt, aes_decrypt
from crypto.hash_utils import compute_sha256_hex
from crypto.ecc_keys import generate_key_pair, load_private_key, load_public_key
from crypto.ecdsa_utils import sign_hash, weak_sign_hash, verify_signature
from detection.nonce_detector import detect_repeated_r
from detection.key_recovery import recover_private_key


app = Flask(__name__)
app.secret_key = "secret123"

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

init_db()

try:
    load_private_key()
except:
    generate_key_pair()

current_mode = "secure"


# login
@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if not username or not password:
            return render_template("login.html", error="Username and password are required")

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute("SELECT password FROM users WHERE username = ?", (username,))
        user = c.fetchone()

        if user is None:
            # Register new user
            c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
            conn.commit()
            conn.close()
            session["user"] = username
            return redirect("/home")

        conn.close()

        if user[0] != password:
            return render_template("login.html", error="Incorrect password")

        session["user"] = username
        return redirect("/home")

    return render_template("login.html", error=None)


#home
@app.route("/home")
def home():

    if "user" not in session:
        return redirect("/")

    return render_template("index.html", user=session["user"], mode=current_mode)


# upload
@app.route("/upload", methods=["POST"])
def upload_file():

    if "user" not in session:
        return jsonify({"message": "Not logged in"}), 401

    file = request.files.get("file")
    receiver = request.form.get("receiver")
    sender = session["user"]

    if not file or not receiver:
        return jsonify({"message": "Missing file or receiver"}), 400

    file_data = file.read()

    # Hash
    file_hash = compute_sha256_hex(file_data)

    # Sign
    private_key = load_private_key()

    if current_mode == "weak":
        signature, r_value = weak_sign_hash(bytes.fromhex(file_hash), private_key)
    else:
        signature, r_value = sign_hash(bytes.fromhex(file_hash), private_key)

    # Encrypt
    aes_key = generate_aes_key()
    aes_key_hex = aes_key.hex()   

    encrypted_data = aes_encrypt(file_data, aes_key)

    encrypted_path = os.path.join(UPLOAD_FOLDER, file.filename + ".enc")

    with open(encrypted_path, "wb") as f:
        f.write(encrypted_data)

    # Store in DB
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
    INSERT INTO files (filename, sender, receiver, file_hash, aes_key, signature, r_value, sign_mode)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
""", (file.filename, sender, receiver, file_hash, aes_key, signature, r_value, current_mode))
    
    conn.commit()
    conn.close()

    return jsonify({"message": "File sent successfully"})


# inbox
@app.route("/inbox")
def inbox():

    if "user" not in session:
        return redirect("/")

    user = session["user"]

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT id, filename, sender FROM files WHERE receiver=?", (user,))
    files = c.fetchall()

    conn.close()

    return render_template("inbox.html", files=files, user=user)


# verify
@app.route("/verify/<int:file_id>")
def verify(file_id):

    if "user" not in session:
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
        SELECT filename, file_hash, signature
        FROM files WHERE id=?
    """, (file_id,))

    row = c.fetchone()
    conn.close()

    if not row:
        return "File not found", 404

    filename, file_hash, signature = row

    public_key = load_public_key()

    valid = verify_signature(bytes.fromhex(file_hash), signature, public_key)

    return render_template(
        "verify.html",
        filename=filename,
        valid=valid,
        file_id=file_id
    )


# download
@app.route("/download-file/<int:file_id>")
def download_file(file_id):

    if "user" not in session:
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT filename, aes_key FROM files WHERE id=?", (file_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return "File not found", 404

    filename, aes_key_hex = row
    aes_key = bytes.fromhex(aes_key_hex)   

    encrypted_path = os.path.join(UPLOAD_FOLDER, filename + ".enc")

    with open(encrypted_path, "rb") as f:
        encrypted_data = f.read()

    decrypted_data = aes_decrypt(encrypted_data, aes_key)

    temp_path = os.path.join(UPLOAD_FOLDER, "dec_" + filename)

    with open(temp_path, "wb") as f:
        f.write(decrypted_data)

    return send_file(temp_path, as_attachment=True)


@app.route("/detect")
def detect_nonce():

    if current_mode == "secure":
        return jsonify({"message": "No weak nonce detected"})

    results = detect_repeated_r()

    if not results:
        return jsonify({"message": "No weak nonce detected"})

    return jsonify({"message": "Weak nonce detected", "details": results})

#mode
@app.route("/toggle")
def toggle():
    global current_mode
    current_mode = "weak" if current_mode == "secure" else "secure"
    return "", 204

# @app.route("/recover")
# def recover_key():
#     results = recover_private_key()

#     if not results:
#         return jsonify({"message": "No reused nonces found — cannot recover key"})

#     return jsonify({"message": "Private key recovered!", "results": results})

#recover
@app.route("/recover")
def recover_key():

    if current_mode == "secure":
        return jsonify({"message": "No reused nonces found "})

    results = recover_private_key()

    if not results:
        return jsonify({"message": "No reused nonces found "})

    return jsonify({"message": "Private key recovered!", "results": results})

#logout
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True)