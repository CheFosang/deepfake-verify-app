import os
import sqlite3
import uuid
import hashlib
import secrets
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory, abort, make_response
from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash

# -----------------------------
# BASIC CONFIGURATION
# -----------------------------

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted")
INSTANCE_FOLDER = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_FOLDER, "records.db")

ALLOWED_EXTENSIONS = {
    "mp3", "wav", "mp4", "mov", "m4a", "aac", "avi", "mkv", "webm"
}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(INSTANCE_FOLDER, exist_ok=True)

app = Flask(__name__, instance_relative_config=True)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to continue."
login_manager.login_message_category = "warning"

@app.context_processor
def inject_user():
    return dict(current_user=current_user)

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50MB
app.secret_key = "temporary_secret_key_for_demo"

# -----------------------------
# HELPER FUNCTIONS
# -----------------------------

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def sha256_of_file(filepath):
    hash_obj = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            hash_obj.update(chunk)
    return hash_obj.hexdigest()


def hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def log_action(record_id: str, action: str, details: str = ""):
    conn = get_db()
    conn.execute("""
        INSERT INTO audit_log (record_id, action, details, created_at)
        VALUES (?, ?, ?, ?)
    """, (record_id, action, details, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS media_records (
            id TEXT PRIMARY KEY,
            original_filename TEXT,
            stored_hash TEXT,
            encrypted_filename TEXT,
            nonce TEXT,
            uploaded_at TEXT,
            verification_code_hash TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT,
            action TEXT,
            details TEXT,
            created_at TEXT
        )
    """)

    # ✅ L2: Users table (for login)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL
        )
    """)

    # Migration: if old DB exists without verification_code_hash, add it
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(media_records)").fetchall()]
    if "verification_code_hash" not in cols:
        conn.execute("ALTER TABLE media_records ADD COLUMN verification_code_hash TEXT")

    # ✅ Create default admin if no users exist
    existing_user = conn.execute("SELECT id FROM users LIMIT 1").fetchone()
    if existing_user is None:
        from werkzeug.security import generate_password_hash
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            ("admin", generate_password_hash("admin123"), "admin", datetime.utcnow().isoformat())
        )

    conn.commit()
    conn.close()




def load_or_create_key():
    key_path = os.path.join(INSTANCE_FOLDER, "aes_key.bin")
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            return f.read()

    key = AESGCM.generate_key(bit_length=256)
    with open(key_path, "wb") as f:
        f.write(key)
    return key


AES_KEY = load_or_create_key()
init_db()
class User(UserMixin):
    def __init__(self, id, username, role):
        self.id = str(id)
        self.username = username
        self.role = role

@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    row = conn.execute(
        "SELECT id, username, role FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    conn.close()

    if row:
        return User(row["id"], row["username"], row["role"])
    return None
   
# -----------------------------
# ROUTES
# -----------------------------


@app.route("/")
def index():
    return render_template("index.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        conn = get_db()
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if row and check_password_hash(row["password_hash"], password):
            user = User(row["id"], row["username"], row["role"])
            login_user(user)
            flash("Welcome back!")

            next_page = request.args.get("next")
            return redirect(next_page or url_for("dashboard"))

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return render_template("login.html")
@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out.")
    return redirect(url_for("login"))
    
@app.route("/dashboard")

@login_required
def dashboard():
    conn = get_db()

    total_records = conn.execute("SELECT COUNT(*) AS c FROM media_records").fetchone()["c"]

    total_verifies = conn.execute(
        "SELECT COUNT(*) AS c FROM audit_log WHERE action = 'VERIFY'"
    ).fetchone()["c"]

    tampered_count = conn.execute(
        "SELECT COUNT(*) AS c FROM audit_log WHERE action='VERIFY' AND details LIKE '%tampered%'"
    ).fetchone()["c"]

    recent = conn.execute("""
        SELECT record_id, action, details, created_at
        FROM audit_log
        ORDER BY created_at DESC
        LIMIT 10
    """).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        total_records=total_records,
        total_verifies=total_verifies,
        tampered_count=tampered_count,
        recent=recent
    )
@app.route("/settings", methods=["GET", "POST"])

@login_required
def settings():
    if getattr(current_user, "role", "") != "admin":
        abort(403)

    if request.method == "POST":
        old_pw = request.form.get("old_password", "").strip()
        new_pw = request.form.get("new_password", "").strip()
        confirm_pw = request.form.get("confirm_password", "").strip()

        if not old_pw or not new_pw or not confirm_pw:
            flash("All fields are required.")
            return redirect(url_for("settings"))

        if new_pw != confirm_pw:
            flash("New passwords do not match.")
            return redirect(url_for("settings"))

        if len(new_pw) < 6:
            flash("New password must be at least 6 characters.")
            return redirect(url_for("settings"))

        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()

        if not row or not check_password_hash(row["password_hash"], old_pw):
            conn.close()
            flash("Old password is incorrect.")
            return redirect(url_for("settings"))

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_pw), current_user.id)
        )
        conn.commit()
        conn.close()

        flash("Password changed successfully.")
        return redirect(url_for("settings"))

    return render_template("settings.html")   
@app.route("/report/<record_id>")

@login_required
def report(record_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM media_records WHERE id = ?",
        (record_id,)
    ).fetchone()
    logs = conn.execute("""
        SELECT action, details, created_at
        FROM audit_log
        WHERE record_id = ?
        ORDER BY created_at DESC
    """, (record_id,)).fetchall()
    conn.close()

    latest_status = "unknown"
    for l in logs:
        if l["action"] == "VERIFY":
            d = (l["details"] or "").lower()
            if "authentic" in d:
                latest_status = "authentic"
                break
            if "tampered" in d:
                latest_status = "tampered"
                break

    return render_template(
        "report.html",
        row=row,
        logs=logs,
        latest_status=latest_status
    )
  
@app.route("/records")

@login_required
def records():
    q = request.args.get("q", "").strip()
    conn = get_db()

    if q:
        rows = conn.execute("""
            SELECT id, original_filename, uploaded_at
            FROM media_records
            WHERE id LIKE ? OR original_filename LIKE ?
            ORDER BY uploaded_at DESC
        """, (f"%{q}%", f"%{q}%")).fetchall()
    else:
        rows = conn.execute("""
            SELECT id, original_filename, uploaded_at
            FROM media_records
            ORDER BY uploaded_at DESC
        """).fetchall()

    conn.close()
    return render_template("records.html", rows=rows, q=q)


@app.route("/upload", methods=["POST"])

@login_required
def upload():
    if "file" not in request.files:
        flash("No file uploaded")
        return redirect(url_for("index"))

    file = request.files["file"]

    if file.filename == "":
        flash("No file selected")
        return redirect(url_for("index"))

    if not allowed_file(file.filename):
        flash("Unsupported file type")
        return redirect(url_for("index"))

    filename = secure_filename(file.filename)
    record_id = str(uuid.uuid4())

    # Save temporarily
    temp_path = os.path.join(UPLOAD_FOLDER, record_id + "_" + filename)
    file.save(temp_path)

    # Integrity hash
    file_hash = sha256_of_file(temp_path)

    # Generate 6-digit verification code + store only its hash
    verification_code = f"{secrets.randbelow(1000000):06d}"
    verification_code_h = hash_code(verification_code)

    # Encrypt file
    aes = AESGCM(AES_KEY)
    nonce = os.urandom(12)

    with open(temp_path, "rb") as f:
        plaintext = f.read()

    ciphertext = aes.encrypt(nonce, plaintext, None)

    encrypted_name = record_id + ".enc"
    encrypted_path = os.path.join(ENCRYPTED_FOLDER, encrypted_name)

    with open(encrypted_path, "wb") as f:
        f.write(ciphertext)

    # Remove plaintext
    os.remove(temp_path)

    # Store record
    conn = get_db()
    conn.execute(
        """
        INSERT INTO media_records
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            filename,
            file_hash,
            encrypted_name,
            nonce.hex(),
            datetime.utcnow().isoformat(),
            verification_code_h
        )
    )
    conn.commit()
    conn.close()

    log_action(record_id, "UPLOAD", f"Stored encrypted media: {filename}")

    return render_template(
        "result.html",
        mode="upload",
        record_id=record_id,
        filename=filename,
        file_hash=file_hash,
        verification_code=verification_code
    )

@app.route("/verify")

@login_required
def verify_page():
    return render_template("verify.html")


@app.route("/verify", methods=["POST"])

@login_required
def verify():
    record_id = request.form.get("record_id")
    file = request.files.get("file")

    if not record_id or not file:
        flash("Missing record ID or file")
        return redirect(url_for("verify_page"))

    conn = get_db()
    record = conn.execute(
        "SELECT * FROM media_records WHERE id = ?",
        (record_id,)
    ).fetchone()
    conn.close()

    if record is None:
        return render_template(
            "result.html",
            mode="verify",
            status="unknown",
            record_id=record_id
        )

    temp_path = os.path.join(UPLOAD_FOLDER, "verify_" + secure_filename(file.filename))
    file.save(temp_path)

    computed_hash = sha256_of_file(temp_path)
    os.remove(temp_path)

    if computed_hash == record["stored_hash"]:
        status = "authentic"
    else:
        status = "tampered"

    log_action(record_id, "VERIFY", f"Status={status}")

    return render_template(
        "result.html",
        mode="verify",
        status=status,
        record_id=record_id,
        stored_hash=record["stored_hash"],
        computed_hash=computed_hash
    )

@app.route("/download/encrypted/<record_id>")

@login_required
def download_encrypted(record_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM media_records WHERE id = ?", (record_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)

    log_action(record_id, "DOWNLOAD_ENCRYPTED", row["encrypted_filename"])
    return send_from_directory(ENCRYPTED_FOLDER, row["encrypted_filename"], as_attachment=True)


@app.route("/records/<record_id>")

@login_required
def record_details(record_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM media_records WHERE id = ?", (record_id,)).fetchone()
    logs = conn.execute("""
        SELECT action, details, created_at
        FROM audit_log
        WHERE record_id = ?
        ORDER BY created_at DESC
        LIMIT 20
    """, (record_id,)).fetchall()
    conn.close()

    if row is None:
        return render_template("record_details.html", row=None, logs=[])

    return render_template("record_details.html", row=row, logs=logs)
@app.route("/download/decrypted/<record_id>", methods=["POST"])

@login_required
def download_decrypted(record_id):
    code = request.form.get("code", "").strip()
    if not code:
        flash("Verification code is required.")
        return redirect(url_for("record_details", record_id=record_id))

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM media_records WHERE id = ?",
        (record_id,)
    ).fetchone()
    conn.close()

    if row is None:
        flash("Record not found.")
        return redirect(url_for("records"))

    if hash_code(code) != (row["verification_code_hash"] or ""):
        log_action(record_id, "DECRYPT_DENIED", "Wrong verification code")
        flash("Wrong verification code.")
        return redirect(url_for("record_details", record_id=record_id))

    enc_path = os.path.join(ENCRYPTED_FOLDER, row["encrypted_filename"])
    if not os.path.exists(enc_path):
        flash("Encrypted file missing on server.")
        return redirect(url_for("record_details", record_id=record_id))

    aes = AESGCM(AES_KEY)
    nonce = bytes.fromhex(row["nonce"])

    with open(enc_path, "rb") as f:
        ciphertext = f.read()

    plaintext = aes.decrypt(nonce, ciphertext, None)

    log_action(record_id, "DOWNLOAD_DECRYPTED", row["original_filename"])

    response = make_response(plaintext)
    response.headers["Content-Type"] = "application/octet-stream"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="{row["original_filename"]}"'
    )
    return response


if __name__ == "__main__":
    app.run(debug=True)



