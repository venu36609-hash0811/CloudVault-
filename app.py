import os
import re
import sqlite3
import uuid
import hashlib
import tempfile
import logging

from dotenv import load_dotenv
from datetime import timedelta

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, send_file, session, jsonify
)

from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)

# Load .env before importing cloudvault so AWS/BUCKET env vars are available
load_dotenv()

from cloudvault import s3, BUCKET_NAME


# ---------------- APPLICATION CONFIGURATION ----------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

app = Flask(__name__)
@app.errorhandler(500)
def handle_internal_error(error):
    original = getattr(error, "original_exception", None)

    if original:
        app.logger.error(
            "CLOUDVAULT ERROR",
            exc_info=(
                type(original),
                original,
                original.__traceback__
            )
        )
    else:
        app.logger.exception("CLOUDVAULT HTTP 500: %s", error)

    return "Internal Server Error", 500

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY environment variable is missing!")

app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_NAME"] = "cloudvault_session"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False

# Enable this when deploying with HTTPS:
# app.config["SESSION_COOKIE_SECURE"] = True

CSRFProtect(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.environ.get(
    "DATABASE_PATH",
    os.path.join(BASE_DIR, "cloudvault_users.db")
)

USER_QUOTA_BYTES = 1 * 1024 * 1024 * 1024

# Presigned sharing URL expiry: 6 hours
SHARE_EXPIRY_SECONDS = 6 * 60 * 60

ALLOWED_EXTENSIONS = {
    "pdf", "png", "jpg", "jpeg",
    "txt", "docx", "xlsx", "csv"
}

FILE_ICONS = {
    "pdf": "📕",
    "png": "🖼️",
    "jpg": "🖼️",
    "jpeg": "🖼️",
    "txt": "📄",
    "docx": "📝",
    "xlsx": "📊",
    "csv": "📊"
}


# ---------------- FILE VALIDATION ----------------

def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# ---------------- SHA-256 CHECKSUM ----------------

def calculate_sha256(stream):

    digest = hashlib.sha256()

    stream.seek(0)

    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)

    stream.seek(0)

    return digest.hexdigest()


# ---------------- DATABASE ----------------

def get_db():

    db_dir = os.path.dirname(os.path.abspath(DATABASE))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row

    return connection


def s3_error_message(error, default_message):

    if isinstance(error, (NoCredentialsError, PartialCredentialsError)):
        return (
            "AWS credentials are missing or incomplete on the server. "
            "Please configure AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, "
            "and AWS_DEFAULT_REGION in your Render environment variables."
        )

    return default_message


def initialize_database():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS file_verifications (
                user_id INTEGER NOT NULL,
                object_key TEXT NOT NULL,
                etag TEXT NOT NULL,
                verified_at TEXT NOT NULL,
                PRIMARY KEY (user_id, object_key)
            )
        """)


initialize_database()


# ---------------- AUTHENTICATION ----------------

def login_required():

    return session.get("user_id") is not None


def user_prefix():

    return f"users/{session['user_id']}/"


# ---------------- STORAGE QUOTA ----------------

def get_user_storage_used(user_id):

    prefix = f"users/{user_id}/"
    total_size = 0

    paginator = s3.get_paginator("list_objects_v2")

    for page in paginator.paginate(
        Bucket=BUCKET_NAME,
        Prefix=prefix
    ):

        for obj in page.get("Contents", []):
            total_size += obj["Size"]

    return total_size


# ---------------- REGISTRATION ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if login_required():
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_]{3,50}", username):

            flash(
                "Username must be 3-50 characters using letters, numbers or underscore.",
                "error"
            )

            return redirect(url_for("register"))

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):

            flash("Enter a valid email address.", "error")

            return redirect(url_for("register"))

        if len(password) < 12:

            flash("Password must contain at least 12 characters.", "error")

            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:

            with get_db() as db:

                db.execute(
                    """
                    INSERT INTO users (username, email, password_hash)
                    VALUES (?, ?, ?)
                    """,
                    (username, email, password_hash)
                )

            flash(
                "Account created successfully. Please login.",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash(
                "Username or email already registered.",
                "error"
            )

    return render_template("register.html")


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if login_required():
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as db:

            user = db.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):

            session.clear()
            session.permanent = True

            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash("Welcome to CloudVault!", "success")

            return redirect(url_for("home"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# ---------------- LOGOUT ----------------

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# ---------------- DASHBOARD ----------------

@app.route("/")
def home():

    if not login_required():
        return redirect(url_for("login"))

    files = []

    total_size = 0
    total_files = 0

    prefix = user_prefix()
    user_id = session["user_id"]

    try:

        with get_db() as db:

            verification_records = db.execute(
                """
                SELECT object_key, etag
                FROM file_verifications
                WHERE user_id = ?
                """,
                (user_id,)
            ).fetchall()

        verified_files = {
            record["object_key"]: record["etag"]
            for record in verification_records
        }

        paginator = s3.get_paginator("list_objects_v2")

        for page in paginator.paginate(
            Bucket=BUCKET_NAME,
            Prefix=prefix
        ):

            for obj in page.get("Contents", []):

                filename = obj["Key"][len(prefix):]

                if not filename:
                    continue

                size = obj["Size"]

                extension = (
                    filename.rsplit(".", 1)[-1].lower()
                    if "." in filename else ""
                )

                current_etag = obj.get("ETag", "").strip('"')

                stored_etag = verified_files.get(obj["Key"])

                integrity_status = (
                    "Verified"
                    if stored_etag == current_etag and current_etag
                    else "Not verified"
                )

                files.append({
                    "name": filename,
                    "size": size,
                    "size_mb": round(size / (1024 * 1024), 2),
                    "icon": FILE_ICONS.get(extension, "📁"),
                    "integrity_status": integrity_status
                })

                total_size += size
                total_files += 1

    except (ClientError, BotoCoreError) as error:

        app.logger.exception("Unable to retrieve files from AWS S3: %s", error)

        flash(
            s3_error_message(error, "Unable to retrieve files from AWS S3."),
            "error"
        )

    total_size_mb = total_size / (1024 * 1024)

    total_size_gb = total_size / (1024 * 1024 * 1024)

    remaining_bytes = max(
        USER_QUOTA_BYTES - total_size,
        0
    )

    remaining_gb = remaining_bytes / (1024 * 1024 * 1024)

    used_percentage = min(
        (total_size / USER_QUOTA_BYTES) * 100,
        100
    )

    return render_template(
        "dashboard.html",
        files=files,
        username=session.get("username", "User"),
        total_files=total_files,
        total_size=total_size,
        total_size_mb=total_size_mb,
        total_size_gb=total_size_gb,
        remaining_gb=remaining_gb,
        used_percentage=used_percentage,
        quota_gb=1
    )


# ---------------- UPLOAD ----------------

@app.route("/upload", methods=["POST"])
def upload():

    if not login_required():
        return redirect(url_for("login"))

    file = request.files.get("file")

    if not file or not file.filename:

        flash("Please select a file.", "error")
        return redirect(url_for("home"))

    if not allowed_file(file.filename):

        flash("File type not allowed!", "error")
        return redirect(url_for("home"))

    filename = secure_filename(file.filename)

    if not filename:

        flash("Invalid filename.", "error")
        return redirect(url_for("home"))

    file.seek(0, os.SEEK_END)
    file_size = file.tell()
    file.seek(0)

    user_id = session["user_id"]

    try:

        used_storage = get_user_storage_used(user_id)

    except (ClientError, BotoCoreError) as error:

        app.logger.exception("Unable to check storage quota: %s", error)

        flash(
            s3_error_message(
                error,
                "Unable to check storage quota. Upload cancelled."
            ),
            "error"
        )

        return redirect(url_for("home"))

    if used_storage + file_size > USER_QUOTA_BYTES:

        remaining = max(
            USER_QUOTA_BYTES - used_storage,
            0
        )

        remaining_mb = remaining / (1024 * 1024)

        flash(
            f"Storage quota exceeded! You have only {remaining_mb:.2f} MB remaining.",
            "error"
        )

        return redirect(url_for("home"))

    name, extension = os.path.splitext(filename)

    unique_filename = (
        f"{name}_{uuid.uuid4().hex[:8]}{extension}"
    )

    object_key = user_prefix() + unique_filename

    try:

        file_sha256 = calculate_sha256(file.stream)

        s3.upload_fileobj(
            file.stream,
            BUCKET_NAME,
            object_key,
            ExtraArgs={
                "ServerSideEncryption": "AES256",
                "Metadata": {
                    "sha256": file_sha256
                }
            }
        )

        with get_db() as db:

            db.execute(
                """
                DELETE FROM file_verifications
                WHERE user_id = ? AND object_key = ?
                """,
                (user_id, object_key)
            )

        flash(
            f"{filename} uploaded successfully! SHA-256 checksum saved.",
            "success"
        )

    except (ClientError, BotoCoreError, OSError) as error:

        app.logger.exception("Upload failed: %s", error)

        flash(
            s3_error_message(
                error,
                "Upload failed. Check your AWS connection."
            ),
            "error"
        )

    return redirect(url_for("home"))


# ---------------- VERIFY FILE ----------------

@app.route("/verify/<path:filename>", methods=["POST"])
def verify_file(filename):

    if not login_required():
        return redirect(url_for("login"))

    safe_name = secure_filename(filename)

    if not safe_name or safe_name != filename:

        flash("Invalid filename.", "error")
        return redirect(url_for("home"))

    object_key = user_prefix() + safe_name

    try:

        response = s3.get_object(
            Bucket=BUCKET_NAME,
            Key=object_key
        )

        body = response["Body"]

        expected_hash = response.get(
            "Metadata", {}
        ).get("sha256")

        if not expected_hash:

            body.close()

            flash(
                "Checksum unavailable for this file.",
                "warning"
            )

            return redirect(url_for("home"))

        digest = hashlib.sha256()

        try:

            for chunk in iter(
                lambda: body.read(1024 * 1024),
                b""
            ):
                digest.update(chunk)

        finally:

            body.close()

        actual_hash = digest.hexdigest()

        if actual_hash == expected_hash:

            current_etag = response["ETag"].strip('"')

            with get_db() as db:

                db.execute(
                    """
                    INSERT OR REPLACE INTO file_verifications
                    (user_id, object_key, etag, verified_at)
                    VALUES (?, ?, ?, datetime('now'))
                    """,
                    (
                        session["user_id"],
                        object_key,
                        current_etag
                    )
                )

            flash(
                f"VERIFIED: {safe_name} passed SHA-256 integrity verification.",
                "success"
            )

        else:

            with get_db() as db:

                db.execute(
                    """
                    DELETE FROM file_verifications
                    WHERE user_id = ? AND object_key = ?
                    """,
                    (session["user_id"], object_key)
                )

            flash(
                f"WARNING: SHA-256 mismatch detected for {safe_name}!",
                "error"
            )

    except (ClientError, BotoCoreError) as error:

        app.logger.exception("Unable to verify file: %s", error)

        flash(
            s3_error_message(
                error,
                "Unable to verify file. File not found or AWS error."
            ),
            "error"
        )

    except OSError:

        flash(
            "An error occurred while reading the file.",
            "error"
        )

    return redirect(url_for("home"))


# ---------------- SECURE FILE SHARING ----------------

@app.route("/share/<path:filename>", methods=["POST"])
def share_file(filename):

    if not login_required():

        return jsonify({
            "success": False,
            "message": "Please login to share files."
        }), 401

    safe_name = secure_filename(filename)

    if not safe_name or safe_name != filename:

        return jsonify({
            "success": False,
            "message": "Invalid filename."
        }), 400

    object_key = user_prefix() + safe_name

    try:

        # Confirm that this object exists in the current user's folder.
        s3.head_object(
            Bucket=BUCKET_NAME,
            Key=object_key
        )

        # Generate a temporary download URL.
        share_url = s3.generate_presigned_url(
            ClientMethod="get_object",
            Params={
                "Bucket": BUCKET_NAME,
                "Key": object_key,
                "ResponseContentDisposition": (
                    f'attachment; filename="{safe_name}"'
                )
            },
            ExpiresIn=SHARE_EXPIRY_SECONDS,
            HttpMethod="GET"
        )

        return jsonify({
            "success": True,
            "url": share_url,
            "filename": safe_name,
            "expires_in": SHARE_EXPIRY_SECONDS,
            "expiry_hours": 6
        })

    except (ClientError, BotoCoreError) as error:

        app.logger.exception("Unable to create sharing link: %s", error)

        status_code = (
            503
            if isinstance(error, (NoCredentialsError, PartialCredentialsError))
            else 404
        )

        return jsonify({
            "success": False,
            "message": s3_error_message(
                error,
                "Unable to create sharing link. File not found or AWS error."
            )
        }), status_code


# ---------------- DOWNLOAD ----------------

@app.route("/download/<path:filename>")
def download(filename):

    if not login_required():
        return redirect(url_for("login"))

    safe_name = secure_filename(filename)

    if not safe_name or safe_name != filename:

        flash("Invalid filename.", "error")
        return redirect(url_for("home"))

    temp_path = None

    try:

        response = s3.get_object(
            Bucket=BUCKET_NAME,
            Key=user_prefix() + safe_name
        )

        body = response["Body"]

        expected_hash = response.get(
            "Metadata", {}
        ).get("sha256")

        digest = hashlib.sha256()

        temp_file = tempfile.NamedTemporaryFile(
            delete=False
        )

        temp_path = temp_file.name

        try:

            for chunk in iter(
                lambda: body.read(1024 * 1024),
                b""
            ):

                temp_file.write(chunk)
                digest.update(chunk)

        finally:

            body.close()
            temp_file.close()

        actual_hash = digest.hexdigest()

        if expected_hash and actual_hash != expected_hash:

            os.remove(temp_path)
            temp_path = None

            flash(
                "Download blocked: SHA-256 checksum mismatch detected!",
                "error"
            )

            return redirect(url_for("home"))

        if not expected_hash:

            flash(
                "Checksum unavailable for this older file.",
                "warning"
            )

        download_response = send_file(
            temp_path,
            as_attachment=True,
            download_name=safe_name
        )

        download_response.call_on_close(
            lambda path=temp_path: (
                os.path.exists(path) and os.remove(path)
            )
        )

        return download_response

    except (ClientError, BotoCoreError, OSError) as error:

        app.logger.exception("Download failed: %s", error)

        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)

        flash(
            s3_error_message(
                error,
                "Download failed or file not found."
            ),
            "error"
        )

        return redirect(url_for("home"))


# ---------------- DELETE ----------------

@app.route("/delete/<path:filename>", methods=["POST"])
def delete(filename):

    if not login_required():
        return redirect(url_for("login"))

    safe_name = secure_filename(filename)

    if not safe_name or safe_name != filename:

        flash("Invalid filename.", "error")
        return redirect(url_for("home"))

    object_key = user_prefix() + safe_name

    try:

        s3.delete_object(
            Bucket=BUCKET_NAME,
            Key=object_key
        )

        with get_db() as db:

            db.execute(
                """
                DELETE FROM file_verifications
                WHERE user_id = ? AND object_key = ?
                """,
                (session["user_id"], object_key)
            )

        flash(
            f"{safe_name} deleted successfully.",
            "success"
        )

    except (ClientError, BotoCoreError) as error:

        app.logger.exception("Delete operation failed: %s", error)

        flash(
            s3_error_message(error, "Delete operation failed."),
            "error"
        )

    return redirect(url_for("home"))


# ---------------- ERROR HANDLERS ----------------

@app.errorhandler(413)
def file_too_large(error):

    flash(
        "File exceeds the 1 GB upload request limit.",
        "error"
    )

    return redirect(url_for("home"))


# ---------------- RUN APPLICATION ----------------
if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000)),
        debug=False
    )