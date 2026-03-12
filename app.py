"""
CryptoVault - Flask Application
All API routes for the interactive encryption/decryption UI.
"""
import os
import sys
import json
import tempfile
import shutil
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename

# -- path resolution ----------------------------------------------------------
BASE_DIR = Path(__file__).parent
sys.path.insert(0, str(BASE_DIR))

from crypto.engine import CryptoEngine, SECURITY_PROFILES, InvalidPasswordError
from crypto.file_handler import FileHandler
from crypto.archive_manager import ArchiveManager
from utils.audit_logger import AuditLogger
from utils.backup_manager import BackupManager
from utils.file_comparator import FileComparator

# -- app setup -----------------------------------------------------------------
app = Flask(__name__, template_folder="templates", static_folder="static")
CORS(app)

app.config.update(
    MAX_CONTENT_LENGTH=500 * 1024 * 1024,   # 500 MB upload limit
    UPLOAD_FOLDER=str(BASE_DIR / "uploads"),
    DOWNLOAD_FOLDER=str(BASE_DIR / "downloads"),
    ARCHIVES_FOLDER=str(BASE_DIR / "archives"),
)

for folder in [app.config["UPLOAD_FOLDER"],
               app.config["DOWNLOAD_FOLDER"],
               app.config["ARCHIVES_FOLDER"]]:
    Path(folder).mkdir(parents=True, exist_ok=True)

# -- singletons ----------------------------------------------------------------
engine     = CryptoEngine()
file_hdlr  = FileHandler()
arch_mgr   = ArchiveManager()
audit      = AuditLogger()
backup_mgr = BackupManager()
comparator = FileComparator()


# -- helpers -------------------------------------------------------------------
def ok(data: dict = None, **kwargs) -> tuple:
    return jsonify({"ok": True, **(data or {}), **kwargs}), 200


def err(msg: str, code: int = 400) -> tuple:
    return jsonify({"ok": False, "error": msg}), code


def require_json(*fields):
    def dec(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            body = request.get_json(silent=True) or {}
            missing = [f for f in fields if not body.get(f)]
            if missing:
                return err(f"Missing required fields: {', '.join(missing)}")
            return fn(*a, **kw)
        return wrapper
    return dec

def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


# ==============================================================================
#  MAIN PAGE
# ==============================================================================
@app.route("/")
def index():
    return render_template("index.html")


# ==============================================================================
#  TEXT ENCRYPTION
# ==============================================================================
@app.route("/api/encrypt/text", methods=["POST"])
def encrypt_text():
    body = request.get_json(silent=True) or {}
    text     = body.get("text", "").strip()
    password = body.get("password", "").strip()
    profile  = body.get("profile", "standard")

    if not text:     return err("Text is required")
    if not password: return err("Password is required")

    try:
        token = engine.encrypt_text(text, password, profile)
        audit.log("encrypt_text", "success", f"len={len(text)}", profile=profile, ip=get_client_ip())
        return ok(token=token, length=len(token), profile=profile)
    except Exception as exc:
        audit.log("encrypt_text", "failure", str(exc), ip=get_client_ip())
        return err(str(exc))


@app.route("/api/decrypt/text", methods=["POST"])
def decrypt_text():
    body = request.get_json(silent=True) or {}
    token    = body.get("token", "").strip()
    password = body.get("password", "").strip()

    if not token:    return err("Token is required")
    if not password: return err("Password is required")

    try:
        text = engine.decrypt_text(token, password)
        audit.log("decrypt_text", "success", ip=get_client_ip())
        return ok(text=text, length=len(text))
    except InvalidPasswordError:
        audit.log("decrypt_text", "failure", "bad password", ip=get_client_ip())
        return err("Wrong password or corrupted token.", 401)
    except Exception as exc:
        audit.log("decrypt_text", "failure", str(exc), ip=get_client_ip())
        return err(str(exc))


@app.route("/api/password/strength", methods=["POST"])
def password_strength():
    body = request.get_json(silent=True) or {}
    pw = body.get("password", "")
    return ok(**engine.password_strength(pw))


# ==============================================================================
#  FILE ENCRYPTION
# ==============================================================================
@app.route("/api/encrypt/file", methods=["POST"])
def encrypt_file():
    if "file" not in request.files:
        return err("No file uploaded")
    f        = request.files["file"]
    password = request.form.get("password", "").strip()
    profile  = request.form.get("profile", "standard")
    compress = request.form.get("compress", "true").lower() == "true"

    if not password: return err("Password is required")

    filename = secure_filename(f.filename)
    src = Path(app.config["UPLOAD_FOLDER"]) / filename
    f.save(str(src))

    try:
        out = file_hdlr.encrypt_file(
            src, password,
            dest_dir=app.config["DOWNLOAD_FOLDER"],
            compress=compress,
            profile=profile,
        )
        audit.log("encrypt_file", "success",
                  filename=filename, size_bytes=src.stat().st_size,
                  profile=profile, ip=get_client_ip())
        out_path = Path(out)
        return ok(
            filename=out_path.name,
            download_url=f"/api/download/{out_path.name}",
            original_size=src.stat().st_size,
            encrypted_size=out_path.stat().st_size,
        )
    except Exception as exc:
        audit.log("encrypt_file", "failure", str(exc), filename=filename, ip=get_client_ip())
        return err(str(exc))
    finally:
        if src.exists(): src.unlink()


@app.route("/api/decrypt/file", methods=["POST"])
def decrypt_file():
    if "file" not in request.files:
        return err("No file uploaded")
    f        = request.files["file"]
    password = request.form.get("password", "").strip()
    if not password: return err("Password is required")

    filename = secure_filename(f.filename)
    src = Path(app.config["UPLOAD_FOLDER"]) / filename
    f.save(str(src))

    try:
        info = file_hdlr.decrypt_file(
            src, password,
            dest_dir=app.config["DOWNLOAD_FOLDER"],
        )
        audit.log("decrypt_file", "success",
                  filename=filename, ip=get_client_ip())
        out_path = Path(info["output_path"])
        return ok(
            filename=out_path.name,
            download_url=f"/api/download/{out_path.name}",
            original_size=info["original_size"],
            hash_verified=info["hash_verified"],
        )
    except InvalidPasswordError:
        audit.log("decrypt_file", "failure", "bad password", filename=filename, ip=get_client_ip())
        return err("Wrong password or corrupted vault file.", 401)
    except Exception as exc:
        audit.log("decrypt_file", "failure", str(exc), filename=filename, ip=get_client_ip())
        return err(str(exc))
    finally:
        if src.exists(): src.unlink()


@app.route("/api/download/<filename>")
def download_file(filename):
    path = Path(app.config["DOWNLOAD_FOLDER"]) / secure_filename(filename)
    if not path.exists():
        return err("File not found", 404)
    return send_file(str(path), as_attachment=True)


# ==============================================================================
#  ARCHIVE
# ==============================================================================
@app.route("/api/archive/create", methods=["POST"])
def create_archive():
    files    = request.files.getlist("files")
    password = request.form.get("password", "").strip()
    profile  = request.form.get("profile", "standard")
    name     = request.form.get("archive_name", "archive")
    compress = request.form.get("compress", "true").lower() == "true"

    if not files:    return err("No files uploaded")
    if not password: return err("Password is required")

    saved = []
    try:
        up = Path(app.config["UPLOAD_FOLDER"])
        for f in files:
            fn = secure_filename(f.filename)
            p = up / fn
            f.save(str(p))
            saved.append(str(p))

        out = Path(app.config["ARCHIVES_FOLDER"]) / (name + ".cvault_zip")
        arch_mgr.create_archive(
            saved, password,
            output_path=str(out),
            archive_name=name,
            profile=profile,
            compress=compress,
        )
        audit.log("create_archive", "success", f"{len(saved)} files", profile=profile, ip=get_client_ip())
        return ok(
            filename=out.name,
            download_url=f"/api/download/archive/{out.name}",
            file_count=len(saved),
            size_bytes=out.stat().st_size,
        )
    except Exception as exc:
        audit.log("create_archive", "failure", str(exc), ip=get_client_ip())
        return err(str(exc))
    finally:
        for p in saved:
            try: Path(p).unlink()
            except: pass


@app.route("/api/archive/extract", methods=["POST"])
def extract_archive():
    if "file" not in request.files:
        return err("No archive uploaded")
    f        = request.files["file"]
    password = request.form.get("password", "").strip()
    if not password: return err("Password is required")

    filename = secure_filename(f.filename)
    src = Path(app.config["UPLOAD_FOLDER"]) / filename
    f.save(str(src))

    try:
        result = arch_mgr.extract_archive(
            str(src), password,
            dest_dir=app.config["DOWNLOAD_FOLDER"],
        )
        audit.log("extract_archive", "success", ip=get_client_ip())

        # zip extracted files for download
        zip_name = filename.replace(".cvault_zip", "") + "_extracted.zip"
        import zipfile as _zf
        zip_path = Path(app.config["DOWNLOAD_FOLDER"]) / zip_name
        dest_dir = Path(result["destination"])
        with _zf.ZipFile(str(zip_path), "w") as zf:
            for fp in dest_dir.rglob("*"):
                if fp.is_file():
                    zf.write(fp, fp.relative_to(dest_dir))
        shutil.rmtree(dest_dir, ignore_errors=True)

        return ok(
            files_extracted=result["files_extracted"],
            total=result["total"],
            download_url=f"/api/download/{zip_name}",
        )
    except InvalidPasswordError:
        audit.log("extract_archive", "failure", "bad password", ip=get_client_ip())
        return err("Wrong password or corrupted archive.", 401)
    except Exception as exc:
        audit.log("extract_archive", "failure", str(exc), ip=get_client_ip())
        return err(str(exc))
    finally:
        if src.exists(): src.unlink()


@app.route("/api/download/archive/<filename>")
def download_archive(filename):
    path = Path(app.config["ARCHIVES_FOLDER"]) / secure_filename(filename)
    if not path.exists():
        path = Path(app.config["DOWNLOAD_FOLDER"]) / secure_filename(filename)
    if not path.exists():
        return err("File not found", 404)
    return send_file(str(path), as_attachment=True)


# ==============================================================================
#  CLIPBOARD
# ==============================================================================
@app.route("/api/clipboard/encrypt", methods=["POST"])
def clipboard_encrypt():
    body     = request.get_json(silent=True) or {}
    text     = body.get("text", "")
    password = body.get("password", "").strip()
    profile  = body.get("profile", "standard")
    if not text:     return err("Text is required")
    if not password: return err("Password is required")

    try:
        token = engine.encrypt_text(text, password, profile)
        audit.log("clipboard_encrypt", "success", ip=get_client_ip())
        return ok(token=token)
    except Exception as exc:
        return err(str(exc))


@app.route("/api/clipboard/decrypt", methods=["POST"])
def clipboard_decrypt():
    body     = request.get_json(silent=True) or {}
    token    = body.get("token", "").strip()
    password = body.get("password", "").strip()
    if not token:    return err("Token is required")
    if not password: return err("Password is required")

    try:
        text = engine.decrypt_text(token, password)
        audit.log("clipboard_decrypt", "success", ip=get_client_ip())
        return ok(text=text)
    except InvalidPasswordError:
        return err("Wrong password or corrupted token.", 401)
    except Exception as exc:
        return err(str(exc))


# ==============================================================================
#  AUDIT LOG
# ==============================================================================
@app.route("/api/audit/logs")
def get_audit_logs():
    limit  = int(request.args.get("limit", 100))
    action = request.args.get("action")
    status = request.args.get("status")
    logs   = audit.get_logs(limit=limit, action_filter=action, status_filter=status)
    stats  = audit.stats()
    return ok(logs=logs, stats=stats)


@app.route("/api/audit/clear", methods=["POST"])
def clear_audit_logs():
    count = audit.clear_logs()
    audit.log("audit_clear", "success", f"Cleared {count} entries", ip=get_client_ip())
    return ok(cleared=count)


@app.route("/api/audit/export")
def export_audit_logs():
    fmt = request.args.get("fmt", "json")
    data = audit.export_logs(fmt)
    mimetype = "text/csv" if fmt == "csv" else "application/json"
    from flask import Response
    return Response(
        data, mimetype=mimetype,
        headers={"Content-Disposition": f"attachment;filename=audit.{fmt}"}
    )


# ==============================================================================
#  BACKUP MANAGER
# ==============================================================================
@app.route("/api/backups")
def list_backups():
    tag = request.args.get("tag")
    bkps = backup_mgr.list_backups(tag)
    stats = backup_mgr.stats()
    return ok(backups=bkps, stats=stats)


@app.route("/api/backups/create", methods=["POST"])
def create_backup():
    if "file" not in request.files:
        return err("No file uploaded")
    f     = request.files["file"]
    label = request.form.get("label", "")
    tags  = request.form.get("tags", "").split(",") if request.form.get("tags") else []

    filename = secure_filename(f.filename)
    src = Path(app.config["UPLOAD_FOLDER"]) / filename
    f.save(str(src))

    try:
        entry = backup_mgr.create_backup(str(src), label=label or filename, tags=[t.strip() for t in tags if t.strip()])
        audit.log("create_backup", "success", filename=filename, ip=get_client_ip())
        return ok(backup=entry)
    except Exception as exc:
        audit.log("create_backup", "failure", str(exc), ip=get_client_ip())
        return err(str(exc))
    finally:
        if src.exists(): src.unlink()


@app.route("/api/backups/<backup_id>/delete", methods=["POST"])
def delete_backup(backup_id):
    ok_del = backup_mgr.delete_backup(backup_id)
    if not ok_del:
        return err("Backup not found", 404)
    audit.log("delete_backup", "success", detail=backup_id, ip=get_client_ip())
    return ok(deleted=backup_id)


# ==============================================================================
#  FILE COMPARATOR
# ==============================================================================
@app.route("/api/compare/files", methods=["POST"])
def compare_files():
    file_a = request.files.get("file_a")
    file_b = request.files.get("file_b")
    if not file_a or not file_b:
        return err("Two files required (file_a and file_b)")

    up = Path(app.config["UPLOAD_FOLDER"])
    pa = up / ("_cmp_a_" + secure_filename(file_a.filename))
    pb = up / ("_cmp_b_" + secure_filename(file_b.filename))
    file_a.save(str(pa))
    file_b.save(str(pb))

    try:
        result = comparator.compare(str(pa), str(pb))
        audit.log("compare_files", "success",
                  detail=f"{file_a.filename} vs {file_b.filename}", ip=get_client_ip())
        return ok(**result)
    except Exception as exc:
        return err(str(exc))
    finally:
        for p in [pa, pb]:
            try: p.unlink()
            except: pass


@app.route("/api/file/fingerprint", methods=["POST"])
def file_fingerprint():
    if "file" not in request.files:
        return err("No file uploaded")
    f = request.files["file"]
    filename = secure_filename(f.filename)
    src = Path(app.config["UPLOAD_FOLDER"]) / filename
    f.save(str(src))
    try:
        fp = comparator.fingerprint(str(src), comparator.ALGORITHMS)
        return ok(**fp)
    except Exception as exc:
        return err(str(exc))
    finally:
        if src.exists(): src.unlink()


# ==============================================================================
#  SECURITY PROFILES
# ==============================================================================
@app.route("/api/profiles")
def get_profiles():
    return ok(profiles=SECURITY_PROFILES)


# ==============================================================================
#  SYSTEM INFO
# ==============================================================================
@app.route("/api/system/info")
def system_info():
    import platform
    return ok(
        python=platform.python_version(),
        platform=platform.system(),
        arch=platform.machine(),
        server_time=datetime.now(timezone.utc).isoformat(),
        version="1.0.0",
    )


# ==============================================================================
#  Error handlers
# ==============================================================================
@app.errorhandler(413)
def too_large(e):
    return err("File too large (max 500 MB)", 413)

@app.errorhandler(404)
def not_found(e):
    return render_template("index.html")


# ==============================================================================
if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print()
    print("  ============================================")
    print("   CryptoVault  v1.0  -- AES-256-GCM Suite  ")
    print("   PBKDF2-HMAC-SHA256 | Flask backend        ")
    print("  ============================================")
    print()
    print("  Server : http://127.0.0.1:5000")
    print("  Open the URL above in your browser.")
    print()
    app.run(debug=True, host="127.0.0.1", port=5000)