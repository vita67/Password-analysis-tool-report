import json
import logging
import os
import re
import secrets
import tempfile
import threading
import uuid
import urllib.error
import urllib.request

from datetime import datetime, timedelta, timezone
from functools import wraps

from apscheduler.schedulers.background import BackgroundScheduler
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR") or BASE_DIR
USERS_FILE = os.path.join(DATA_DIR, "users.json")
HISTORY_FILE = os.path.join(DATA_DIR, "analysis_history.json")

PASSWORD_VALIDITY_DAYS = 30
WARNING_THRESHOLD_DAYS = 3

EMAIL_REGEX = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
SPECIAL_CHAR_REGEX = re.compile(
    r"[!@#$%^&*()_+\-=\[\]{}|;:'\",.<>?/`~\\]"
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

logger = logging.getLogger(__name__)

_file_lock = threading.RLock()
_scheduler = None


def create_app(test_config=None):
    app = Flask(__name__, template_folder="template")

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=1,
        x_proto=1,
        x_host=1,
        x_prefix=1,
    )

    secret_key = os.environ.get("SECRET_KEY", "").strip()

    if not secret_key:
        if os.environ.get("RENDER") == "true":
            logger.warning(
                "SECRET_KEY is not set; generating a temporary key."
            )
        secret_key = secrets.token_hex(32)

    app.config["SECRET_KEY"] = secret_key
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("RENDER") == "true"
        or os.environ.get("SESSION_COOKIE_SECURE", "").lower() == "true"
    )

    app.config["USERS_FILE"] = USERS_FILE
    app.config["HISTORY_FILE"] = HISTORY_FILE
    app.config["ENABLE_SCHEDULER"] = True

    if test_config:
        app.config.update(test_config)

    ensure_json_file(app.config["USERS_FILE"])
    ensure_json_file(app.config["HISTORY_FILE"])

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": get_csrf_token,
            "current_username": session.get("username"),
        }

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            token = session.get("_csrf_token")
            submitted = (
                request.form.get("csrf_token")
                or request.headers.get("X-CSRF-Token")
            )

            if (
                not token
                or not submitted
                or not secrets.compare_digest(
                    str(token),
                    str(submitted),
                )
            ):
                abort(400, description="Invalid or missing CSRF token.")

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user_id = session.get("user_id")

            if not user_id:
                flash("Please log in to access this page.", "warning")
                return redirect(url_for("login"))

            user = get_user_by_id(
                app.config["USERS_FILE"],
                user_id,
            )

            if not user:
                session.clear()
                flash("Session expired. Please log in again.", "warning")
                return redirect(url_for("login"))

            check_and_notify_user_if_expired(
                app.config["USERS_FILE"],
                user["user_id"],
            )

            return view(*args, **kwargs)

        return wrapped

    @app.route("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = (
                request.form.get("username") or ""
            ).strip()

            email = (
                request.form.get("email") or ""
            ).strip().lower()

            password = request.form.get("password") or ""
            confirm_password = (
                request.form.get("confirm_password") or ""
            )

            errors = []

            if not username or not USERNAME_REGEX.match(username):
                errors.append(
                    "Username must be 3–30 characters and contain only "
                    "letters, numbers, '.', '-', or '_'."
                )

            if not email or not EMAIL_REGEX.match(email):
                errors.append("Please enter a valid email address.")

            pw_evaluation = evaluate_password(password)

            if pw_evaluation["score"] < 5:
                errors.append(
                    "Password must meet all 5 security requirements ("
                    + ", ".join(
                        pw_evaluation["missing_requirements"]
                    )
                    + ")."
                )

            if password != confirm_password:
                errors.append(
                    "Password and confirm password do not match."
                )

            if not errors:
                users = read_json(app.config["USERS_FILE"])

                if any(
                    u["username"].lower() == username.lower()
                    for u in users
                ):
                    errors.append(
                        "This username is already registered."
                    )

                if any(
                    u["email"].lower() == email
                    for u in users
                ):
                    errors.append(
                        "This email address is already registered."
                    )

            if errors:
                for err in errors:
                    flash(err, "danger")

                return render_template(
                    "register.html",
                    username=username,
                    email=email,
                ), 400

            now = utc_now()
            expiry = now + timedelta(
                days=PASSWORD_VALIDITY_DAYS
            )

            new_user = {
                "user_id": str(uuid.uuid4()),
                "username": username,
                "email": email,
                "password_hash": generate_password_hash(password),
                "password_created_at": now.isoformat(),
                "password_expiry_date": expiry.isoformat(),
                "email_notified": False,
                "email_notified_at": None,
                "notification_status": "not_needed",
                "notification_attempted_at": None,
            }

            with _file_lock:
                users = read_json(app.config["USERS_FILE"])
                users.append(new_user)
                write_json(app.config["USERS_FILE"], users)

            send_registration_email(email, username)

            flash(
                "Registration successful! Please log in to continue.",
                "success",
            )

            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = (
                request.form.get("username") or ""
            ).strip()

            password = request.form.get("password") or ""

            if not username or not password:
                flash(
                    "Please enter both username and password.",
                    "danger",
                )

                return render_template(
                    "login.html",
                    username=username,
                ), 400

            users = read_json(app.config["USERS_FILE"])

            user = next(
                (
                    u for u in users
                    if u["username"].lower() == username.lower()
                ),
                None,
            )

            if (
                not user
                or not check_password_hash(
                    user["password_hash"],
                    password,
                )
            ):
                flash("Invalid username or password.", "danger")

                return render_template(
                    "login.html",
                    username=username,
                ), 401

            session["user_id"] = user["user_id"]
            session["username"] = user["username"]

            check_and_notify_user_if_expired(
                app.config["USERS_FILE"],
                user["user_id"],
            )

            flash(
                f"Welcome back, {user['username']}!",
                "success",
            )

            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("You have been logged out securely.", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = get_user_by_id(
            app.config["USERS_FILE"],
            session["user_id"],
        )

        expiry_info = compute_expiry_info(user)
        history = read_json(app.config["HISTORY_FILE"])

        user_history = [
            h for h in history
            if h.get("user_id") == user["user_id"]
        ]

        stats = {
            "total": len(user_history),
            "weak": sum(
                1 for h in user_history
                if h.get("strength") == "Weak"
            ),
            "medium": sum(
                1 for h in user_history
                if h.get("strength") == "Medium"
            ),
            "strong": sum(
                1 for h in user_history
                if h.get("strength") == "Strong"
            ),
        }

        recent_history = sorted(
            user_history,
            key=lambda item: item.get("created_at", ""),
            reverse=True,
        )[:5]

        return render_template(
            "dashboard.html",
            user=user,
            expiry=expiry_info,
            stats=stats,
            recent_history=recent_history,
        )

    @app.route("/analyze", methods=["GET", "POST"])
    @login_required
    def analyze():
        user = get_user_by_id(
            app.config["USERS_FILE"],
            session["user_id"],
        )

        expiry_info = compute_expiry_info(user)

        if request.method == "POST":
            password = request.form.get("password") or ""

            if not password:
                flash(
                    "Please enter a password to analyze.",
                    "warning",
                )

                return render_template(
                    "analyze.html",
                    expiry=expiry_info,
                ), 400

            result = evaluate_password(password)

            analysis_record = {
                "analysis_id": str(uuid.uuid4()),
                "user_id": user["user_id"],
                "strength": result["strength"],
                "score": result["score"],
                "completed_requirements": (
                    result["completed_requirements"]
                ),
                "missing_requirements": (
                    result["missing_requirements"]
                ),
                "recommendations": result["recommendations"],
                "created_at": utc_now().isoformat(),
            }

            with _file_lock:
                history = read_json(app.config["HISTORY_FILE"])
                history.append(analysis_record)
                write_json(app.config["HISTORY_FILE"], history)

            return redirect(
                url_for(
                    "report_detail",
                    analysis_id=analysis_record["analysis_id"],
                )
            )

        return render_template(
            "analyze.html",
            expiry=expiry_info,
        )

    @app.route("/report")
    @login_required
    def report_latest():
        user_id = session["user_id"]
        history = read_json(app.config["HISTORY_FILE"])

        user_history = [
            h for h in history
            if h.get("user_id") == user_id
        ]

        if not user_history:
            flash(
                "No analysis reports found yet. Analyze a password first.",
                "info",
            )
            return redirect(url_for("analyze"))

        latest = max(
            user_history,
            key=lambda item: item.get("created_at", ""),
        )

        return render_template(
            "report.html",
            report=format_report_for_view(latest),
        )

    @app.route("/report/<analysis_id>")
    @login_required
    def report_detail(analysis_id):
        user_id = session["user_id"]
        history = read_json(app.config["HISTORY_FILE"])

        record = next(
            (
                h for h in history
                if h.get("analysis_id") == analysis_id
                and h.get("user_id") == user_id
            ),
            None,
        )

        if not record:
            flash("Analysis report not found.", "warning")
            return redirect(url_for("history"))

        return render_template(
            "report.html",
            report=format_report_for_view(record),
        )

    @app.route("/history")
    @login_required
    def history():
        user_id = session["user_id"]
        all_history = read_json(app.config["HISTORY_FILE"])

        user_history = [
            format_report_for_view(h)
            for h in all_history
            if h.get("user_id") == user_id
        ]

        user_history.sort(
            key=lambda item: item.get("created_at", ""),
            reverse=True,
        )

        return render_template(
            "history.html",
            records=user_history,
        )

    @app.route("/update-password", methods=["GET", "POST"])
    @login_required
    def update_password():
        user = get_user_by_id(
            app.config["USERS_FILE"],
            session["user_id"],
        )

        expiry_info = compute_expiry_info(user)

        if request.method == "POST":
            current_password = (
                request.form.get("current_password") or ""
            )

            new_password = (
                request.form.get("new_password") or ""
            )

            confirm_password = (
                request.form.get("confirm_password") or ""
            )

            errors = []

            if not check_password_hash(
                user["password_hash"],
                current_password,
            ):
                errors.append("Current password is incorrect.")

            new_pw_evaluation = evaluate_password(new_password)

            if new_pw_evaluation["score"] < 5:
                errors.append(
                    "New password must meet all 5 security requirements."
                )

            if new_password != confirm_password:
                errors.append(
                    "New password and confirm password do not match."
                )

            if (
                current_password
                and new_password == current_password
            ):
                errors.append(
                    "New password must be different from your current password."
                )

            if errors:
                for err in errors:
                    flash(err, "danger")

                return render_template(
                    "update_password.html",
                    expiry=expiry_info,
                ), 400

            now = utc_now()
            new_expiry = now + timedelta(
                days=PASSWORD_VALIDITY_DAYS
            )

            with _file_lock:
                users = read_json(app.config["USERS_FILE"])

                for u in users:
                    if u["user_id"] == user["user_id"]:
                        u["password_hash"] = generate_password_hash(
                            new_password
                        )
                        u["password_created_at"] = now.isoformat()
                        u["password_expiry_date"] = new_expiry.isoformat()
                        u["email_notified"] = False
                        u["email_notified_at"] = None
                        u["notification_status"] = "not_needed"
                        u["notification_attempted_at"] = None
                        break

                write_json(app.config["USERS_FILE"], users)

            flash(
                "Password updated successfully! Your 30-day validity "
                "period and email notification status have been reset.",
                "success",
            )

            return redirect(url_for("dashboard"))

        return render_template(
            "update_password.html",
            expiry=expiry_info,
        )

    if not app.config.get("TESTING"):
        check_all_expired_users(app.config["USERS_FILE"])

        if app.config.get("ENABLE_SCHEDULER"):
            start_expiry_scheduler(app.config["USERS_FILE"])

    return app


def utc_now():
    return datetime.now(timezone.utc)


def get_csrf_token():
    token = session.get("_csrf_token")

    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token

    return token


def ensure_json_file(path):
    with _file_lock:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)

        if not os.path.exists(path):
            write_json(path, [])
        else:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    content = f.read().strip()

                if not content:
                    write_json(path, [])

            except OSError:
                write_json(path, [])


def read_json(path):
    with _file_lock:
        ensure_json_file(path)

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

            return data if isinstance(data, list) else []

        except (json.JSONDecodeError, OSError) as exc:
            logger.error(
                "Failed to read JSON file %s: %s",
                os.path.basename(path),
                exc,
            )
            return []


def write_json(path, data):
    with _file_lock:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(
            prefix=".tmp_",
            suffix=".json",
            dir=directory,
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            os.replace(tmp_path, path)

        except Exception:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise


def get_user_by_id(users_file, user_id):
    users = read_json(users_file)

    return next(
        (u for u in users if u.get("user_id") == user_id),
        None,
    )


def parse_iso_datetime(value):
    dt = datetime.fromisoformat(value)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt


def format_remaining_time(total_seconds):
    """Format the expiry countdown using days, hours, minutes and seconds."""
    seconds = max(0, int(total_seconds))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)

    if days > 0:
        return f"{days}d {hours:02d}h {minutes:02d}m {secs:02d}s"
    if hours > 0:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    return f"{minutes}m {secs:02d}s"


def compute_expiry_info(user, now=None):
    now = now or utc_now()

    created_dt = parse_iso_datetime(
        user["password_created_at"]
    )

    expiry_dt = created_dt + timedelta(
        days=PASSWORD_VALIDITY_DAYS
    )

    delta = expiry_dt - now
    total_seconds = delta.total_seconds()
    warning_threshold_seconds = WARNING_THRESHOLD_DAYS * 24 * 60 * 60

    if total_seconds <= 0:
        remaining_seconds = 0
        remaining_minutes = 0
        remaining_time_formatted = "0m 00s"
        status = "expired"

        message = (
            "Your password has expired after the 30-day validity period. "
            "Please update your password to keep your account secure."
        )

    else:
        remaining_seconds = int(total_seconds)
        remaining_minutes = (remaining_seconds + 59) // 60

        remaining_time_formatted = format_remaining_time(
            remaining_seconds
        )

        if total_seconds <= warning_threshold_seconds:
            status = "warning"

            message = (
                f"Your password will expire soon "
                f"({remaining_time_formatted} remaining). "
                "Please update your password to keep your account secure."
            )

        else:
            status = "normal"

            message = (
                "Your password is active and valid for "
                f"{remaining_time_formatted}."
            )

    is_expired = status == "expired"
    email_notified = bool(user.get("email_notified", False))
    stored_notif_status = user.get("notification_status")

    if not is_expired:
        notification_status = "not_needed"
        notification_status_label = "Not Needed"

    elif email_notified:
        notification_status = "sent"
        notification_status_label = "Sent"

    elif stored_notif_status == "failed":
        notification_status = "failed"
        notification_status_label = "Failed"

    else:
        notification_status = "pending"
        notification_status_label = "Pending"

    return {
        "created_at_formatted": created_dt.strftime(
            "%Y-%m-%d %H:%M UTC"
        ),
        "expiry_date_formatted": expiry_dt.strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
        "expiry_time_short": expiry_dt.strftime("%H:%M UTC"),
        "expiry_iso": expiry_dt.isoformat(),
        "remaining_seconds": remaining_seconds,
        "remaining_minutes": remaining_minutes,
        "remaining_time_formatted": remaining_time_formatted,
        "warning_threshold_seconds": warning_threshold_seconds,
        "status": status,
        "is_expired": is_expired,
        "message": message,
        "email_notified": email_notified,
        "notification_status": notification_status,
        "notification_status_label": notification_status_label,
    }


def evaluate_password(password):
    checks = [
        {
            "key": "length",
            "label": "Minimum 8 characters",
            "passed": len(password) >= 8,
            "recommendation": (
                "Increase password length to at least 8 characters."
            ),
        },
        {
            "key": "uppercase",
            "label": "Uppercase letters (A-Z)",
            "passed": bool(re.search(r"[A-Z]", password)),
            "recommendation": "Include uppercase letters (A-Z).",
        },
        {
            "key": "lowercase",
            "label": "Lowercase letters (a-z)",
            "passed": bool(re.search(r"[a-z]", password)),
            "recommendation": "Include lowercase letters (a-z).",
        },
        {
            "key": "numbers",
            "label": "Numbers (0-9)",
            "passed": bool(re.search(r"[0-9]", password)),
            "recommendation": "Add numbers (0-9).",
        },
        {
            "key": "special",
            "label": "Special characters (!@#$%^&*...)",
            "passed": bool(SPECIAL_CHAR_REGEX.search(password)),
            "recommendation": (
                "Include special characters (e.g., !, @, #, $, %)."
            ),
        },
    ]

    score = sum(1 for c in checks if c["passed"])

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Medium"
    else:
        strength = "Strong"

    completed = [
        c["label"] for c in checks if c["passed"]
    ]

    missing = [
        c["label"] for c in checks if not c["passed"]
    ]

    recommendations = [
        c["recommendation"] for c in checks if not c["passed"]
    ]

    if not recommendations:
        recommendations = [
            "Great job! Your password meets all 5 security requirements."
        ]

    return {
        "score": score,
        "strength": strength,
        "completed_requirements": completed,
        "missing_requirements": missing,
        "recommendations": recommendations,
    }


def format_report_for_view(record):
    created_raw = record.get("created_at", "")

    try:
        created_fmt = parse_iso_datetime(
            created_raw
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

    except (ValueError, TypeError):
        created_fmt = created_raw

    return {
        "analysis_id": record.get("analysis_id"),
        "strength": record.get("strength", "Weak"),
        "score": record.get("score", 0),
        "completed_requirements": record.get(
            "completed_requirements",
            [],
        ),
        "missing_requirements": record.get(
            "missing_requirements",
            [],
        ),
        "recommendations": record.get(
            "recommendations",
            [],
        ),
        "created_at": created_raw,
        "created_at_formatted": created_fmt,
    }


# --------------------------------------------------
# BREVO EMAIL INTEGRATION
# --------------------------------------------------

def send_brevo_email(to_email, subject, message):
    api_key = os.environ.get(
        "BREVO_API_KEY",
        "",
    ).strip()

    sender_email = os.environ.get(
        "BREVO_SENDER_EMAIL",
        "",
    ).strip()

    sender_name = os.environ.get(
        "BREVO_SENDER_NAME",
        "Password Analysis Tool",
    ).strip()

    if not api_key or not sender_email:
        logger.error(
            "Brevo configuration missing. "
            "API key present: %s, sender email present: %s",
            bool(api_key),
            bool(sender_email),
        )
        return False

    payload = {
        "sender": {
            "name": sender_name,
            "email": sender_email,
        },
        "to": [
            {
                "email": to_email,
            }
        ],
        "subject": subject,
        "textContent": message,
    }

    data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=data,
        headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "accept": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            req,
            timeout=20,
        ) as response:

            logger.info(
                "Brevo email sent successfully. HTTP status: %s",
                response.status,
            )

            return True

    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode(
            "utf-8",
            errors="replace",
        )

        logger.error(
            "Brevo email failed. HTTP status: %s. Response: %s",
            exc.code,
            error_body[:1000],
        )

        return False

    except Exception as exc:
        logger.exception(
            "Brevo email request failed: %s",
            type(exc).__name__,
        )

        return False


def send_expiry_email(to_email):
    message = (
        "Dear User,\n\n"
        "Your account password has reached its 30-day validity period.\n\n"
        "For better account security, please update your password "
        "as soon as possible.\n\n"
        "Log in to the Password Analysis Tool and use the "
        "Update Password option.\n\n"
        "Thank you,\n"
        "Password Analysis Tool Team."
    )

    return send_brevo_email(
        to_email,
        "Password Expired – Password Analysis Tool",
        message,
    )


def send_registration_email(to_email, username):
    message = (
        f"Hello {username},\n\n"
        "Your registration was successful!\n"
        "Welcome to Password Analysis Tool.\n\n"
        "Thank you,\n"
        "Password Analysis Tool Team."
    )

    return send_brevo_email(
        to_email,
        "Welcome to Password Analysis Tool",
        message,
    )


# --------------------------------------------------
# PASSWORD EXPIRY NOTIFICATION
# --------------------------------------------------

def _process_user_expiry_notification(user, now):
    """Send an email when a user's password expires."""

    expiry_info = compute_expiry_info(
        user,
        now=now,
    )

    if (
        not expiry_info["is_expired"]
        or user.get("email_notified", False)
    ):
        return False, False

    user["notification_attempted_at"] = now.isoformat()

    if send_expiry_email(user["email"]):
        user["email_notified"] = True
        user["email_notified_at"] = now.isoformat()
        user["notification_status"] = "sent"

        return True, True

    user["email_notified"] = False
    user["notification_status"] = "failed"

    return False, True


def check_and_notify_user_if_expired(users_file, user_id):
    with _file_lock:
        users = read_json(users_file)

        target = next(
            (
                u for u in users
                if u.get("user_id") == user_id
            ),
            None,
        )

        if not target:
            return False

        sent, changed = _process_user_expiry_notification(
            target,
            utc_now(),
        )

        if changed:
            write_json(users_file, users)

        return sent


def check_all_expired_users(users_file):
    with _file_lock:
        users = read_json(users_file)
        changed = False
        now = utc_now()

        for user in users:
            _, user_changed = _process_user_expiry_notification(
                user,
                now,
            )

            if user_changed:
                changed = True

        if changed:
            write_json(users_file, users)


def start_expiry_scheduler(users_file):
    global _scheduler

    if (
        os.environ.get("FLASK_DEBUG") == "1"
        and os.environ.get("WERKZEUG_RUN_MAIN") != "true"
    ):
        return

    if _scheduler is not None and _scheduler.running:
        return

    interval_minutes = int(
        os.environ.get(
            "EXPIRY_CHECK_INTERVAL_MINUTES",
            "1",
        )
    )

    _scheduler = BackgroundScheduler(daemon=True)

    _scheduler.add_job(
        func=lambda: check_all_expired_users(users_file),
        trigger="interval",
        minutes=max(1, interval_minutes),
        id="password_expiry_check",
        replace_existing=True,
    )

    _scheduler.start()

    logger.info(
        "Background password expiry scheduler started "
        "(interval: %d min).",
        interval_minutes,
    )


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False,
    )