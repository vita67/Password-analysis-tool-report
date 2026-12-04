
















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




