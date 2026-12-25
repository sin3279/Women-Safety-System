import csv
import gzip as _gzip
import io
import os
import re
import secrets
import smtplib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import load_dotenv
from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_bootstrap import Bootstrap5
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import ForeignKey, event, Index, Integer, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, deferred, joinedload, mapped_column, relationship
from sqlalchemy.pool import NullPool
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from forms import (
    EMERGENCY_STATUSES, INCIDENT_TYPES, REPORT_STATUSES, AdminEmergencyStatusForm, AdminReportStatusForm,
    AdminUserForm, ChangePasswordForm, EmergencyContactForm, EmergencyRequestForm, FeedbackForm,
    ForgotPasswordForm, IncidentReportForm, LocationShareForm, LoginForm, ProfileForm, RegisterForm,
    ResetPasswordForm, clean_phone,
)

load_dotenv()

# APP CONFIGURATION
app = Flask(__name__)
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY environment variable is not set")
IS_PRODUCTION = os.environ.get("FLASK_ENV") == "production"
app.config["SECRET_KEY"] = secret_key
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_SECURE"] = IS_PRODUCTION
app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)
app.config["PERMANENT_SESSION_LIFETIME"] = 60 * 60 * 24 * 7
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 60 * 60 * 24 * 7
# 3 images x 5 MB plus form overhead.
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.config["APP_NAME"] = "SafeHer"
app.config["SUPPORT_EMAIL"] = os.environ.get("SUPPORT_EMAIL", "support@example.com")

bootstrap = Bootstrap5(app)
csrf = CSRFProtect(app)

login_manager = LoginManager()
login_manager.login_view = "login"  # type: ignore
login_manager.login_message = "Please login to continue."
login_manager.login_message_category = "warning"
login_manager.init_app(app)


@login_manager.unauthorized_handler
def unauthorized():
    """Browsers get redirected to the login page; fetch() calls get a JSON 401."""
    if request.is_json or request.headers.get("X-Requested-With") == "fetch":
        return jsonify(ok=False, error="Please log in again."), 401
    flash(login_manager.login_message, login_manager.login_message_category)
    return redirect(url_for("login", next=request.full_path.rstrip("?") if request.method == "GET" else None))


# Lightweight gzip compression using only the standard library (as in the reference project).
COMPRESSIBLE_MIMETYPES = {
    "text/html", "text/css", "text/javascript", "application/javascript",
    "application/json", "image/svg+xml",
}
MIN_COMPRESS_BYTES = 500

CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com "
    "https://fonts.googleapis.com https://unpkg.com; "
    "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://*.tile.openstreetmap.org https://unpkg.com; "
    "connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
)


@app.after_request
def compress_response(response):
    accepts_gzip = "gzip" in request.headers.get("Accept-Encoding", "")
    already_encoded = "Content-Encoding" in response.headers
    mimetype_ok = response.mimetype in COMPRESSIBLE_MIMETYPES
    if not accepts_gzip or already_encoded or not mimetype_ok:
        return response
    if response.direct_passthrough:
        response.direct_passthrough = False
    data = response.get_data()
    if len(data) < MIN_COMPRESS_BYTES:
        return response
    compressed = _gzip.compress(data, compresslevel=6)
    response.set_data(compressed)
    response.headers["Content-Encoding"] = "gzip"
    response.headers["Content-Length"] = str(len(compressed))
    response.headers.setdefault("Vary", "Accept-Encoding")
    return response


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(self), camera=(), microphone=()")
    response.headers.setdefault("Content-Security-Policy", CSP)
    if response.mimetype in ("text/html", "application/json"):
        # Pages with personal or location data must never be cached by the browser or a proxy.
        response.headers.setdefault("Cache-Control", "no-store")
    return response


class Base(DeclarativeBase):
    pass


# Supabase's documented variable is SUPABASE; DATABASE_URL is also accepted for
# common hosting platforms. Prefer DATABASE_URL when both are present.
configured_database_url = (os.environ.get("DATABASE_URL") or os.environ.get("SUPABASE") or "").strip()
if IS_PRODUCTION and not configured_database_url:
    raise RuntimeError("Set DATABASE_URL (Supabase PostgreSQL) before starting in production.")
database_url = configured_database_url or "sqlite:///women_safety.db"
if database_url.startswith("postgres://"):
    database_url = "postgresql://" + database_url[len("postgres://"):]
if database_url.startswith("postgresql") and "sslmode=" not in database_url:
    database_url += ("&" if "?" in database_url else "?") + "sslmode=require"
app.config["SQLALCHEMY_DATABASE_URI"] = database_url

if database_url.startswith("postgresql"):

    db = SQLAlchemy(model_class=Base, engine_options={"poolclass": NullPool})
else:
    db = SQLAlchemy(model_class=Base)

db.init_app(app)

if database_url.startswith("sqlite"):
    @event.listens_for(Engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, _record):
        """SQLite ignores ON DELETE CASCADE unless this is on (PostgreSQL always enforces it)."""
        if dbapi_connection.__class__.__module__.startswith("sqlite3"):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

try:
    IST = ZoneInfo("Asia/Kolkata")
except ZoneInfoNotFoundError:
    # Windows has no system tz database unless `tzdata` is installed; India has no DST.
    IST = timezone(timedelta(hours=5, minutes=30), "IST")


def utcnow():
    return datetime.now(timezone.utc)


def as_utc(value):
    """SQLite returns naive datetimes; treat them as UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def maps_link(lat, lon):
    return f"https://www.google.com/maps?q={lat:.7f},{lon:.7f}"


# DATABASE MODELS
class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow,
                                                 nullable=False)


class User(UserMixin, TimestampMixin, db.Model):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    phone: Mapped[str] = mapped_column(String(20), nullable=False)
    address: Mapped[str] = mapped_column(String(255), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_admin: Mapped[bool] = mapped_column(db.Boolean, nullable=False, default=False)
    # Disabled accounts cannot log in (Flask-Login also drops their existing sessions).
    is_active: Mapped[bool] = mapped_column(db.Boolean, nullable=False, default=True)
    last_login_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), nullable=True)

    contacts = relationship("EmergencyContact", back_populates="user", cascade="all, delete-orphan",
                            passive_deletes=True, order_by="EmergencyContact.is_primary.desc(), EmergencyContact.id")
    emergencies = relationship("EmergencyRequest", back_populates="user", cascade="all, delete-orphan",
                               passive_deletes=True, foreign_keys="EmergencyRequest.user_id")
    reports = relationship("IncidentReport", back_populates="user", cascade="all, delete-orphan",
                           passive_deletes=True)
    shares = relationship("LocationShare", back_populates="user", cascade="all, delete-orphan",
                          passive_deletes=True)
    locations = relationship("EmergencyLocation", back_populates="user", cascade="all, delete-orphan",
                             passive_deletes=True)
    notifications = relationship("Notification", back_populates="user", cascade="all, delete-orphan",
                                 passive_deletes=True)


class EmergencyContact(TimestampMixin, db.Model):
    __tablename__ = "emergency_contacts"
    __table_args__ = (UniqueConstraint("user_id", "phone", name="uq_contact_user_phone"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    relationship_type: Mapped[str] = mapped_column("relationship", String(50), nullable=False)
    phone: Mapped[str] = mapped_column(String(20), nullable=False)
    email: Mapped[str] = mapped_column(String(120), nullable=True)
    is_primary: Mapped[bool] = mapped_column(db.Boolean, nullable=False, default=False)

    user = relationship("User", back_populates="contacts")


class EmergencyRequest(TimestampMixin, db.Model):
    """One SOS activation."""
    __tablename__ = "emergency_requests"
    __table_args__ = (Index("ix_emergency_user_created", "user_id", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    latitude: Mapped[float] = mapped_column(db.Float, nullable=True)
    longitude: Mapped[float] = mapped_column(db.Float, nullable=True)
    accuracy_m: Mapped[float] = mapped_column(db.Float, nullable=True)
    message: Mapped[str] = mapped_column(String(300), nullable=False)
    # Active -> Acknowledged -> Resolved, or Cancelled (false alarm).
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="Active", index=True)
    resolved_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), nullable=True)
    admin_note: Mapped[str] = mapped_column(String(500), nullable=True)
    handled_by_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    user = relationship("User", back_populates="emergencies", foreign_keys=[user_id])
    handled_by = relationship("User", foreign_keys=[handled_by_id])
    locations = relationship("EmergencyLocation", back_populates="request", order_by="EmergencyLocation.id")
    notifications = relationship("Notification", back_populates="request", order_by="Notification.id")

    @property
    def has_location(self):
        return self.latitude is not None and self.longitude is not None

    @property
    def maps_url(self):
        return maps_link(self.latitude, self.longitude) if self.has_location else None

    @property
    def is_open(self):
        return self.status in ("Active", "Acknowledged")


class EmergencyLocation(db.Model):
    """A GPS point: the SOS position, or an update while location sharing is on."""
    __tablename__ = "emergency_locations"
    __table_args__ = (Index("ix_location_user_created", "user_id", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    request_id: Mapped[int] = mapped_column(ForeignKey("emergency_requests.id", ondelete="SET NULL"),
                                            nullable=True, index=True)
    latitude: Mapped[float] = mapped_column(db.Float, nullable=False)
    longitude: Mapped[float] = mapped_column(db.Float, nullable=False)
    accuracy_m: Mapped[float] = mapped_column(db.Float, nullable=True)
    source: Mapped[str] = mapped_column(String(10), nullable=False, default="share")  # sos | share
    created_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="locations")
    request = relationship("EmergencyRequest", back_populates="locations")

    @property
    def maps_url(self):
        return maps_link(self.latitude, self.longitude)


class LocationShare(db.Model):
    """A consented, expiring live-location link for trusted contacts."""
    __tablename__ = "location_shares"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("emergency_requests.id", ondelete="SET NULL"), nullable=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(db.Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    stopped_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), nullable=True)

    user = relationship("User", back_populates="shares")
    request = relationship("EmergencyRequest")

    @property
    def is_live(self):
        return self.is_active and as_utc(self.expires_at) > utcnow()


class IncidentReport(TimestampMixin, db.Model):
    __tablename__ = "incident_reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    location_text: Mapped[str] = mapped_column(String(250), nullable=False)
    latitude: Mapped[float] = mapped_column(db.Float, nullable=True)
    longitude: Mapped[float] = mapped_column(db.Float, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="Submitted", index=True)
    admin_note: Mapped[str] = mapped_column(String(500), nullable=True)

    user = relationship("User", back_populates="reports")
    images = relationship("IncidentImage", back_populates="report", cascade="all, delete-orphan",
                          passive_deletes=True, order_by="IncidentImage.id")

    @property
    def maps_url(self):
        if self.latitude is None or self.longitude is None:
            return None
        return maps_link(self.latitude, self.longitude)


class IncidentImage(db.Model):
    """Evidence images live in the database (not the web server's disk), so they survive
    redeploys on hosts with an ephemeral filesystem. They are only served to the owner or an admin."""
    __tablename__ = "incident_images"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("incident_reports.id", ondelete="CASCADE"),
                                           nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(120), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(30), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    data = deferred(mapped_column(LargeBinary, nullable=False))
    created_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    report = relationship("IncidentReport", back_populates="images")


class Feedback(db.Model):
    __tablename__ = "feedback"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    rating: Mapped[int] = mapped_column(Integer, nullable=False)
    feedback: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class Notification(TimestampMixin, db.Model):
    """In-app notifications and the honest email delivery log."""
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notification_user_read", "user_id", "is_read"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    request_id: Mapped[int] = mapped_column(ForeignKey("emergency_requests.id", ondelete="SET NULL"), nullable=True,
                                            index=True)
    contact_id: Mapped[int] = mapped_column(ForeignKey("emergency_contacts.id", ondelete="SET NULL"), nullable=True)
    type: Mapped[str] = mapped_column(String(20), nullable=False, default="system")  # emergency|safety|incident|system
    channel: Mapped[str] = mapped_column(String(10), nullable=False, default="in_app")  # in_app|email
    recipient: Mapped[str] = mapped_column(String(150), nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="sent")  # sent|failed|not_configured
    error_message: Mapped[str] = mapped_column(String(255), nullable=True)
    is_read: Mapped[bool] = mapped_column(db.Boolean, nullable=False, default=False)

    user = relationship("User", back_populates="notifications")
    request = relationship("EmergencyRequest", back_populates="notifications")
    contact = relationship("EmergencyContact")


# STARTUP DATABASE CHECK
def ensure_database_schema():
    """Create missing tables and optionally bootstrap the admin account from the environment."""
    with app.app_context():
        db.create_all()
        admin_email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
        if admin_email:
            admin_user = db.session.execute(db.select(User).where(User.email == admin_email)).scalar_one_or_none()
            admin_password = os.environ.get("ADMIN_PASSWORD")
            if admin_user and not admin_user.is_admin:
                admin_user.is_admin = True
                db.session.commit()
            elif not admin_user and admin_password:
                db.session.add(User(email=admin_email, name="Administrator", phone="+910000000000",
                                    password_hash=generate_password_hash(admin_password), is_admin=True))
                db.session.commit()


try:
    ensure_database_schema()
except Exception as exc:
    # Production must not silently start against an unavailable database.
    print("DATABASE STARTUP ERROR:", exc, flush=True)
    if IS_PRODUCTION:
        raise


# STATIC CONTENT (verified Indian emergency numbers; see README "Verify before you demo")
HELPLINES = [
    {"number": "112", "name": "National Emergency Number", "info": "Single emergency number for police, fire and ambulance across India.", "primary": True},
    {"number": "100", "name": "Police", "info": "Direct police control room."},
    {"number": "108", "name": "Ambulance", "info": "Emergency medical services. The National Ambulance Service number 102 also works in many states."},
    {"number": "101", "name": "Fire", "info": "Fire and rescue services."},
    {"number": "1091", "name": "Women Helpline", "info": "Police helpline for women in distress."},
    {"number": "181", "name": "National Women Helpline", "info": "24x7 support, information and counselling for women facing violence."},
    {"number": "14490", "name": "NCW Women Helpline", "info": "National Commission for Women helpline for women in distress."},
    {"number": "1098", "name": "Childline", "info": "Help for children in need of care and protection."},
    {"number": "1930", "name": "Cyber Crime Helpline", "info": "Report online fraud and cyber crime; also use cybercrime.gov.in."},
]

SAFETY_GUIDES = {
    "Everyday safety": [
        ("Share your route", "Tell a trusted person your route and expected arrival time when travelling alone, especially at night."),
        ("Prefer busy, well-lit roads", "Avoid shortcuts through isolated places."),
        ("Verify cabs and rides", "Check the vehicle number and driver details and share the ride details with a contact before you start."),
        ("Trust your instincts", "If a situation feels unsafe, leave and move towards people, a shop or a police station."),
    ],
    "If you feel threatened": [
        ("Be loud", "Shout clearly, for example \"Stay back!\" or \"Help!\". Noise draws attention and can discourage an attacker."),
        ("Create distance", "Move towards people or a lit place. Escaping is the goal, not winning a fight."),
        ("Keep tools within reach", "A whistle or personal alarm is easy to carry. Practise using it before you need it."),
        ("Call 112", "Use the SOS button in this app, then call 112 yourself. The app does not contact the police for you."),
    ],
    "Online safety": [
        ("Protect your passwords", "Use long unique passwords and two-step verification on email and social accounts."),
        ("Limit location sharing", "Turn off public location tags on photos and posts. Share live location only with people you trust."),
        ("Do not engage with harassers", "Take screenshots, block the account and report it on the platform and at cybercrime.gov.in."),
        ("Never share OTPs", "Banks and services never ask for your OTP or PIN."),
    ],
    "After an incident": [
        ("Get to safety first", "Move to a safe place and contact a trusted person."),
        ("Preserve evidence", "Keep messages, photos, call logs and note the time, place and any witnesses."),
        ("Report it", "Report to the police or call 112. You can also file a report in this app to keep a record."),
        ("Seek support", "Women Helpline 181 offers counselling and guidance."),
    ],
}

DEFAULT_SOS_MESSAGE = "I am in danger and need help immediately. Please contact me or the police."
MAX_CONTACTS = 10
MAX_IMAGES = 3
MAX_IMAGE_BYTES = 5 * 1024 * 1024
ADMIN_PAGE_SIZE = 15
USER_PAGE_SIZE = 10


# TEMPLATE HELPERS
@app.template_filter("ist")
def ist_filter(value, fmt="%d %b %Y, %I:%M %p"):
    """Show a stored UTC datetime in Indian Standard Time."""
    if not value:
        return "–"
    return as_utc(value).astimezone(IST).strftime(fmt)


@app.template_filter("coord")
def coord_filter(value):
    return f"{value:.6f}" if value is not None else "–"


@app.context_processor
def inject_globals():
    unread = 0
    if current_user.is_authenticated:
        unread = db.session.scalar(db.select(db.func.count(Notification.id)).where(
            Notification.user_id == current_user.id, Notification.channel == "in_app",
            Notification.is_read.is_(False))) or 0
    return {"unread_count": unread, "primary_helpline": HELPLINES[0]}


# AUTH / REQUEST HELPERS
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def check_existing_user(email):
    if not email:
        return None
    return db.session.execute(db.select(User).where(User.email == email.strip().lower())).scalar_one_or_none()


def clean_text(value):
    """Collapse whitespace and control characters (keeps names safe for email headers)."""
    return " ".join((value or "").split())


def safe_next_url():
    """The ?next= page to return to after login, only if it is a local path."""
    target = request.args.get("next", "")
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def admin_required(function):
    """Server-side admin gate. Stack under @login_required on every /admin route."""
    @wraps(function)
    def decorator_function(*args, **kwargs):
        if not current_user.is_authenticated or not getattr(current_user, "is_admin", False):
            flash("You don't have access to the admin panel.", "danger")
            return redirect(url_for("home"))
        return function(*args, **kwargs)
    return decorator_function


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


def parse_coords(lat, lon, accuracy=None):
    """Return (lat, lon, accuracy) as floats, or (None, None, None) if missing or invalid."""
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError):
        return None, None, None
    if not (-90 <= lat_f <= 90 and -180 <= lon_f <= 180) or lat_f != lat_f or lon_f != lon_f:
        return None, None, None
    try:
        acc = float(accuracy) if accuracy is not None else None
        if acc is not None and (acc < 0 or acc != acc):
            acc = None
    except (TypeError, ValueError):
        acc = None
    return round(lat_f, 7), round(lon_f, 7), acc


def public_url(path):
    """Absolute URL for links sent to contacts. Set APP_URL to your public address."""
    base = (os.environ.get("APP_URL") or request.url_root).rstrip("/")
    return base + path


def app_url_is_local():
    base = (os.environ.get("APP_URL") or request.url_root).lower()
    return any(h in base for h in ("localhost", "127.0.0.1", "0.0.0.0", "[::1]"))


# LOGIN THROTTLING (per process; slows password guessing)
_failed_logins = {}
_failed_lock = threading.Lock()
MAX_FAILED_LOGINS = 5
LOGIN_WINDOW_SECONDS = 600


def _login_key(email):
    return f"{request.remote_addr}|{(email or '').strip().lower()}"


def login_blocked(email):
    now = time.time()
    with _failed_lock:
        attempts = [t for t in _failed_logins.get(_login_key(email), []) if now - t < LOGIN_WINDOW_SECONDS]
        _failed_logins[_login_key(email)] = attempts
        return len(attempts) >= MAX_FAILED_LOGINS


def record_failed_login(email):
    with _failed_lock:
        _failed_logins.setdefault(_login_key(email), []).append(time.time())


def clear_failed_logins(email):
    with _failed_lock:
        _failed_logins.pop(_login_key(email), None)


# NOTIFICATIONS: email-only SMTP delivery. A message is marked sent only after
# the SMTP server accepts it; this does not guarantee inbox placement or reading.
def smtp_configured():
    required = ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM_EMAIL")
    return all((os.environ.get(key) or "").strip() for key in required)


def send_email(to, subject, body):
    """Return (status, error); status is sent, failed, or not_configured."""
    if not smtp_configured():
        return "not_configured", "SMTP email is not configured on this server."
    if not to or "@" not in to:
        return "failed", "Invalid recipient email address."
    host = os.environ["SMTP_HOST"].strip()
    try:
        port = int(os.environ.get("SMTP_PORT") or 587)
        encryption = (os.environ.get("SMTP_ENCRYPTION") or "tls").strip().lower()
        if encryption not in ("tls", "ssl", "none"):
            return "failed", "SMTP_ENCRYPTION must be tls, ssl, or none."
        message = EmailMessage()
        message["From"] = f"{app.config['APP_NAME']} <{os.environ['SMTP_FROM_EMAIL'].strip()}>"
        message["To"] = to.strip()
        message["Subject"] = subject
        message.set_content(body)
        server = smtplib.SMTP_SSL(host, port, timeout=20) if encryption == "ssl" else smtplib.SMTP(host, port, timeout=20)
        with server:
            if encryption == "tls":
                server.starttls()
            server.login(os.environ["SMTP_USERNAME"].strip(), os.environ["SMTP_PASSWORD"])
            server.send_message(message)
        return "sent", None
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        return "failed", str(exc)[:250]


def add_notification(user_id, ntype, title, message, request_id=None, channel="in_app", status="sent",
                     recipient=None, contact_id=None, error=None):
    db.session.add(Notification(user_id=user_id, request_id=request_id, contact_id=contact_id, type=ntype,
                                channel=channel, recipient=recipient, title=title[:200], message=message,
                                status=status, error_message=error))


def notify_contacts(user, request_id, ntype, subject, text):
    """Send one email to each emergency contact and persist each delivery result."""
    contacts = list(user.contacts)
    attempts = [(contact, contact.email) for contact in contacts]
    summary = {"total": len(attempts), "sent": 0, "failed": 0,
               "not_configured": 0, "contacts": len(contacts)}
    if not attempts:
        return summary

    def deliver(attempt):
        contact, recipient = attempt
        if not recipient:
            return "failed", "Contact has no email address. Edit this contact and add an email."
        body = f"Hello {contact.name},\n\n{text}\n\n- {app.config['APP_NAME']}"
        return send_email(recipient, subject, body)

    with ThreadPoolExecutor(max_workers=min(8, len(attempts))) as pool:
        results = list(pool.map(deliver, attempts))
    for (contact, recipient), (status, error) in zip(attempts, results):
        add_notification(user.id, ntype, subject, text, request_id=request_id, channel="email", status=status,
                         recipient=recipient, contact_id=contact.id, error=error)
        summary[status] = summary.get(status, 0) + 1
    db.session.commit()
    return summary


def describe_delivery(summary):
    """Plain-language, truthful description of what happened to contact notifications."""
    if summary["contacts"] == 0:
        return "You have no emergency contacts, so nobody was notified."
    if summary["sent"] and not summary["failed"] and not summary["not_configured"]:
        return f"All {summary['sent']} notification(s) to your contacts were accepted for delivery."
    if summary["sent"]:
        return (f"{summary['sent']} of {summary['total']} notification(s) were accepted for delivery; "
                f"{summary['failed']} failed and {summary['not_configured']} could not be sent "
                "because email is not configured.")
    if summary["not_configured"] == summary["total"]:
        return "Email delivery is not configured on this server, so NO message was sent to your contacts."
    return f"No notification could be delivered ({summary['failed']} failed). Your contacts were NOT informed."


def get_live_share(user_id):
    """The user's current live share, or None."""
    share = db.session.execute(
        db.select(LocationShare).where(LocationShare.user_id == user_id, LocationShare.is_active.is_(True))
        .order_by(LocationShare.id.desc())).scalars().first()
    return share if share and share.is_live else None


def stop_user_shares(user_id, request_id=None):
    """Deactivate live shares (all of them, or only the ones linked to one SOS). Does not commit."""
    query = db.select(LocationShare).where(LocationShare.user_id == user_id, LocationShare.is_active.is_(True))
    if request_id is not None:
        query = query.where(LocationShare.request_id == request_id)
    for share in db.session.execute(query).scalars():
        share.is_active = False
        share.stopped_at = utcnow()


def create_share(user, hours, request_id=None, created_at=None):
    """Replace any older link with a fresh one. Does not commit."""
    stop_user_shares(user.id)
    created = created_at or utcnow()
    share = LocationShare(user_id=user.id, request_id=request_id, token=secrets.token_hex(24),
                          expires_at=created + timedelta(hours=hours), created_at=created)
    db.session.add(share)
    return share


def track_url(share):
    return public_url(url_for("track_page", token=share.token))


def first_name(name):
    return (name or "").split(" ")[0] if name else ""


# PUBLIC PAGES
@app.route("/")
def home():
    return render_template("home.html", helplines=HELPLINES[:4])


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/contact")
def contact():
    return render_template("contact.html")


@app.route("/resources")
def resources():
    return render_template("resources.html", helplines=HELPLINES, guides=SAFETY_GUIDES)


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    feedback_form = FeedbackForm()
    if request.method == "GET" and current_user.is_authenticated:
        feedback_form.name.data = current_user.name
        feedback_form.email.data = current_user.email
    if feedback_form.validate_on_submit():
        db.session.add(Feedback(
            user_id=current_user.id if current_user.is_authenticated else None,
            name=clean_text(feedback_form.name.data),
            email=feedback_form.email.data.strip().lower(),
            category=feedback_form.category.data,
            rating=int(feedback_form.rating.data),
            feedback=feedback_form.feedback.data.strip(),
        ))
        db.session.commit()
        flash("Thank you! Your feedback was submitted.", "success")
        return redirect(url_for("feedback"))
    feedback_items = db.session.execute(
        db.select(Feedback).order_by(Feedback.created_at.desc()).limit(20)).scalars().all()
    return render_template("feedback.html", form=feedback_form, feedback_items=feedback_items)


# LOGIN / REGISTRATION
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    login_form = LoginForm()
    if login_form.validate_on_submit():
        email = login_form.email.data.strip().lower()
        if login_blocked(email):
            flash("Too many failed attempts. Please wait a few minutes and try again.", "danger")
            return render_template("login.html", form=login_form), 429
        user = check_existing_user(email)
        # One generic message for "no such account" and "wrong password" so emails can't be probed.
        if user and check_password_hash(user.password_hash, login_form.password.data):
            if not user.is_active:
                flash("This account has been disabled. Please contact support.", "danger")
                return render_template("login.html", form=login_form)
            clear_failed_logins(email)
            login_user(user, remember=login_form.remember.data)
            user.last_login_at = utcnow()
            db.session.commit()
            flash("Login successful!", "success")
            return redirect(safe_next_url() or url_for("dashboard"))
        record_failed_login(email)
        flash("Incorrect email or password.", "danger")
    return render_template("login.html", form=login_form)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    register_form = RegisterForm()
    if register_form.validate_on_submit():
        email = register_form.email.data.strip().lower()
        if check_existing_user(email):
            flash("An account with this email already exists. Please login.", "info")
            return redirect(url_for("login", next=safe_next_url()))
        user = User(
            email=email,
            name=clean_text(register_form.full_name.data),
            phone=clean_phone(register_form.phone.data),
            password_hash=generate_password_hash(register_form.password.data),
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("An account with this email already exists. Please login.", "info")
            return redirect(url_for("login", next=safe_next_url()))
        login_user(user)
        flash("Welcome! Add at least one emergency contact so your SOS can reach someone.", "success")
        return redirect(url_for("contacts_list"))
    return render_template("register.html", form=register_form)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


# PASSWORD RESET (needs working SMTP; otherwise the page says so honestly)
def reset_serializer():
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="password-reset")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for("profile"))
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        if not smtp_configured():
            flash("Email is not configured on this server, so a reset link cannot be sent. "
                  "Please contact the administrator.", "warning")
            return redirect(url_for("login"))
        user = check_existing_user(form.email.data)
        if user and user.is_active:
            # The last characters of the current hash make the link single-use.
            token = reset_serializer().dumps({"id": user.id, "h": user.password_hash[-10:]})
            link = public_url(url_for("reset_password", token=token))
            send_email(user.email, f"{app.config['APP_NAME']} password reset",
                       f"Hello {user.name},\n\nUse this link to set a new password (valid for 1 hour):\n{link}\n\n"
                       "If you did not ask for this, ignore this email.")
        flash("If an account exists for that email, a reset link has been sent. It is valid for 1 hour.", "info")
        return redirect(url_for("login"))
    return render_template("forgot_password.html", form=form)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        data = reset_serializer().loads(token, max_age=3600)
        user = db.session.get(User, int(data["id"]))
        if not user or not user.is_active or user.password_hash[-10:] != data["h"]:
            raise BadSignature("stale")
    except (BadSignature, SignatureExpired, KeyError, ValueError, TypeError):
        flash("That reset link is invalid or has expired. Please request a new one.", "danger")
        return redirect(url_for("forgot_password"))
    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.password_hash = generate_password_hash(form.password.data)
        db.session.commit()
        flash("Password updated. You can now log in.", "success")
        return redirect(url_for("login"))
    return render_template("reset_password.html", form=form)


# ACCOUNT
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    profile_form = ProfileForm(obj=current_user, prefix="p")
    password_form = ChangePasswordForm(prefix="c")
    if "p-submit" in request.form and profile_form.validate_on_submit():
        current_user.name = clean_text(profile_form.name.data)
        current_user.phone = clean_phone(profile_form.phone.data)
        current_user.address = clean_text(profile_form.address.data) or None
        db.session.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    if "c-submit" in request.form and password_form.validate_on_submit():
        if not check_password_hash(current_user.password_hash, password_form.current_password.data):
            password_form.current_password.errors.append("Current password is incorrect.")
        else:
            current_user.password_hash = generate_password_hash(password_form.new_password.data)
            db.session.commit()
            flash("Password changed.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html", form=profile_form, password_form=password_form)


@app.route("/dashboard")
@login_required
def dashboard():
    contact_count = db.session.scalar(db.select(db.func.count(EmergencyContact.id)).where(
        EmergencyContact.user_id == current_user.id))
    active_sos = db.session.execute(
        db.select(EmergencyRequest).where(EmergencyRequest.user_id == current_user.id,
                                          EmergencyRequest.status.in_(("Active", "Acknowledged")))
        .order_by(EmergencyRequest.id.desc())).scalars().first()
    recent_sos = db.session.execute(
        db.select(EmergencyRequest).where(EmergencyRequest.user_id == current_user.id)
        .order_by(EmergencyRequest.created_at.desc()).limit(3)).scalars().all()
    recent_reports = db.session.execute(
        db.select(IncidentReport).where(IncidentReport.user_id == current_user.id)
        .order_by(IncidentReport.created_at.desc()).limit(3)).scalars().all()
    return render_template("dashboard.html", contact_count=contact_count, active_sos=active_sos,
                           recent_sos=recent_sos, recent_reports=recent_reports,
                           share=get_live_share(current_user.id))


# EMERGENCY CONTACTS
def get_own_contact(contact_id):
    contact = db.session.get(EmergencyContact, contact_id)
    if not contact or contact.user_id != current_user.id:
        abort(404)
    return contact


def save_contact(contact, form):
    """Validate duplicates/limits and store a contact. Returns True on success."""
    phone = clean_phone(form.phone.data)
    duplicate = db.session.scalar(db.select(EmergencyContact.id).where(
        EmergencyContact.user_id == current_user.id, EmergencyContact.phone == phone,
        EmergencyContact.id != (contact.id or 0)))
    if duplicate:
        form.phone.errors.append("You already have a contact with this phone number.")
        return False
    if contact.id is None:
        total = db.session.scalar(db.select(db.func.count(EmergencyContact.id)).where(
            EmergencyContact.user_id == current_user.id))
        if total >= MAX_CONTACTS:
            form.name.errors.append(f"You can store at most {MAX_CONTACTS} contacts.")
            return False
    contact.user_id = current_user.id
    contact.name = clean_text(form.name.data)
    contact.relationship_type = form.relationship.data
    contact.phone = phone
    contact.email = (form.email.data or "").strip().lower() or None
    if form.is_primary.data:
        for other in db.session.execute(db.select(EmergencyContact).where(
                EmergencyContact.user_id == current_user.id, EmergencyContact.is_primary.is_(True))).scalars():
            other.is_primary = False
    contact.is_primary = bool(form.is_primary.data)
    db.session.add(contact)
    db.session.commit()
    return True


@app.route("/contacts")
@login_required
def contacts_list():
    contacts = db.session.execute(db.select(EmergencyContact).where(EmergencyContact.user_id == current_user.id)
                                  .order_by(EmergencyContact.is_primary.desc(), EmergencyContact.id)).scalars().all()
    return render_template("emergency_contacts.html", contacts=contacts, max_contacts=MAX_CONTACTS,
                           smtp_ok=smtp_configured())


@app.route("/contacts/new", methods=["GET", "POST"])
@login_required
def contact_new():
    form = EmergencyContactForm()
    if form.validate_on_submit() and save_contact(EmergencyContact(), form):
        flash("Emergency contact added.", "success")
        return redirect(url_for("contacts_list"))
    return render_template("contact_form.html", form=form, mode="new")


@app.route("/contacts/<int:contact_id>/edit", methods=["GET", "POST"])
@login_required
def contact_edit(contact_id):
    contact = get_own_contact(contact_id)
    form = EmergencyContactForm(obj=contact)
    if request.method == "GET":
        form.relationship.data = contact.relationship_type
    if form.validate_on_submit() and save_contact(contact, form):
        flash("Emergency contact updated.", "success")
        return redirect(url_for("contacts_list"))
    return render_template("contact_form.html", form=form, mode="edit", contact=contact)


@app.route("/contacts/<int:contact_id>/delete", methods=["POST"])
@login_required
def contact_delete(contact_id):
    contact = get_own_contact(contact_id)
    name = contact.name
    db.session.delete(contact)
    db.session.commit()
    flash(f'Contact "{name}" deleted.', "info")
    return redirect(url_for("contacts_list"))


@app.route("/contacts/<int:contact_id>/test", methods=["POST"])
@login_required
def contact_test(contact_id):
    """Send a clearly labelled TEST message so the user can confirm real delivery."""
    contact = get_own_contact(contact_id)
    text = (f"This is a TEST message from {current_user.name}. They added you as an emergency contact "
            f"in {app.config['APP_NAME']}. No action is needed.")
    results = []
    status, error = send_email(contact.email, "TEST: emergency contact check", f"Hello {contact.name},\n\n{text}")
    add_notification(current_user.id, "system", "Test message", text, channel="email", status=status,
                     recipient=contact.email, contact_id=contact.id, error=error)
    results.append(f"Email: {status}" + (f" ({error})" if error else ""))
    db.session.commit()
    flash(f"Test result for {contact.name} - " + " | ".join(results),
          "success" if any(": sent" in r for r in results) else "warning")
    return redirect(url_for("contacts_list"))


# EMERGENCY SOS
def get_own_emergency(request_id):
    item = db.session.get(EmergencyRequest, request_id)
    if not item or item.user_id != current_user.id:
        abort(404)
    return item


@app.route("/emergency")
@login_required
def emergency():
    sos_form = EmergencyRequestForm()
    active = db.session.execute(
        db.select(EmergencyRequest).where(EmergencyRequest.user_id == current_user.id,
                                          EmergencyRequest.status.in_(("Active", "Acknowledged")))
        .order_by(EmergencyRequest.id.desc())).scalars().first()
    recent = db.session.execute(
        db.select(EmergencyRequest).where(EmergencyRequest.user_id == current_user.id)
        .order_by(EmergencyRequest.created_at.desc()).limit(5)).scalars().all()
    contact_count = db.session.scalar(db.select(db.func.count(EmergencyContact.id)).where(
        EmergencyContact.user_id == current_user.id))
    return render_template("emergency.html", form=sos_form, active=active, recent=recent,
                           contact_count=contact_count, share=get_live_share(current_user.id),
                           local_url=app_url_is_local())


@app.route("/emergency/trigger", methods=["POST"])
@login_required
def emergency_trigger():
    """JSON endpoint called by static/js/sos.js after the 5 second cancellable countdown."""
    data = request.get_json(silent=True) or {}
    lat, lon, accuracy = parse_coords(data.get("lat"), data.get("lon"), data.get("accuracy"))
    has_location = lat is not None
    message = clean_text(str(data.get("message") or ""))
    if len(message) > 300:
        return jsonify(ok=False, error="Message is too long (max 300 characters)."), 422
    message = message or DEFAULT_SOS_MESSAGE
    share_live = bool(data.get("share_live"))

    recent = db.session.scalar(db.select(EmergencyRequest.id).where(
        EmergencyRequest.user_id == current_user.id, EmergencyRequest.created_at > utcnow() - timedelta(seconds=30)))
    if recent:
        return jsonify(ok=False, error="An SOS was just recorded. Please wait a few seconds.",
                       request_id=recent), 429

    now = utcnow()
    sos = EmergencyRequest(user_id=current_user.id, latitude=lat, longitude=lon, accuracy_m=accuracy,
                           message=message, status="Active", created_at=now)
    db.session.add(sos)
    try:
        db.session.flush()
        if has_location:
            db.session.add(EmergencyLocation(user_id=current_user.id, request_id=sos.id, latitude=lat,
                                             longitude=lon, accuracy_m=accuracy, source="sos", created_at=now))
        share = None
        if share_live and current_user.contacts:
            share = create_share(current_user, 6, request_id=sos.id, created_at=now)
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Could not store SOS")
        return jsonify(ok=False, error="The SOS could not be stored. Call 112 now."), 500

    lines = [f'{current_user.name} has triggered an SOS alert: "{message}"',
             f"Phone: {current_user.phone}",
             f"Time: {ist_filter(now)} IST"]
    if has_location:
        lines.append(f"Location: {maps_link(lat, lon)}" + (f" (accuracy about {round(accuracy)} m)" if accuracy else ""))
    else:
        lines.append("Location: NOT AVAILABLE (the device could not provide GPS)")
    if share:
        lines.append(f"Live location (6 hours): {track_url(share)}")
    lines.append("If you cannot reach her, call 112 immediately.")
    text = "\n".join(lines)

    summary = notify_contacts(current_user, sos.id, "emergency", f"SOS ALERT from {current_user.name}", text)
    result = describe_delivery(summary)
    add_notification(current_user.id, "emergency", f"SOS #{sos.id} recorded", result, request_id=sos.id)
    db.session.commit()
    return jsonify(ok=True, request_id=sos.id, has_location=has_location, tracking=bool(share),
                   delivered=summary["sent"], attempts=summary["total"],
                   summary=f"SOS recorded. {result} This app does not contact the police automatically - call 112 now.",
                   redirect=url_for("emergency_detail", request_id=sos.id))


@app.route("/emergency/<int:request_id>/status", methods=["POST"])
@login_required
def emergency_status(request_id):
    """The user closes their own SOS: 'Resolved' (I am safe) or 'Cancelled' (false alarm)."""
    item = get_own_emergency(request_id)
    new_status = request.form.get("status", "")
    if new_status not in ("Resolved", "Cancelled"):
        flash("Invalid status.", "danger")
        return redirect(url_for("emergency"))
    if not item.is_open:
        flash("That SOS is already closed.", "warning")
        return redirect(url_for("emergency_detail", request_id=item.id))
    item.status = new_status
    item.resolved_at = utcnow()
    stop_user_shares(current_user.id, request_id=item.id)
    db.session.commit()
    label = "is now safe" if new_status == "Resolved" else "says the SOS was a false alarm"
    summary = notify_contacts(current_user, item.id, "incident", f"UPDATE: {current_user.name} {label}",
                              f"{current_user.name} {label}. SOS #{item.id} is closed. Thank you for your concern.")
    add_notification(current_user.id, "incident", f"SOS #{item.id} closed",
                     f"You marked it as {new_status}. " + describe_delivery(summary), request_id=item.id)
    db.session.commit()
    flash(f"SOS closed as {new_status}. " + describe_delivery(summary), "success")
    return redirect(url_for("emergency_detail", request_id=item.id))


@app.route("/emergency/history")
@login_required
def emergency_history():
    page = db.paginate(db.select(EmergencyRequest).where(EmergencyRequest.user_id == current_user.id)
                       .order_by(EmergencyRequest.created_at.desc()),
                       page=request.args.get("page", 1, type=int), per_page=USER_PAGE_SIZE, error_out=False)
    return render_template("emergency_history.html", page=page)


@app.route("/emergency/<int:request_id>")
@login_required
def emergency_detail(request_id):
    item = get_own_emergency(request_id)
    deliveries = [n for n in item.notifications if n.channel == "email"]
    points = [[loc.latitude, loc.longitude] for loc in item.locations]
    return render_template("emergency_detail.html", item=item, deliveries=deliveries, points=points,
                           share=get_live_share(current_user.id))


# LOCATION SHARING
@app.route("/location")
@login_required
def location():
    share = get_live_share(current_user.id)
    last_point = db.session.execute(
        db.select(EmergencyLocation).where(EmergencyLocation.user_id == current_user.id)
        .order_by(EmergencyLocation.id.desc())).scalars().first()
    contact_count = db.session.scalar(db.select(db.func.count(EmergencyContact.id)).where(
        EmergencyContact.user_id == current_user.id))
    return render_template("location.html", form=LocationShareForm(), share=share,
                           share_link=track_url(share) if share else None, last_point=last_point,
                           contact_count=contact_count, local_url=app_url_is_local())


@app.route("/location/share/start", methods=["POST"])
@login_required
def location_share_start():
    form = LocationShareForm()
    if not form.validate_on_submit():
        for errors in form.errors.values():
            for error in errors:
                flash(error, "danger")
        return redirect(url_for("location"))
    if not current_user.contacts:
        flash("Add at least one emergency contact before sharing your location.", "warning")
        return redirect(url_for("contact_new"))
    hours = int(form.duration.data)
    share = create_share(current_user, hours)
    db.session.commit()
    link = track_url(share)
    text = (f"{current_user.name} is sharing their live location with you until "
            f"{ist_filter(share.expires_at)} IST.\nOpen this link to see where they are: {link}")
    summary = notify_contacts(current_user, None, "safety", f"Live location from {current_user.name}", text)
    result = describe_delivery(summary)
    add_notification(current_user.id, "safety", "Live location sharing started",
                     f"Link valid until {ist_filter(share.expires_at)} IST. {result}")
    db.session.commit()
    flash(f"Location sharing is ON. {result}" + ("" if summary["sent"] else " Copy the link below and send it yourself."),
          "success" if summary["sent"] else "warning")
    return redirect(url_for("location"))


@app.route("/location/share/stop", methods=["POST"])
@login_required
def location_share_stop():
    stop_user_shares(current_user.id)
    db.session.commit()
    flash("Location sharing stopped. The old link no longer works.", "success")
    return redirect(url_for("location"))


@app.route("/location/update", methods=["POST"])
@login_required
def location_update():
    """Save a GPS point. Only accepted while the user has an active, consented share."""
    share = get_live_share(current_user.id)
    if not share:
        return jsonify(ok=False, error="Location sharing is off.", sharing=False), 403
    data = request.get_json(silent=True) or {}
    lat, lon, accuracy = parse_coords(data.get("lat"), data.get("lon"), data.get("accuracy"))
    if lat is None:
        return jsonify(ok=False, error="Invalid coordinates."), 422
    db.session.add(EmergencyLocation(user_id=current_user.id, request_id=share.request_id, latitude=lat,
                                     longitude=lon, accuracy_m=accuracy, source="share"))
    db.session.execute(db.delete(EmergencyLocation).where(
        EmergencyLocation.user_id == current_user.id, EmergencyLocation.source == "share",
        EmergencyLocation.created_at < utcnow() - timedelta(days=30)))
    db.session.commit()
    return jsonify(ok=True)


TOKEN_PATTERN = re.compile(r"^[a-f0-9]{48}$")


def find_public_share(token):
    if not TOKEN_PATTERN.match(token or ""):
        return None
    share = db.session.execute(db.select(LocationShare).where(LocationShare.token == token)).scalar_one_or_none()
    if share and share.is_live and share.user.is_active:
        return share
    return None


def no_index(response):
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/track/<token>")
def track_page(token):
    share = find_public_share(token)
    if not share:
        return no_index(app.make_response(render_template("track.html", share=None, token=None))), 410
    return no_index(app.make_response(render_template("track.html", share=share, token=token)))


@app.route("/track/<token>/data")
def track_data(token):
    """Public JSON for trusted contacts. The token is the only credential; it expires and can be revoked."""
    share = find_public_share(token)
    if not share:
        return no_index(jsonify(ok=False, error="This link has expired or sharing was stopped.")), 410
    point = db.session.execute(
        db.select(EmergencyLocation).where(EmergencyLocation.user_id == share.user_id,
                                           EmergencyLocation.created_at >= share.created_at)
        .order_by(EmergencyLocation.id.desc())).scalars().first()
    payload = {"ok": True, "name": share.user.name, "has_location": point is not None,
               "expires": ist_filter(share.expires_at)}
    if share.request:
        payload["sos_status"] = share.request.status
        payload["sos_message"] = share.request.message
    if point:
        payload.update(lat=point.latitude, lon=point.longitude, accuracy=point.accuracy_m,
                       updated=ist_filter(point.created_at, "%d %b %Y, %I:%M:%S %p"), maps_url=point.maps_url)
    return no_index(jsonify(payload))


# INCIDENT REPORTS
def sniff_image(data):
    """Identify JPEG/PNG/WEBP from the file's own bytes (never trust the extension)."""
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def collect_images(form):
    """Validate uploaded images. Returns (list of IncidentImage, error string or None)."""
    files = [f for f in (form.images.data or []) if f and getattr(f, "filename", "")]
    if len(files) > MAX_IMAGES:
        return [], f"Please upload at most {MAX_IMAGES} images."
    images = []
    for upload in files:
        data = upload.read(MAX_IMAGE_BYTES + 1)
        if len(data) > MAX_IMAGE_BYTES:
            return [], f"{upload.filename} is larger than 5 MB."
        mime = sniff_image(data)
        if not mime:
            return [], f"{upload.filename} is not a valid JPG, PNG or WEBP image."
        name = secure_filename(upload.filename)[:100] or "image"
        images.append(IncidentImage(filename=name, mime_type=mime, size=len(data), data=data))
    return images, None


@app.route("/reports")
@login_required
def reports():
    page = db.paginate(db.select(IncidentReport).where(IncidentReport.user_id == current_user.id)
                       .order_by(IncidentReport.created_at.desc()),
                       page=request.args.get("page", 1, type=int), per_page=USER_PAGE_SIZE, error_out=False)
    return render_template("reports.html", page=page)


@app.route("/reports/new", methods=["GET", "POST"])
@login_required
def report_new():
    form = IncidentReportForm()
    if form.validate_on_submit():
        images, error = collect_images(form)
        if error:
            form.images.errors.append(error)
        else:
            lat, lon, _ = parse_coords(form.latitude.data, form.longitude.data)
            occurred = form.occurred_at.data.replace(tzinfo=IST) if form.occurred_at.data else None
            report = IncidentReport(
                user_id=current_user.id, incident_type=form.incident_type.data, title=clean_text(form.title.data),
                description=form.description.data.strip(), location_text=clean_text(form.location_text.data),
                latitude=lat, longitude=lon, occurred_at=occurred, images=images)
            db.session.add(report)
            db.session.flush()
            add_notification(current_user.id, "incident", f"Report #{report.id} submitted",
                             f'Your report "{report.title}" was received and is waiting for review.')
            db.session.commit()
            flash(f"Report #{report.id} submitted. You can track its status here.", "success")
            return redirect(url_for("report_detail", report_id=report.id))
    return render_template("report_form.html", form=form, max_images=MAX_IMAGES)


@app.route("/reports/<int:report_id>")
@login_required
def report_detail(report_id):
    report = db.session.get(IncidentReport, report_id)
    if not report or report.user_id != current_user.id:
        abort(404)
    return render_template("report_detail.html", report=report)


@app.route("/reports/<int:report_id>/image/<int:image_id>")
@login_required
def report_image(report_id, image_id):
    """Evidence images are private: owner or admin only."""
    report = db.session.get(IncidentReport, report_id)
    image = db.session.get(IncidentImage, image_id)
    if not report or not image or image.report_id != report.id:
        abort(404)
    if report.user_id != current_user.id and not current_user.is_admin:
        abort(404)
    response = Response(image.data, mimetype=image.mime_type)
    response.headers["Content-Disposition"] = "inline"
    response.headers["Cache-Control"] = "private, no-store"
    return response


# NOTIFICATIONS
@app.route("/notifications", methods=["GET", "POST"])
@login_required
def notifications():
    if request.method == "POST":
        action = request.form.get("action", "")
        base = db.select(Notification).where(Notification.user_id == current_user.id, Notification.channel == "in_app")
        if action == "read_all":
            for item in db.session.execute(base.where(Notification.is_read.is_(False))).scalars():
                item.is_read = True
            flash("All notifications marked as read.", "success")
        elif action == "clear_read":
            for item in db.session.execute(base.where(Notification.is_read.is_(True))).scalars():
                db.session.delete(item)
            flash("Read notifications cleared.", "success")
        db.session.commit()
        return redirect(url_for("notifications", tab=request.args.get("tab")))
    tab = "delivery" if request.args.get("tab") == "delivery" else "inbox"
    inbox = db.session.execute(db.select(Notification).where(
        Notification.user_id == current_user.id, Notification.channel == "in_app")
        .order_by(Notification.id.desc()).limit(100)).scalars().all()
    delivery = db.session.execute(db.select(Notification).options(joinedload(Notification.contact)).where(
        Notification.user_id == current_user.id, Notification.channel == "email")
        .order_by(Notification.id.desc()).limit(100)).scalars().all()
    unread_ids = {item.id for item in inbox if not item.is_read}
    if tab == "inbox" and unread_ids:  # opening the inbox marks everything as seen
        for item in inbox:
            item.is_read = True
        db.session.commit()
    return render_template("notifications.html", tab=tab, inbox=inbox, delivery=delivery, unread_ids=unread_ids,
                           smtp_ok=smtp_configured())


# ADMIN
# Every /admin route is protected by BOTH @login_required and @admin_required,
# so access is enforced on the server, never by hiding a link in a template.
def count_admins():
    return db.session.scalar(db.select(db.func.count(User.id)).where(User.is_admin.is_(True)))


def email_taken(email, exclude_id=None):
    query = db.select(User.id).where(User.email == email)
    if exclude_id is not None:
        query = query.where(User.id != exclude_id)
    return db.session.scalar(query) is not None


def get_or_404(model, object_id):
    item = db.session.get(model, object_id)
    if not item:
        abort(404)
    return item


@app.route("/admin")
@login_required
@admin_required
def admin_dashboard():
    def count(model, *conditions):
        return db.session.scalar(db.select(db.func.count(model.id)).where(*conditions)) or 0

    stats = {
        "users": count(User),
        "emergencies": count(EmergencyRequest),
        "active": count(EmergencyRequest, EmergencyRequest.status.in_(("Active", "Acknowledged"))),
        "resolved": count(EmergencyRequest, EmergencyRequest.status == "Resolved"),
        "reports": count(IncidentReport),
        "pending": count(IncidentReport, IncidentReport.status.in_(("Submitted", "Under Review"))),
        "feedback": count(Feedback),
    }
    average_rating = db.session.scalar(db.select(db.func.avg(Feedback.rating)))
    recent_sos = db.session.execute(db.select(EmergencyRequest).options(joinedload(EmergencyRequest.user))
                                    .order_by(EmergencyRequest.created_at.desc()).limit(5)).scalars().all()
    recent_reports = db.session.execute(db.select(IncidentReport).options(joinedload(IncidentReport.user))
                                        .order_by(IncidentReport.created_at.desc()).limit(5)).scalars().all()
    activity = sorted(
        [("SOS", item) for item in recent_sos] + [("Report", item) for item in recent_reports],
        key=lambda pair: as_utc(pair[1].created_at), reverse=True)[:8]
    delivery = dict(db.session.execute(
        db.select(Notification.status, db.func.count(Notification.id))
        .where(Notification.channel == "email").group_by(Notification.status)).all())
    return render_template("admin/dashboard.html", stats=stats, average_rating=average_rating,
                           activity=activity, delivery=delivery)


# ADMIN: USERS
@app.route("/admin/users")
@login_required
@admin_required
def admin_users():
    search = request.args.get("q", "").strip()
    query = db.select(User).order_by(User.created_at.desc())
    if search:
        like = f"%{search}%"
        query = query.where(db.or_(User.name.ilike(like), User.email.ilike(like), User.phone.ilike(like)))
    page = db.paginate(query, page=request.args.get("page", 1, type=int), per_page=ADMIN_PAGE_SIZE, error_out=False)
    return render_template("admin/users.html", page=page, search=search)


@app.route("/admin/users/<int:user_id>")
@login_required
@admin_required
def admin_user_detail(user_id):
    user = get_or_404(User, user_id)
    emergencies = db.session.execute(db.select(EmergencyRequest).where(EmergencyRequest.user_id == user.id)
                                     .order_by(EmergencyRequest.created_at.desc()).limit(20)).scalars().all()
    user_reports = db.session.execute(db.select(IncidentReport).where(IncidentReport.user_id == user.id)
                                      .order_by(IncidentReport.created_at.desc()).limit(20)).scalars().all()
    return render_template("admin/user_detail.html", user=user, emergencies=emergencies, user_reports=user_reports)


@app.route("/admin/users/new", methods=["GET", "POST"])
@login_required
@admin_required
def admin_user_new():
    form = AdminUserForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if email_taken(email):
            form.email.errors.append("A user with this email already exists.")
        elif not form.password.data:
            form.password.errors.append("A password is required for a new user.")
        else:
            user = User(name=clean_text(form.name.data), email=email, phone=clean_phone(form.phone.data),
                        address=clean_text(form.address.data) or None,
                        password_hash=generate_password_hash(form.password.data),
                        is_admin=bool(form.is_admin.data), is_active=bool(form.is_active.data))
            db.session.add(user)
            db.session.commit()
            flash(f'User "{user.name}" added.', "success")
            return redirect(url_for("admin_users"))
    return render_template("admin/user_form.html", form=form, mode="new", user=None)


@app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def admin_user_edit(user_id):
    user = get_or_404(User, user_id)
    form = AdminUserForm(obj=user)
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        wants_admin = bool(form.is_admin.data)
        wants_active = bool(form.is_active.data)
        if email_taken(email, exclude_id=user.id):
            form.email.errors.append("A user with this email already exists.")
        elif user.is_admin and not wants_admin and count_admins() <= 1:
            flash("You can't remove admin access from the last remaining admin.", "danger")
        elif user.id == current_user.id and not wants_active:
            flash("You can't disable your own account.", "danger")
        else:
            user.name = clean_text(form.name.data)
            user.email = email
            user.phone = clean_phone(form.phone.data)
            user.address = clean_text(form.address.data) or None
            user.is_admin = wants_admin
            user.is_active = wants_active
            if form.password.data:
                user.password_hash = generate_password_hash(form.password.data)
            db.session.commit()
            flash(f'User "{user.name}" updated.', "success")
            return redirect(url_for("admin_users"))
    return render_template("admin/user_form.html", form=form, mode="edit", user=user)


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@login_required
@admin_required
def admin_user_delete(user_id):
    user = get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You can't delete your own account from the admin panel.", "danger")
        return redirect(url_for("admin_users"))
    if user.is_admin and count_admins() <= 1:
        flash("You can't delete the last remaining admin.", "danger")
        return redirect(url_for("admin_users"))
    name = user.name
    # Personal safety data (contacts, SOS history, locations, reports) is deleted with the account.
    db.session.execute(db.update(EmergencyRequest).where(EmergencyRequest.handled_by_id == user.id)
                       .values(handled_by_id=None))
    db.session.execute(db.update(Feedback).where(Feedback.user_id == user.id).values(user_id=None))
    db.session.delete(user)
    db.session.commit()
    flash(f'User "{name}" and all of their safety data were deleted.', "info")
    return redirect(url_for("admin_users"))


# ADMIN: EMERGENCIES
def filtered_emergencies_query():
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    query = (db.select(EmergencyRequest).join(User, EmergencyRequest.user_id == User.id)
             .options(joinedload(EmergencyRequest.user)).order_by(EmergencyRequest.created_at.desc()))
    if search:
        like = f"%{search}%"
        conditions = [User.name.ilike(like), User.email.ilike(like), User.phone.ilike(like),
                      EmergencyRequest.message.ilike(like)]
        if search.isdigit() and len(search) < 10:
            conditions.append(EmergencyRequest.id == int(search))
        query = query.where(db.or_(*conditions))
    if status:
        query = query.where(EmergencyRequest.status == status)
    return query, search, status


@app.route("/admin/emergencies")
@login_required
@admin_required
def admin_emergencies():
    query, search, status = filtered_emergencies_query()
    page = db.paginate(query, page=request.args.get("page", 1, type=int), per_page=ADMIN_PAGE_SIZE, error_out=False)
    return render_template("admin/emergencies.html", page=page, search=search, status=status,
                           statuses=EMERGENCY_STATUSES)


@app.route("/admin/emergencies/export.csv")
@login_required
@admin_required
def admin_emergencies_export():
    query, _, _ = filtered_emergencies_query()
    rows = db.session.execute(query).scalars().all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ID", "User", "Phone", "Email", "Status", "Latitude", "Longitude", "Accuracy (m)", "Message",
                     "Admin note", "Created (IST)", "Closed (IST)"])
    for item in rows:
        writer.writerow([csv_safe(v) for v in (
            item.id, item.user.name, item.user.phone, item.user.email, item.status, item.latitude, item.longitude,
            item.accuracy_m, item.message, item.admin_note, ist_filter(item.created_at),
            ist_filter(item.resolved_at) if item.resolved_at else "")])
    return Response("\ufeff" + buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=emergencies.csv"})


@app.route("/admin/emergencies/<int:request_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_emergency_detail(request_id):
    item = get_or_404(EmergencyRequest, request_id)
    form = AdminEmergencyStatusForm(obj=item)
    if form.validate_on_submit():
        item.status = form.status.data
        item.admin_note = clean_text(form.admin_note.data) or None
        item.handled_by_id = current_user.id
        if item.is_open:
            item.resolved_at = None
        else:
            item.resolved_at = item.resolved_at or utcnow()
            stop_user_shares(item.user_id, request_id=item.id)
        add_notification(item.user_id, "incident", f"SOS #{item.id} updated by an administrator",
                         f"Status: {item.status}." + (f" Note: {item.admin_note}" if item.admin_note else ""),
                         request_id=item.id)
        db.session.commit()
        flash(f"SOS #{item.id} marked as {item.status}.", "success")
        return redirect(url_for("admin_emergency_detail", request_id=item.id))
    deliveries = [n for n in item.notifications if n.channel == "email"]
    points = [[loc.latitude, loc.longitude] for loc in item.locations]
    return render_template("admin/emergency_detail.html", item=item, form=form, deliveries=deliveries, points=points)


@app.route("/admin/emergencies/<int:request_id>/delete", methods=["POST"])
@login_required
@admin_required
def admin_emergency_delete(request_id):
    item = get_or_404(EmergencyRequest, request_id)
    db.session.execute(db.delete(EmergencyLocation).where(EmergencyLocation.request_id == item.id))
    db.session.execute(db.delete(Notification).where(Notification.request_id == item.id))
    db.session.execute(db.delete(LocationShare).where(LocationShare.request_id == item.id))
    db.session.delete(item)
    db.session.commit()
    flash(f"SOS #{request_id} deleted.", "info")
    return redirect(url_for("admin_emergencies"))


# ADMIN: INCIDENT REPORTS
def filtered_reports_query():
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    incident_type = request.args.get("type", "").strip()
    query = (db.select(IncidentReport).join(User, IncidentReport.user_id == User.id)
             .options(joinedload(IncidentReport.user)).order_by(IncidentReport.created_at.desc()))
    if search:
        like = f"%{search}%"
        query = query.where(db.or_(IncidentReport.title.ilike(like), IncidentReport.description.ilike(like),
                                   IncidentReport.location_text.ilike(like), User.name.ilike(like),
                                   User.email.ilike(like)))
    if status:
        query = query.where(IncidentReport.status == status)
    if incident_type:
        query = query.where(IncidentReport.incident_type == incident_type)
    return query, search, status, incident_type


@app.route("/admin/reports")
@login_required
@admin_required
def admin_reports():
    query, search, status, incident_type = filtered_reports_query()
    page = db.paginate(query, page=request.args.get("page", 1, type=int), per_page=ADMIN_PAGE_SIZE, error_out=False)
    return render_template("admin/reports.html", page=page, search=search, status=status, incident_type=incident_type,
                           statuses=REPORT_STATUSES, types=INCIDENT_TYPES)


@app.route("/admin/reports/export.csv")
@login_required
@admin_required
def admin_reports_export():
    query, _, _, _ = filtered_reports_query()
    rows = db.session.execute(query).scalars().all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ID", "Reporter", "Phone", "Type", "Title", "Status", "Location", "Latitude", "Longitude",
                     "Description", "Admin note", "Occurred (IST)", "Submitted (IST)"])
    for item in rows:
        writer.writerow([csv_safe(v) for v in (
            item.id, item.user.name, item.user.phone, item.incident_type, item.title, item.status,
            item.location_text, item.latitude, item.longitude, item.description, item.admin_note,
            ist_filter(item.occurred_at) if item.occurred_at else "", ist_filter(item.created_at))])
    return Response("\ufeff" + buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=incident-reports.csv"})


@app.route("/admin/reports/<int:report_id>", methods=["GET", "POST"])
@login_required
@admin_required
def admin_report_detail(report_id):
    report = get_or_404(IncidentReport, report_id)
    form = AdminReportStatusForm(obj=report)
    if form.validate_on_submit():
        report.status = form.status.data
        report.admin_note = clean_text(form.admin_note.data) or None
        add_notification(report.user_id, "incident", f"Report #{report.id} updated",
                         f"Status: {report.status}." + (f" Note: {report.admin_note}" if report.admin_note else ""))
        db.session.commit()
        flash(f"Report #{report.id} marked as {report.status}.", "success")
        return redirect(url_for("admin_report_detail", report_id=report.id))
    return render_template("admin/report_detail.html", report=report, form=form)


@app.route("/admin/reports/<int:report_id>/delete", methods=["POST"])
@login_required
@admin_required
def admin_report_delete(report_id):
    report = get_or_404(IncidentReport, report_id)
    db.session.delete(report)
    db.session.commit()
    flash(f"Report #{report_id} deleted.", "info")
    return redirect(url_for("admin_reports"))


# ADMIN: FEEDBACK
@app.route("/admin/feedback")
@login_required
@admin_required
def admin_feedback():
    page = db.paginate(db.select(Feedback).order_by(Feedback.created_at.desc()),
                       page=request.args.get("page", 1, type=int), per_page=ADMIN_PAGE_SIZE, error_out=False)
    return render_template("admin/feedback.html", page=page)


@app.route("/admin/feedback/<int:feedback_id>/delete", methods=["POST"])
@login_required
@admin_required
def admin_feedback_delete(feedback_id):
    item = get_or_404(Feedback, feedback_id)
    db.session.delete(item)
    db.session.commit()
    flash("Feedback deleted.", "info")
    return redirect(url_for("admin_feedback"))


# ADMIN: NOTIFICATION DELIVERY LOG
@app.route("/admin/notifications")
@login_required
@admin_required
def admin_notifications():
    channel = request.args.get("channel", "")
    status = request.args.get("status", "")
    query = (db.select(Notification).options(joinedload(Notification.user), joinedload(Notification.contact))
             .where(Notification.channel == "email").order_by(Notification.id.desc()))
    if channel == "email":
        query = query.where(Notification.channel == channel)
    if status in ("sent", "failed", "not_configured"):
        query = query.where(Notification.status == status)
    page = db.paginate(query, page=request.args.get("page", 1, type=int), per_page=ADMIN_PAGE_SIZE, error_out=False)
    return render_template("admin/notifications.html", page=page, channel=channel, status=status,
                           smtp_ok=smtp_configured())


# ERROR HANDLERS
def wants_json():
    return request.is_json or request.headers.get("X-Requested-With") == "fetch"


@app.errorhandler(CSRFError)
def csrf_error(error):
    if wants_json():
        return jsonify(ok=False, error="Your session expired. Refresh the page and try again."), 400
    flash("Your session expired or the form was invalid. Please try again.", "warning")
    return redirect(request.referrer or url_for("home"))


@app.errorhandler(404)
def page_not_found(error):
    if wants_json():
        return jsonify(ok=False, error="Not found."), 404
    return render_template("error.html", code=404, title="Page not found",
                           message="We couldn't find that page."), 404


@app.errorhandler(413)
def too_large(error):
    flash("The upload was too large. Use at most 3 images of up to 5 MB each.", "danger")
    return redirect(request.referrer or url_for("reports"))


@app.errorhandler(500)
def internal_server_error(error):
    db.session.rollback()
    if wants_json():
        return jsonify(ok=False, error="Something went wrong. If you are in danger, call 112."), 500
    return render_template("error.html", code=500, title="Something went wrong",
                           message="Please try again. If you are in danger, call 112."), 500


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_ENV") != "production")
