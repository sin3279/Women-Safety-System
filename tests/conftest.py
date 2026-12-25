import os
import sys
import tempfile

import pytest

# Configure the app BEFORE main.py is imported. Set TEST_DATABASE_URL to a PostgreSQL URL to test
# against Postgres/Supabase-compatible SQL; otherwise a temporary SQLite file is used.
_sqlite = os.path.join(tempfile.gettempdir(), "wss_test.sqlite")
os.environ["SECRET_KEY"] = "test-secret-key"
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{_sqlite}"
os.environ.pop("SUPABASE", None)
for key in ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM_EMAIL", "ADMIN_EMAIL", "ADMIN_PASSWORD", "FLASK_ENV"):
    os.environ.pop(key, None)
os.environ["APP_URL"] = "https://safeher.example.com"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main  # noqa: E402


@pytest.fixture()
def app():
    main.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with main.app.app_context():
        main.db.drop_all()
        main.db.create_all()
    main._failed_logins.clear()
    yield main.app
    with main.app.app_context():
        main.db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def outbox(monkeypatch):
    """Capture email instead of hitting a real SMTP server."""
    sent = {"email": [], "email_status": ("sent", None)}

    def fake_email(to, subject, body):
        sent["email"].append((to, subject, body))
        return sent["email_status"]

    monkeypatch.setattr(main, "send_email", fake_email)
    monkeypatch.setattr(main, "smtp_configured", lambda: True)
    return sent


def register(client, email="asha@example.com", name="Asha Rao", phone="+91 98765 43210", password="Secret123"):
    return client.post("/register", data={"full_name": name, "email": email, "phone": phone, "password": password,
                                          "confirm_password": password}, follow_redirects=True)


def login(client, email="asha@example.com", password="Secret123"):
    return client.post("/login", data={"email": email, "password": password}, follow_redirects=True)


def add_contact(client, name="Meera", phone="9876500001", email="meera@example.com", primary=True):
    data = {"name": name, "relationship": "Sister", "phone": phone, "email": email}
    if primary:
        data["is_primary"] = "y"
    return client.post("/contacts/new", data=data, follow_redirects=True)


def make_admin(email="admin@example.com", password="Admin1234"):
    with main.app.app_context():
        main.db.session.add(main.User(email=email, name="Admin", phone="+910000000001",
                                      password_hash=main.generate_password_hash(password), is_admin=True))
        main.db.session.commit()
    return email, password


@pytest.fixture()
def user_client(client):
    register(client)
    return client


@pytest.fixture()
def admin_client(app):
    email, password = make_admin()
    c = app.test_client()
    login(c, email, password)
    return c
