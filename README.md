# SafeHer — Women Safety System

A Flask-based women safety application with emergency SOS, GPS sharing, trusted contacts, incident reporting, safety resources and an admin dashboard.

## Features
- User registration, login, profile and password reset (password reset requires SMTP).
- SOS with a cancellable countdown, browser GPS and emergency-contact email alerts.
- Emergency contacts with email-only test messages and delivery history.
- Consent-based live-location links with expiry and stop controls.
- Incident reports with optional GPS and image uploads.
- India emergency helplines and safety resources.
- Admin dashboard, user management, incident review and email delivery log.

## Important safety limitation
This application does **not** contact police, ambulance or emergency services automatically. In an emergency, call **112** yourself. Email acceptance by an SMTP server is not proof that a recipient received or read the message. Keep this app as an additional notification aid, not the only emergency plan.

## Local setup
1. Install Python 3.10 or newer.
2. Create and activate a virtual environment.
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and fill in the values.
5. Start the server:
   ```bash
   python main.py
   ```

On Windows, use `copy .env.example .env`; on macOS/Linux, use `cp .env.example .env`. Geolocation requires localhost or HTTPS and browser permission.

## Supabase PostgreSQL setup
1. Create a Supabase project and set a strong database password.
2. In Supabase **Project Settings → Database**, copy the PostgreSQL connection string. Prefer the **Session pooler** connection string for hosted deployments where direct IPv6 connectivity may not be available.
3. Set the complete connection string as `DATABASE_URL` (preferred) or `SUPABASE`. Example format:
   ```text
   postgresql://postgres.<project-ref>:<password>@<pooler-host>:5432/postgres
   ```
4. The application normalizes `postgres://` URLs and requires SSL for PostgreSQL connections.
5. On startup, `db.create_all()` creates missing tables. It does **not** migrate existing table structures. Back up production data before schema changes and use a migration tool for future schema updates.

Never commit a real database URL or password. URL-encode special characters in the database password before placing it in a connection URI.

## Email-only notifications (SMTP)
Twilio has been removed. Emergency alerts, contact test messages and password-reset links use SMTP email only. Every contact must have a valid email address.

For Gmail, enable 2-Step Verification and create a Google **App Password**. Use the App Password, not your normal Google account password. Some Google Workspace accounts may restrict App Passwords.

Required SMTP settings:
- `SMTP_HOST=smtp.gmail.com`
- `SMTP_PORT=587`
- `SMTP_ENCRYPTION=tls`
- `SMTP_USERNAME=your-account@gmail.com`
- `SMTP_PASSWORD=your-16-character-app-password`
- `SMTP_FROM_EMAIL=your-account@gmail.com`

`SMTP_ENCRYPTION` accepts `tls`, `ssl` or `none`. Use TLS/SSL with a trusted mail provider; `none` is not recommended outside local testing.

## Environment variables
| Variable | Required | Purpose |
|---|---|---|
| `SECRET_KEY` | Yes | Flask sessions, CSRF and reset tokens; use a long random secret. |
| `DATABASE_URL` or `SUPABASE` | Yes for production | Supabase PostgreSQL connection URI. `DATABASE_URL` takes precedence. |
| `SMTP_HOST` | For email | SMTP server hostname. |
| `SMTP_PORT` | For email | Usually 587 for STARTTLS or 465 for SSL. |
| `SMTP_ENCRYPTION` | For email | `tls`, `ssl` or `none`; defaults to `tls`. |
| `SMTP_USERNAME` | For email | SMTP login username. |
| `SMTP_PASSWORD` | For email | SMTP password or provider App Password. |
| `SMTP_FROM_EMAIL` | For email | Sender address accepted by the provider. |
| `APP_URL` | Recommended | Public HTTPS base URL used in links sent to contacts. |
| `ADMIN_EMAIL` | Recommended | Promotes an existing account or creates the initial admin when paired with `ADMIN_PASSWORD`. |
| `ADMIN_PASSWORD` | Recommended for initial admin | Strong initial admin password. |
| `SUPPORT_EMAIL` | Optional | Support address shown in the app. |
| `FLASK_ENV=production` | On server | Enables secure cookies and production startup behavior. |

## Tests
Install development dependencies and run the test suite:
```bash
pip install -r requirements-dev.txt
pytest
```

Tests use a temporary SQLite database by default and mock SMTP; they do not send real emails. To test against a dedicated PostgreSQL database, set `TEST_DATABASE_URL` before running pytest. **The test fixture drops and recreates the application's tables in that database, so never point it at production data.**

## Deployment
The included `Procfile` starts Gunicorn: `web: gunicorn main:app`. Configure all required environment variables in your hosting provider, especially `SECRET_KEY`, `DATABASE_URL` (or `SUPABASE`), SMTP settings and `APP_URL`. Set `FLASK_ENV=production`. Use HTTPS. The application intentionally raises a startup error in production if database initialization fails, rather than silently deploying with a broken database connection.

## Known limitations
- No SMS notifications; email is the only external notification channel.
- No automatic call or notification to police/ambulance.
- Browser live-location updates require the page to remain open and location permission to remain enabled.
- `create_all()` does not migrate existing schemas.
- SMTP `sent` means accepted by the configured SMTP server, not guaranteed inbox delivery.
