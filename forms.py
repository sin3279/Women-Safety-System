from flask_wtf import FlaskForm
from flask_wtf.file import FileAllowed, MultipleFileField
from wtforms import (
    BooleanField, DateTimeLocalField, EmailField, HiddenField, PasswordField, RadioField,
    SelectField, StringField, SubmitField, TextAreaField,
)
from wtforms.validators import DataRequired, Email, EqualTo, Length, Optional, ValidationError


def make_choices(*items):
    """Build (value, label) choices from plain strings."""
    return [(item, item) for item in items]


EMERGENCY_STATUSES = ("Active", "Acknowledged", "Resolved", "Cancelled")
REPORT_STATUSES = ("Submitted", "Under Review", "Action Taken", "Resolved", "Rejected")
INCIDENT_TYPES = ("Harassment", "Stalking", "Threat", "Unsafe Situation", "Assault", "Cyber Harassment", "Other")
RELATIONSHIPS = ("Mother", "Father", "Sister", "Brother", "Spouse / Partner", "Friend", "Relative", "Colleague", "Other")
SHARE_DURATIONS = ((1, "1 hour"), (3, "3 hours"), (6, "6 hours"), (12, "12 hours"))

# Digits with an optional leading +, 10-15 digits once spaces/dashes/brackets are removed.
PHONE_PATTERN = r"^\+?[0-9]{10,15}$"


def clean_phone(value):
    """'+91 98765-43210' -> '+919876543210'."""
    return "".join(ch for ch in (value or "") if ch not in " -()")


def phone_validator(form, field):
    """Validate the phone number after removing formatting characters."""
    import re
    if not re.match(PHONE_PATTERN, clean_phone(field.data)):
        raise ValidationError("Enter a valid phone number (10-15 digits, optional + prefix).")


def strong_password(form, field):
    """At least 8 characters with a letter and a number."""
    value = field.data or ""
    if field.data and (not any(c.isalpha() for c in value) or not any(c.isdigit() for c in value)):
        raise ValidationError("Use letters and numbers in your password.")


# ACCOUNT FORMS
class LoginForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Email()], render_kw={"autocomplete": "email"})
    password = PasswordField("Password", validators=[DataRequired()], render_kw={"autocomplete": "current-password"})
    remember = BooleanField("Remember me")
    submit = SubmitField("Login")


class RegisterForm(FlaskForm):
    full_name = StringField("Full Name", validators=[DataRequired(), Length(min=2, max=100)],
                            render_kw={"autocomplete": "name"})
    email = EmailField("Email Address", validators=[DataRequired(), Email(), Length(max=120)],
                       render_kw={"autocomplete": "email"})
    phone = StringField("Phone Number", validators=[DataRequired(), phone_validator],
                        render_kw={"autocomplete": "tel", "inputmode": "tel", "placeholder": "+91 98765 43210"})
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=100), strong_password],
                             render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField("Confirm Password", validators=[DataRequired(), EqualTo("password", "Passwords must match.")],
                                     render_kw={"autocomplete": "new-password"})
    submit = SubmitField("Create Account")


class ProfileForm(FlaskForm):
    name = StringField("Full Name", validators=[DataRequired(), Length(min=2, max=100)],
                       render_kw={"autocomplete": "name"})
    phone = StringField("Phone Number", validators=[DataRequired(), phone_validator],
                        render_kw={"autocomplete": "tel", "inputmode": "tel"})
    address = StringField("Home Address (optional)", validators=[Optional(), Length(max=255)],
                          render_kw={"autocomplete": "street-address"})
    submit = SubmitField("Save Profile")


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current Password", validators=[DataRequired()],
                                     render_kw={"autocomplete": "current-password"})
    new_password = PasswordField("New Password", validators=[DataRequired(), Length(min=8, max=100), strong_password],
                                 render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField("Confirm New Password",
                                     validators=[DataRequired(), EqualTo("new_password", "Passwords must match.")],
                                     render_kw={"autocomplete": "new-password"})
    submit = SubmitField("Change Password")


class ForgotPasswordForm(FlaskForm):
    email = EmailField("Email", validators=[DataRequired(), Email()], render_kw={"autocomplete": "email"})
    submit = SubmitField("Send Reset Link")


class ResetPasswordForm(FlaskForm):
    password = PasswordField("New Password", validators=[DataRequired(), Length(min=8, max=100), strong_password],
                             render_kw={"autocomplete": "new-password"})
    confirm_password = PasswordField("Confirm New Password",
                                     validators=[DataRequired(), EqualTo("password", "Passwords must match.")],
                                     render_kw={"autocomplete": "new-password"})
    submit = SubmitField("Set New Password")


# EMERGENCY CONTACTS
class EmergencyContactForm(FlaskForm):
    name = StringField("Contact Name", validators=[DataRequired(), Length(min=2, max=100)])
    relationship = SelectField("Relationship", choices=[("", "Select relationship")] + make_choices(*RELATIONSHIPS),
                               validators=[DataRequired()])
    phone = StringField("Phone Number", validators=[DataRequired(), phone_validator],
                        render_kw={"inputmode": "tel", "placeholder": "+91 98765 43210"})
    email = EmailField("Email (required for emergency alerts)", validators=[DataRequired(), Email(), Length(max=120)])
    is_primary = BooleanField("Make this my primary contact")
    submit = SubmitField("Save Contact")


# SOS / LOCATION
class EmergencyRequestForm(FlaskForm):
    """Optional message sent with an SOS. The SOS itself is triggered from JavaScript (JSON)."""
    message = TextAreaField("Message to your contacts (optional)", validators=[Optional(), Length(max=300)],
                            render_kw={"maxlength": 300, "rows": 2,
                                       "placeholder": "Leave empty to send the default message"})
    share_live = BooleanField("Also share a live-location link with my contacts", default=True)


class LocationShareForm(FlaskForm):
    duration = SelectField("Share for", choices=[(str(h), label) for h, label in SHARE_DURATIONS], default="6")
    consent = BooleanField("I consent to share my live location with my emergency contacts until I stop sharing "
                           "or the time runs out.", validators=[DataRequired(message="Consent is required to share your location.")])
    submit = SubmitField("Start Sharing")


# INCIDENT REPORTS
class IncidentReportForm(FlaskForm):
    incident_type = SelectField("Type of Incident", choices=[("", "Select type")] + make_choices(*INCIDENT_TYPES),
                                validators=[DataRequired()])
    title = StringField("Short Title", validators=[DataRequired(), Length(min=4, max=150)])
    occurred_at = DateTimeLocalField("When did it happen?", format="%Y-%m-%dT%H:%M", validators=[Optional()])
    location_text = StringField("Where did it happen?", validators=[DataRequired(), Length(max=250)],
                                render_kw={"placeholder": "Landmark, road or area"})
    latitude = HiddenField(validators=[Optional()])
    longitude = HiddenField(validators=[Optional()])
    description = TextAreaField("What happened?", validators=[DataRequired(), Length(min=10, max=3000)],
                                render_kw={"maxlength": 3000, "rows": 5})
    images = MultipleFileField("Supporting Images (optional, up to 3)",
                               validators=[Optional(), FileAllowed(["jpg", "jpeg", "png", "webp"], "Images only (JPG, PNG, WEBP).")])
    submit = SubmitField("Submit Report")


# FEEDBACK
class FeedbackForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired(), Length(max=100)], render_kw={"autocomplete": "name"})
    email = EmailField("Email", validators=[DataRequired(), Email(), Length(max=120)], render_kw={"autocomplete": "email"})
    category = SelectField(
        "Category",
        choices=[("", "Select Category")] + make_choices(
            "SOS Alerts", "Location Sharing", "Emergency Contacts", "Incident Reporting",
            "Safety Resources", "App Usability", "Other"),
        validators=[DataRequired()],
    )
    rating = RadioField("Rating", choices=[(str(i), "★") for i in range(1, 6)], validators=[DataRequired()])
    feedback = TextAreaField("Feedback", validators=[DataRequired(), Length(max=2000)],
                             render_kw={"maxlength": 2000})
    submit = SubmitField("Submit Feedback")


# ADMIN FORMS
class AdminUserForm(FlaskForm):
    """Admin add/edit user. Password is optional when editing (blank keeps the current one)
    and required when adding (checked in the route)."""
    name = StringField("Full Name", validators=[DataRequired(), Length(max=100)])
    email = EmailField("Email", validators=[DataRequired(), Email(), Length(max=120)],
                       render_kw={"autocomplete": "off"})
    phone = StringField("Phone Number", validators=[DataRequired(), phone_validator])
    address = StringField("Address", validators=[Optional(), Length(max=255)])
    password = PasswordField("Password", validators=[Optional(), Length(min=8, max=100), strong_password],
                             render_kw={"autocomplete": "new-password",
                                        "placeholder": "Leave blank to keep the current password"})
    is_active = BooleanField("Account active", default=True)
    is_admin = BooleanField("Admin access")
    submit = SubmitField("Save User")


class AdminEmergencyStatusForm(FlaskForm):
    status = SelectField("Status", choices=make_choices(*EMERGENCY_STATUSES), validators=[DataRequired()])
    admin_note = TextAreaField("Admin note (shown to the user)", validators=[Optional(), Length(max=500)],
                               render_kw={"rows": 2})
    submit = SubmitField("Update Status")


class AdminReportStatusForm(FlaskForm):
    status = SelectField("Status", choices=make_choices(*REPORT_STATUSES), validators=[DataRequired()])
    admin_note = TextAreaField("Admin note (shown to the user)", validators=[Optional(), Length(max=500)],
                               render_kw={"rows": 2})
    submit = SubmitField("Update Report")
