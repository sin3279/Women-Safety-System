import io
import re
from datetime import timedelta

import main
from conftest import add_contact, login, make_admin, register

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 64


def q(model, **filters):
    with main.app.app_context():
        return main.db.session.execute(main.db.select(model).filter_by(**filters)).scalars().all()


# ---------- public pages ----------
def test_public_pages(client):
    for path in ["/", "/about", "/contact", "/resources", "/login", "/register", "/feedback", "/forgot-password"]:
        assert client.get(path).status_code == 200, path
    assert b"112" in client.get("/resources").data
    assert client.get("/missing").status_code == 404


def test_private_pages_require_login(client):
    for path in ["/dashboard", "/profile", "/emergency", "/contacts", "/location", "/reports", "/notifications",
                 "/admin", "/admin/users"]:
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path


# ---------- auth ----------
def test_register_login_logout(client):
    r = register(client)
    assert b"Welcome" in r.data
    with main.app.app_context():
        user = main.db.session.execute(main.db.select(main.User)).scalar_one()
        assert user.phone == "+919876543210" and user.password_hash != "Secret123" and not user.is_admin
    assert client.post("/logout", follow_redirects=True).status_code == 200
    assert client.get("/dashboard").status_code == 302
    r = login(client)
    assert b"Login successful" in r.data
    assert client.get("/dashboard").status_code == 200


def test_register_validation_and_duplicates(client):
    r = client.post("/register", data={"full_name": "A", "email": "bad", "phone": "12", "password": "short",
                                       "confirm_password": "other"})
    assert r.status_code == 200 and len(q(main.User)) == 0
    register(client)
    client.post("/logout")
    r = register(client, name="Other")
    assert b"already exists" in r.data and len(q(main.User)) == 1


def test_login_wrong_password_generic_and_throttled(client):
    register(client)
    client.post("/logout")
    for _ in range(5):
        r = client.post("/login", data={"email": "asha@example.com", "password": "nope"})
        assert b"Incorrect email or password" in r.data
    assert client.post("/login", data={"email": "asha@example.com", "password": "Secret123"}).status_code == 429
    # unknown email gets the same message (no account enumeration)
    r = client.post("/login", data={"email": "ghost@example.com", "password": "x"})
    assert b"Incorrect email or password" in r.data


def test_open_redirect_blocked(client):
    register(client)
    client.post("/logout")
    r = client.post("/login?next=//evil.com", data={"email": "asha@example.com", "password": "Secret123"})
    assert r.headers["Location"].endswith("/dashboard")


def test_profile_update_and_password_change(user_client):
    r = user_client.post("/profile", data={"p-name": "Asha R", "p-phone": "9000000000", "p-address": "MG Road",
                                           "p-submit": "1"}, follow_redirects=True)
    assert b"Profile updated" in r.data
    assert q(main.User)[0].name == "Asha R"
    r = user_client.post("/profile", data={"c-current_password": "wrong", "c-new_password": "NewPass123",
                                           "c-confirm_password": "NewPass123", "c-submit": "1"})
    assert b"Current password is incorrect" in r.data
    r = user_client.post("/profile", data={"c-current_password": "Secret123", "c-new_password": "NewPass123",
                                           "c-confirm_password": "NewPass123", "c-submit": "1"}, follow_redirects=True)
    assert b"Password changed" in r.data
    user_client.post("/logout")
    assert b"Login successful" in login(user_client, password="NewPass123").data


def test_forgot_password_honest_and_token_flow(client, outbox, monkeypatch):
    register(client)
    client.post("/logout")
    monkeypatch.setattr(main, "smtp_configured", lambda: False)
    r = client.post("/forgot-password", data={"email": "asha@example.com"}, follow_redirects=True)
    assert b"not configured" in r.data and not outbox["email"]
    monkeypatch.setattr(main, "smtp_configured", lambda: True)
    client.post("/forgot-password", data={"email": "asha@example.com"})
    client.post("/forgot-password", data={"email": "ghost@example.com"})  # same response, no mail
    assert len(outbox["email"]) == 1
    link = re.search(r"https://safeher.example.com(/reset-password/\S+)", outbox["email"][0][2]).group(1)
    assert client.get(link).status_code == 200
    r = client.post(link, data={"password": "Brand123new", "confirm_password": "Brand123new"}, follow_redirects=True)
    assert b"Password updated" in r.data
    assert client.get(link, follow_redirects=True).request.path == "/forgot-password"  # single use
    assert b"Login successful" in login(client, password="Brand123new").data


def test_disabled_account_blocked(user_client, app):
    with app.app_context():
        u = main.db.session.execute(main.db.select(main.User)).scalar_one()
        u.is_active = False
        main.db.session.commit()
    assert user_client.get("/dashboard").status_code == 302  # existing session dropped
    user_client.post("/logout")
    assert b"disabled" in login(user_client).data


# ---------- contacts ----------
def test_contact_crud_and_primary(user_client):
    assert b"Emergency contact added" in add_contact(user_client).data
    add_contact(user_client, name="Dad", phone="9876500002", email="dad@example.com", primary=True)
    contacts = q(main.EmergencyContact)
    assert [c.is_primary for c in contacts if c.name == "Meera"] == [False]  # primary moved to Dad
    cid = contacts[0].id
    r = user_client.post(f"/contacts/{cid}/edit", data={"name": "Meera K", "relationship": "Friend",
                                                        "phone": "9876500001", "email": "meera.updated@example.com"}, follow_redirects=True)
    assert b"updated" in r.data and q(main.EmergencyContact, id=cid)[0].name == "Meera K"
    assert b"already have a contact" in add_contact(user_client, name="Dup", phone="98765 00001").data
    assert b"deleted" in user_client.post(f"/contacts/{cid}/delete", follow_redirects=True).data
    assert len(q(main.EmergencyContact)) == 1



def test_emergency_contact_requires_email(user_client):
    response = user_client.post("/contacts/new", data={"name": "No Email", "relationship": "Friend",
                                                       "phone": "9876500003", "email": ""},
                                follow_redirects=True)
    assert b"Email" in response.data and q(main.EmergencyContact) == []

def test_contacts_are_private(client):
    register(client)
    add_contact(client)
    cid = q(main.EmergencyContact)[0].id
    client.post("/logout")
    register(client, email="other@example.com", name="Other", phone="9111111111")
    assert client.get(f"/contacts/{cid}/edit").status_code == 404
    assert client.post(f"/contacts/{cid}/delete").status_code == 404
    assert len(q(main.EmergencyContact)) == 1


def test_contact_test_message_reports_true_status(user_client, outbox):
    add_contact(user_client)
    cid = q(main.EmergencyContact)[0].id
    r = user_client.post(f"/contacts/{cid}/test", follow_redirects=True)
    assert b"Email: sent" in r.data and len(outbox["email"]) == 1
    assert {n.status for n in q(main.Notification, channel="email")} == {"sent"}


# ---------- SOS ----------
def trigger(client, **extra):
    payload = {"lat": 12.9716, "lon": 77.5946, "accuracy": 20, "message": "Help me", "share_live": True}
    payload.update(extra)
    return client.post("/emergency/trigger", json=payload)


def test_sos_with_location_notifies_contacts(user_client, outbox):
    add_contact(user_client)
    r = trigger(user_client)
    data = r.get_json()
    assert r.status_code == 200 and data["ok"] and data["has_location"] and data["tracking"]
    assert data["delivered"] == 1 and "police automatically" in data["summary"]
    sos = q(main.EmergencyRequest)[0]
    assert sos.status == "Active" and sos.latitude == 12.9716 and len(q(main.EmergencyLocation)) == 1
    assert len(outbox["email"]) == 1
    body = outbox["email"][0][2]
    assert "google.com/maps?q=12.9716000,77.5946000" in body and "/track/" in body and "112" in body


def test_sos_without_location_and_without_contacts(user_client, outbox):
    data = user_client.post("/emergency/trigger", json={"message": ""}).get_json()
    assert data["ok"] and not data["has_location"] and data["delivered"] == 0
    assert "nobody was notified" in data["summary"]
    sos = q(main.EmergencyRequest)[0]
    assert sos.message == main.DEFAULT_SOS_MESSAGE and sos.latitude is None


def test_sos_does_not_claim_delivery_when_failing(user_client, outbox):
    add_contact(user_client)
    outbox["email_status"] = ("failed", "boom")
    data = user_client.post("/emergency/trigger", json={"lat": 1, "lon": 2}).get_json()
    assert data["ok"] and data["delivered"] == 0
    assert "NOT informed" in data["summary"] or "NO message" in data["summary"] or "could not" in data["summary"]
    assert {n.status for n in q(main.Notification, type="emergency") if n.channel != "in_app"} == {"failed"}


def test_sos_invalid_coordinates_ignored_and_duplicate_guard(user_client, outbox):
    r = user_client.post("/emergency/trigger", json={"lat": 999, "lon": "x"})
    assert r.get_json()["ok"] and not r.get_json()["has_location"]
    assert user_client.post("/emergency/trigger", json={"lat": 1, "lon": 2}).status_code == 429
    assert len(q(main.EmergencyRequest)) == 1


def test_sos_requires_login_returns_json_401(client):
    r = client.post("/emergency/trigger", json={}, headers={"X-Requested-With": "fetch"})
    assert r.status_code == 401 and r.get_json()["ok"] is False


def test_sos_close_and_history_privacy(client, outbox):
    register(client)
    add_contact(client)
    trigger(client)
    sid = q(main.EmergencyRequest)[0].id
    assert client.get(f"/emergency/{sid}").status_code == 200
    assert b"Details" in client.get("/emergency").data
    outbox["email"].clear()
    r = client.post(f"/emergency/{sid}/status", data={"status": "Resolved"}, follow_redirects=True)
    assert b"SOS closed as Resolved" in r.data and q(main.EmergencyRequest)[0].status == "Resolved"
    assert any("now safe" in e[1] for e in outbox["email"])
    assert all(not s.is_live for s in q(main.LocationShare))
    assert b"already closed" in client.post(f"/emergency/{sid}/status", data={"status": "Cancelled"},
                                            follow_redirects=True).data
    assert client.post(f"/emergency/{sid}/status", data={"status": "Hacked"}).status_code == 302
    client.post("/logout")
    register(client, email="b@example.com", name="Bee", phone="9222222222")
    assert client.get(f"/emergency/{sid}").status_code == 404
    assert client.post(f"/emergency/{sid}/status", data={"status": "Resolved"}).status_code == 404
    assert client.get("/emergency/history").status_code == 200


# ---------- location sharing / consent ----------
def test_location_sharing_requires_consent_and_contacts(user_client, outbox):
    r = user_client.post("/location/share/start", data={"duration": "3"}, follow_redirects=True)
    assert b"Consent is required" in r.data and not q(main.LocationShare)
    r = user_client.post("/location/share/start", data={"duration": "3", "consent": "y"}, follow_redirects=True)
    assert b"Add at least one emergency contact" in r.data or b"emergency contact" in r.data
    assert not q(main.LocationShare)


def test_update_rejected_without_share(user_client):
    r = user_client.post("/location/update", json={"lat": 1, "lon": 2})
    assert r.status_code == 403 and not q(main.EmergencyLocation)


def test_share_lifecycle_and_public_tracking(client, outbox):
    register(client)
    add_contact(client)
    r = client.post("/location/share/start", data={"duration": "1", "consent": "y"}, follow_redirects=True)
    assert b"Location sharing is ON" in r.data
    share = q(main.LocationShare)[0]
    assert len(share.token) == 48 and "/track/" + share.token in outbox["email"][0][2]
    track = client.application.test_client()  # anonymous contact
    assert track.get(f"/track/{share.token}/data").get_json()["has_location"] is False
    assert client.post("/location/update", json={"lat": 12.5, "lon": 77.5, "accuracy": 8}).get_json()["ok"]
    d = track.get(f"/track/{share.token}/data")
    assert d.get_json()["lat"] == 12.5 and d.headers["X-Robots-Tag"].startswith("noindex")
    assert track.get(f"/track/{share.token}").status_code == 200
    assert client.post("/location/update", json={"lat": 200, "lon": 5}).status_code == 422
    client.post("/location/share/stop")
    assert track.get(f"/track/{share.token}/data").status_code == 410
    assert client.post("/location/update", json={"lat": 1, "lon": 2}).status_code == 403
    assert track.get("/track/" + "0" * 48 + "/data").status_code == 410
    assert track.get("/track/short/data").status_code == 410


def test_expired_share_not_public(client, outbox, app):
    register(client)
    add_contact(client)
    client.post("/location/share/start", data={"duration": "1", "consent": "y"})
    with app.app_context():
        s = main.db.session.execute(main.db.select(main.LocationShare)).scalar_one()
        s.expires_at = main.utcnow() - timedelta(minutes=1)
        token = s.token
        main.db.session.commit()
    assert client.application.test_client().get(f"/track/{token}/data").status_code == 410
    assert client.post("/location/update", json={"lat": 1, "lon": 2}).status_code == 403


def test_tracking_hides_points_from_before_consent(client, outbox, app):
    register(client)
    add_contact(client)
    with app.app_context():
        uid = main.db.session.execute(main.db.select(main.User)).scalar_one().id
        main.db.session.add(main.EmergencyLocation(user_id=uid, latitude=9, longitude=9, source="share",
                                                   created_at=main.utcnow() - timedelta(hours=2)))
        main.db.session.commit()
    client.post("/location/share/start", data={"duration": "1", "consent": "y"})
    token = q(main.LocationShare)[0].token
    assert client.application.test_client().get(f"/track/{token}/data").get_json()["has_location"] is False


def test_sos_live_share_linked_and_stopped_on_close(user_client, outbox):
    add_contact(user_client)
    trigger(user_client)
    share = q(main.LocationShare)[0]
    sid = q(main.EmergencyRequest)[0].id
    assert share.request_id == sid
    d = user_client.application.test_client().get(f"/track/{share.token}/data").get_json()
    assert d["sos_status"] == "Active" and d["lat"] == 12.9716
    user_client.post(f"/emergency/{sid}/status", data={"status": "Cancelled"})
    assert user_client.application.test_client().get(f"/track/{share.token}/data").status_code == 410


# ---------- incident reports ----------
def submit_report(client, images=None, **extra):
    data = {"incident_type": "Harassment", "title": "Followed after work", "location_text": "MG Road",
            "description": "A man followed me for ten minutes.", "latitude": "12.97", "longitude": "77.59"}
    data.update(extra)
    if images is not None:
        data["images"] = images
    return client.post("/reports/new", data=data, content_type="multipart/form-data", follow_redirects=True)


def test_report_with_images_and_privacy(client):
    register(client)
    r = submit_report(client, images=[(io.BytesIO(PNG), "evidence.png"), (io.BytesIO(b"\xff\xd8\xff" + b"1" * 50), "b.jpg")])
    assert b"Report #1 submitted" in r.data
    rep = q(main.IncidentReport)[0]
    assert rep.status == "Submitted" and rep.latitude == 12.97 and len(q(main.IncidentImage)) == 2
    img = client.get(f"/reports/{rep.id}/image/{q(main.IncidentImage)[0].id}")
    assert img.status_code == 200 and img.mimetype == "image/png" and img.headers["X-Content-Type-Options"] == "nosniff"
    client.post("/logout")
    register(client, email="b@example.com", name="Bee", phone="9222222222")
    assert client.get(f"/reports/{rep.id}").status_code == 404
    assert client.get(f"/reports/{rep.id}/image/{q(main.IncidentImage)[0].id}").status_code == 404


def test_report_rejects_fake_and_too_many_images(user_client):
    r = submit_report(user_client, images=[(io.BytesIO(b"<script>alert(1)</script>"), "x.png")])
    assert b"not a valid" in r.data and not q(main.IncidentReport)
    r = submit_report(user_client, images=[(io.BytesIO(PNG), f"{i}.png") for i in range(4)])
    assert b"at most 3" in r.data and not q(main.IncidentReport)
    r = submit_report(user_client, images=[(io.BytesIO(b"GIF89a"), "x.gif")])
    assert b"Images only" in r.data


def test_report_validation_and_no_image_ok(user_client):
    r = user_client.post("/reports/new", data={"incident_type": "", "title": "x"})
    assert r.status_code == 200 and not q(main.IncidentReport)
    assert b"submitted" in submit_report(user_client).data


# ---------- feedback ----------
def test_feedback_public_submit_and_first_name_only(client):
    r = client.post("/feedback", data={"name": "Priya Sharma", "email": "p@example.com", "category": "SOS Alerts",
                                       "rating": "5", "feedback": "Very useful"}, follow_redirects=True)
    assert b"Thank you" in r.data and b"Priya" in r.data and b"p@example.com" not in r.data
    assert client.post("/feedback", data={"name": "x"}).status_code == 200 and len(q(main.Feedback)) == 1


# ---------- notifications ----------
def test_notifications_inbox_and_delivery_log(user_client, outbox):
    add_contact(user_client)
    trigger(user_client)
    assert b"SOS #1 recorded" in user_client.get("/notifications").data
    log = user_client.get("/notifications?tab=delivery").data
    assert b"meera@example.com" in log and b"EMAIL" in log and b"SMS" not in log


# ---------- admin ----------
def test_admin_requires_admin_role(user_client):
    for path in ["/admin", "/admin/users", "/admin/emergencies", "/admin/reports", "/admin/feedback",
                 "/admin/notifications", "/admin/emergencies/export.csv"]:
        r = user_client.get(path)
        assert r.status_code == 302 and "/login" not in r.headers["Location"], path
    assert user_client.post("/admin/users/1/delete").status_code == 302
    assert len(q(main.User)) == 1


def test_admin_dashboard_stats(user_client, outbox, app):
    add_contact(user_client)
    trigger(user_client)
    submit_report(user_client)
    c = app.test_client()
    email, pw = make_admin()
    login(c, email, pw)
    html = c.get("/admin").data.decode()
    assert "Registered users" in html and "Pending reports" in html and "SOS" in html


def test_admin_user_management(admin_client):
    r = admin_client.post("/admin/users/new", data={"name": "New User", "email": "n@example.com", "phone": "9333333333",
                                                    "password": "Passw0rdx", "is_active": "y"}, follow_redirects=True)
    assert b"added" in r.data
    uid = q(main.User, email="n@example.com")[0].id
    assert b"New User" in admin_client.get("/admin/users?q=new").data
    assert b"New User" not in admin_client.get("/admin/users?q=zzzz").data
    assert b"New User" in admin_client.get(f"/admin/users/{uid}").data
    assert b"already exists" in admin_client.post("/admin/users/new", data={"name": "D", "email": "n@example.com",
        "phone": "9333333333", "password": "Passw0rdx"}).data
    assert b"password is required" in admin_client.post("/admin/users/new", data={"name": "D", "email": "d@example.com",
        "phone": "9333333333"}).data
    r = admin_client.post(f"/admin/users/{uid}/edit", data={"name": "Renamed", "email": "n@example.com",
                                                            "phone": "9333333333"}, follow_redirects=True)
    assert b"updated" in r.data and q(main.User, id=uid)[0].name == "Renamed" and not q(main.User, id=uid)[0].is_active
    assert b"deleted" in admin_client.post(f"/admin/users/{uid}/delete", follow_redirects=True).data
    assert not q(main.User, id=uid)


def test_admin_cannot_delete_self_or_last_admin(admin_client):
    admin = q(main.User, email="admin@example.com")[0]
    assert b"delete your own" in admin_client.post(f"/admin/users/{admin.id}/delete", follow_redirects=True).data
    r = admin_client.post(f"/admin/users/{admin.id}/edit", data={"name": "Admin", "email": "admin@example.com",
                                                                 "phone": "9000000001", "is_active": "y"}, follow_redirects=True)
    assert b"last remaining admin" in r.data and q(main.User, id=admin.id)[0].is_admin


def test_admin_delete_user_removes_personal_data(client, outbox, app):
    register(client)
    add_contact(client)
    trigger(client)
    submit_report(client, images=[(io.BytesIO(PNG), "e.png")])
    uid = q(main.User)[0].id
    c = app.test_client()
    email, pw = make_admin()
    login(c, email, pw)
    c.post(f"/admin/users/{uid}/delete")
    for model in (main.EmergencyContact, main.EmergencyRequest, main.EmergencyLocation, main.LocationShare,
                  main.IncidentReport, main.IncidentImage, main.Notification):
        assert q(model) == [], model


def test_admin_emergency_workflow(client, outbox, app):
    register(client)
    add_contact(client)
    trigger(client)
    sid = q(main.EmergencyRequest)[0].id
    c = app.test_client()
    email, pw = make_admin()
    login(c, email, pw)
    assert b"Asha Rao" in c.get("/admin/emergencies").data
    assert b"Asha Rao" in c.get("/admin/emergencies?q=asha&status=Active").data
    assert b"Asha Rao" not in c.get("/admin/emergencies?status=Resolved").data
    assert b"Asha Rao" in c.get(f"/admin/emergencies?q={sid}").data
    page = c.get(f"/admin/emergencies/{sid}").data
    assert b"12.971600" in page and b"meera@example.com" in page
    r = c.post(f"/admin/emergencies/{sid}", data={"status": "Resolved", "admin_note": "Contacted her"}, follow_redirects=True)
    assert b"marked as Resolved" in r.data
    sos = q(main.EmergencyRequest)[0]
    assert sos.status == "Resolved" and sos.resolved_at and sos.admin_note == "Contacted her"
    assert all(not s.is_live for s in q(main.LocationShare))
    assert b"Contacted her" in client.get(f"/emergency/{sid}").data
    csv = c.get("/admin/emergencies/export.csv")
    assert csv.mimetype == "text/csv" and b"Asha Rao" in csv.data
    assert b"deleted" in c.post(f"/admin/emergencies/{sid}/delete", follow_redirects=True).data
    assert q(main.EmergencyRequest) == [] and q(main.EmergencyLocation) == []


def test_admin_report_workflow_and_csv_injection(client, app):
    register(client)
    submit_report(client, images=[(io.BytesIO(PNG), "e.png")], title="=HYPERLINK(\"http://x\")")
    rid = q(main.IncidentReport)[0].id
    c = app.test_client()
    email, pw = make_admin()
    login(c, email, pw)
    assert b"Followed" not in c.get("/admin/reports?type=Stalking").data
    assert b"HYPERLINK" in c.get("/admin/reports?q=hyperlink&status=Submitted&type=Harassment").data
    imgid = q(main.IncidentImage)[0].id
    assert c.get(f"/reports/{rid}/image/{imgid}").status_code == 200  # admin may review evidence
    r = c.post(f"/admin/reports/{rid}", data={"status": "Under Review", "admin_note": "Checking"}, follow_redirects=True)
    assert b"Under Review" in r.data and q(main.IncidentReport)[0].status == "Under Review"
    assert b"Checking" in client.get(f"/reports/{rid}").data
    csv = c.get("/admin/reports/export.csv").data
    assert b"'=HYPERLINK" in csv
    assert c.post(f"/admin/reports/{rid}", data={"status": "Bogus"}).status_code == 200
    assert q(main.IncidentReport)[0].status == "Under Review"
    c.post(f"/admin/reports/{rid}/delete")
    assert q(main.IncidentReport) == [] and q(main.IncidentImage) == []


def test_admin_feedback_and_delivery_log(admin_client, client):
    client.post("/feedback", data={"name": "Z", "email": "z@example.com", "category": "Other", "rating": "4", "feedback": "ok"})
    assert b"z@example.com" in admin_client.get("/admin/feedback").data
    fid = q(main.Feedback)[0].id
    admin_client.post(f"/admin/feedback/{fid}/delete")
    assert q(main.Feedback) == []
    assert admin_client.get("/admin/notifications?channel=email&status=failed").status_code == 200


# ---------- security ----------
def test_csrf_enforced(app, client):
    app.config["WTF_CSRF_ENABLED"] = True
    r = client.post("/login", data={"email": "a@b.co", "password": "x"})
    assert r.status_code == 302  # CSRFError handler redirects with a flash
    r = client.post("/emergency/trigger", json={}, headers={"X-Requested-With": "fetch"})
    assert r.status_code in (400, 401)
    assert client.post("/logout").status_code in (302, 400)


def test_security_headers(client):
    r = client.get("/")
    assert "frame-ancestors" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"


def test_database_url_normalised():
    assert main.app.config["SQLALCHEMY_DATABASE_URI"].split(":")[0] in ("postgresql", "sqlite")


def test_xss_escaped_in_user_content(user_client):
    user_client.post("/profile", data={"p-name": "<script>alert(1)</script>", "p-phone": "9000000000", "p-submit": "1"})
    page = user_client.get("/profile").data
    assert b"<script>alert(1)</script>" not in page
